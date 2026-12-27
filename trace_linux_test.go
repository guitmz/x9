//go:build linux

package main

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// test binary doubles as the tracee via __launch
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "__launch" {
		launch(os.Args[2], os.Args[3:])
	}
	os.Exit(m.Run())
}

func skipIfPtraceDenied(t *testing.T, err error) {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("ptrace is unavailable")
	}
}

func TestAuditArchs(t *testing.T) {
	// ELF machine plus the Linux word size and byte order bits
	const (
		wide = 1 << 31
		le   = 1 << 30
	)
	want := map[string]uint32{
		"386":      le | uint32(elf.EM_386),
		"amd64":    wide | le | uint32(elf.EM_X86_64),
		"arm":      le | uint32(elf.EM_ARM),
		"arm64":    wide | le | uint32(elf.EM_AARCH64),
		"loong64":  wide | le | uint32(elf.EM_LOONGARCH),
		"mips":     uint32(elf.EM_MIPS),
		"mipsle":   le | uint32(elf.EM_MIPS),
		"mips64":   wide | uint32(elf.EM_MIPS),
		"mips64le": wide | le | uint32(elf.EM_MIPS),
		"ppc64":    wide | uint32(elf.EM_PPC64),
		"ppc64le":  wide | le | uint32(elf.EM_PPC64),
		"riscv64":  wide | le | uint32(elf.EM_RISCV),
		"s390x":    wide | uint32(elf.EM_S390),
	}
	if len(auditArchs) != len(want) {
		t.Fatalf("auditArchs has %d entries, want %d", len(auditArchs), len(want))
	}
	for arch, value := range want {
		if got := auditArchs[arch]; got != value {
			t.Errorf("auditArchs[%q] = %#x, want %#x", arch, got, value)
		}
	}
}

func TestAttachWaitErrorDetaches(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pid := cmd.Process.Pid
	waitErr := errors.New("injected wait failure")
	failWait := func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error) {
		return -1, waitErr
	}
	_, err := attachThreads(pid, 0, make(map[int]*task), failWait)
	if !errors.Is(err, waitErr) {
		skipIfPtraceDenied(t, err)
		t.Fatalf("attach returned %v, want injected wait error", err)
	}
	if tracer, ok := statusValue(pid, "TracerPid"); !ok || tracer != 0 {
		t.Fatalf("after failed attach: TracerPid=%d, readable=%t", tracer, ok)
	}
}

func TestWaitAttached(t *testing.T) {
	tasks := make(map[int]*task)
	code := 0
	interrupted := false
	wait := func(tid int, st *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
		switch tid {
		case 10:
			if !interrupted {
				interrupted = true
				return -1, syscall.EINTR
			}
			*st = 7 << 8
		case 11:
			*st = syscall.WaitStatus(syscall.SIGTERM)
		case 12:
			return -1, syscall.ECHILD
		case 13:
			*st = 0x7f | syscall.WaitStatus(syscall.SIGSTOP)<<8
		}
		return tid, nil
	}
	if err := waitAttached([]int{10, 11}, tasks, 10, &code, wait); err != nil {
		t.Fatal(err)
	}
	if code != 7 || len(tasks) != 0 {
		t.Fatalf("leader exit code %d, remaining tasks %v", code, tasks)
	}
	err := waitAttached([]int{12, 13}, tasks, 10, &code, wait)
	if !errors.Is(err, syscall.ECHILD) || len(tasks) != 1 || tasks[13] == nil || !tasks[13].stopped {
		t.Fatalf("wait error %v, remaining tasks %v", err, tasks)
	}
}

func TestThreadIDs(t *testing.T) {
	tids, err := threadIDs(threadGroup(os.Getpid()))
	if err != nil {
		t.Fatalf("list threads: %v", err)
	}

	if !slices.Contains(tids, os.Getpid()) {
		t.Fatalf("thread list %v misses the current pid", tids)
	}

	if tids, err := threadIDs(-1); tids != nil || err != nil {
		t.Fatalf("missing task dir got %v, %v, want nil and nil", tids, err)
	}
}

// runs inside the traced binary, same bitness
func TestTraceeHelper(t *testing.T) {
	if os.Getenv("X9_TRACEE") != "1" {
		t.Skip("helper for TestTraceSelfExec")
	}

	file, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	os.Exit(7)
}

func TestTraceSelfExec(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// child inherits the env, so the marker reaches it
	t.Setenv("X9_TRACEE", "1")

	var output bytes.Buffer
	code, err := trace([]string{self, "-test.run=TestTraceeHelper"}, options{
		filter: "trace=openat",
		follow: true, // go tracee, follow its runtime threads
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if !strings.Contains(output.String(), `"/dev/null"`) {
		t.Fatalf("missing helper open in trace %q", output.String())
	}
}

// exec from a worker thread, kernel reports it under a new leader tid
func TestTraceeExecHelper(t *testing.T) {
	if os.Getenv("X9_TRACEE_EXEC") != "1" {
		t.Skip("helper for TestTraceWorkerExec")
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// one P keeps the exec off the leader thread
	runtime.GOMAXPROCS(1)
	go func() {
		if err := syscall.Exec(self, []string{self, "-test.run=TestTraceeHelper"}, os.Environ()); err != nil {
			os.Exit(1)
		}
	}()

	// park the leader so the goroutine execs elsewhere
	var fds [2]int
	if err := syscall.Pipe2(fds[:], syscall.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fds[1]) }()

	var buf [1]byte
	_, _ = syscall.Read(fds[0], buf[:])
}

func TestTraceWorkerExec(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("X9_TRACEE_EXEC", "1")
	t.Setenv("X9_TRACEE", "1")

	var output bytes.Buffer
	code, err := trace([]string{self, "-test.run=TestTraceeExecHelper"}, options{
		filter: "trace=execve",
		follow: true, // go tracee, follow its runtime threads
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v, output %q", code, err, output.String())
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func procState(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	// comm may contain spaces, state follows the ')'
	i := strings.LastIndexByte(string(data), ')')
	if i < 0 {
		return ""
	}

	fields := strings.Fields(string(data)[i+1:])
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// group stop holds tracee and trace until SIGCONT
func TestTraceLaunchHold(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	command := fmt.Sprintf("echo $$ > %q; kill -STOP $$; sleep 1; exit 7", pidFile)

	var output lockedBuffer
	type result struct {
		code int
		err  error
	}

	done := make(chan result, 1)
	go func() {
		code, err := trace([]string{"/bin/sh", "-c", command}, options{signals: true, filter: "trace=kill", output: &output})
		done <- result{code, err}
	}()

	var pid int
	defer func() {
		if pid != 0 {
			// don't leave a stopped tracee on skip
			_ = syscall.Kill(pid, syscall.SIGCONT)
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()

	checkDone := func() {
		select {
		case r := <-done:
			skipIfPtraceDenied(t, r.err)
			t.Fatalf("trace returned %d and %v before the group stop", r.code, r.err)
		default:
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for pid == 0 {
		checkDone()
		if data, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		if pid == 0 {
			if time.Now().After(deadline) {
				t.Skip("tracee did not write its pid")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	// t is a ptrace stop, T is a group stop
	stopped := func(state string) bool {
		return (state == "T" || state == "t") && strings.Contains(output.String(), "SIGSTOP")
	}
	state := ""
	for !stopped(state) {
		checkDone()
		state = procState(pid)
		if !stopped(state) {
			if time.Now().After(deadline) {
				t.Fatalf("missing SIGSTOP delivery or group stop, state %q, trace %q", state, output.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	before := output.Len()
	time.Sleep(200 * time.Millisecond)
	if after := output.Len(); after != before {
		t.Fatalf("trace grew from %d to %d bytes during the group stop", before, after)
	}

	if got := output.String(); !strings.Contains(got, "kill(") {
		t.Fatalf("missing kill call in trace %q", got)
	}

	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}

	select {
	case r := <-done:
		skipIfPtraceDenied(t, r.err)
		if r.err != nil || r.code != 7 {
			t.Fatalf("trace returned %d and %v", r.code, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("trace did not return after SIGCONT")
	}
	stop := fmt.Sprintf("[%d] --- SIGSTOP ---", pid)
	if got := output.String(); strings.Count(got, stop) != 1 {
		t.Fatalf("expected one signal delivery for the group stop: %q", got)
	}
}

// followed child, SIGSTOP stops it, SIGCONT resumes
func TestTraceFollowStopCont(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	command := fmt.Sprintf("sleep 30 & echo $! > %q; wait", pidFile)

	done := make(chan error, 1)
	go func() {
		_, err := trace([]string{"/bin/sh", "-c", command}, options{follow: true, filter: "trace=kill", output: &lockedBuffer{}})
		done <- err
	}()

	var pid int
	defer func() {
		if pid != 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}()

	waitFor := func(what string, ok func() bool) {
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			select {
			case err := <-done:
				skipIfPtraceDenied(t, err)
				t.Fatalf("trace returned %v while waiting for %s", err, what)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}

	waitFor("the child pid", func() bool {
		data, err := os.ReadFile(pidFile)
		if err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
		}
		return pid != 0 && procState(pid) == "S"
	})

	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	waitFor("the child to stop", func() bool { s := procState(pid); return s == "T" || s == "t" })

	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	waitFor("the child to run again", func() bool { return procState(pid) == "S" })

	_ = syscall.Kill(pid, syscall.SIGKILL)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("trace did not return after the child was killed")
	}
}

func TestSignalNames(t *testing.T) {
	want := map[syscall.Signal]string{32: "SIGRTMIN", 34: "SIGRTMIN+2", 40: "SIGRTMIN+8"}
	if strings.HasPrefix(runtime.GOARCH, "mips") {
		want[7], want[16] = "SIGEMT", "SIGUSR1"
	} else {
		want[7], want[16] = "SIGBUS", "SIGSTKFLT"
	}
	for sig, name := range want {
		if got := signalName(sig); got != name {
			t.Errorf("signal %d: got %q, want %q", sig, got, name)
		}
	}
}

func TestStringPreview(t *testing.T) {
	for data, want := range map[string]string{"ab": "ab...", "abc\x00": "abc", "abcd": "abc...", "": ""} {
		if got := stringPreview([]byte(data), 3); got != want {
			t.Errorf("%q: got %q, want %q", data, got, want)
		}
	}
}

func TestSocketAddress(t *testing.T) {
	for _, tc := range []struct {
		family uint16
		data   []byte
		want   string
	}{
		{syscall.AF_INET, []byte{2: 1, 3: 187, 4: 127, 7: 1, 15: 0}, "127.0.0.1:443"},
		{syscall.AF_INET6, []byte{3: 80, 23: 1, 27: 0}, "[::1]:80"},
		{syscall.AF_UNIX, []byte("\x00\x00/tmp/s\x00pad"), "/tmp/s"},
		{syscall.AF_UNIX, []byte("\x00\x00\x00a\x00b"), "@a\x00b"},
		{syscall.AF_INET, make([]byte, 4), ""},
	} {
		binary.NativeEndian.PutUint16(tc.data, tc.family)
		if got := socketAddress(tc.data, 0); got != tc.want {
			t.Errorf("%x: got %q, want %q", tc.data, got, tc.want)
		}
	}
}

func TestReadStrings(t *testing.T) {
	if got := readStrings(0, 0, 256); got == nil || len(got) != 0 {
		t.Fatalf("null argv got %v", got)
	}
	// unreadable vector, keep the raw pointer
	if got := readStrings(0, 1, 256); got != nil {
		t.Fatalf("unreadable argv vector got %v", got)
	}
}

func TestPartialArgv(t *testing.T) {
	got := readArgv(func(i int) (uint64, bool) {
		switch i {
		case 0:
			return 1, true
		case 1:
			return 0, false
		default:
			t.Fatalf("read argv[%d] after unreadable entry", i)
			return 0, false
		}
	}, func(uint64) string { return "cat" })
	if !slices.Equal(got, []string{"cat", "..."}) {
		t.Fatalf("partial argv got %q", got)
	}
}

func TestDecodeTablesIgnoreUnknownSyscall(t *testing.T) {
	// keyed by name, unknown numbers decode nothing
	number := syscallNumberOf("no_such_syscall")
	if number != unknownSyscall {
		t.Fatalf("unknown syscall resolved to %d", number)
	}
	name := syscallName(number)
	if _, ok := pathArgs[name]; ok {
		t.Fatalf("path arguments for %s", name)
	}

	if _, ok := argvArgs[name]; ok {
		t.Fatalf("argv argument for %s", name)
	}

	if _, ok := dirfdArgs[name]; ok {
		t.Fatalf("dirfd arguments for %s", name)
	}

	if _, ok := argDecodes[name]; ok {
		t.Fatalf("argument decodes for %s", name)
	}

	if got, ok := symbolicArg(name, 0, 0xffffffffffffff9c); ok || got != "" {
		t.Fatalf("symbolic value %q for %s", got, name)
	}
}

func TestBitNames(t *testing.T) {
	bits := []bitName{{0, "MODE_NONE"}, {0x1, "BIT_ONE"}, {0x2, "BIT_TWO"}}
	for value, want := range map[uint64]string{
		0:   "MODE_NONE",
		0x1: "BIT_ONE",
		0x3: "BIT_ONE|BIT_TWO",
	} {
		if got, ok := bitNames(bits, value); !ok || got != want {
			t.Fatalf("bitNames(%#x) = %q, %v, want %q", value, got, ok, want)
		}
	}

	for _, value := range []uint64{0x4, 0x3 | 0x8} {
		if got, ok := bitNames(bits, value); ok || got != "" {
			t.Fatalf("bitNames(%#x) = %q, %v, want no name", value, got, ok)
		}
	}

	if got, ok := bitNames([]bitName{{0x1, "BIT_ONE"}}, 0); ok || got != "" {
		t.Fatalf("empty flag set got %q, %v", got, ok)
	}
}

func TestErrnoText(t *testing.T) {
	if got := errnoText(syscall.ENOENT); got != "ENOENT (no such file or directory)" {
		t.Fatalf("errnoText(ENOENT) = %q", got)
	}
	if got, want := errnoText(syscall.Errno(0x1234)), syscall.Errno(0x1234).Error(); got != want {
		t.Fatalf("errnoText(unknown) = %q, want %q", got, want)
	}
}

func TestExitCode(t *testing.T) {
	if got := exitCode(syscall.WaitStatus(7 << 8)); got != 7 {
		t.Fatalf("exit status got %d", got)
	}

	if got := exitCode(syscall.WaitStatus(syscall.SIGTERM)); got != 143 {
		t.Fatalf("signal status got %d", got)
	}
}

func TestRawArgValues(t *testing.T) {
	c := &call{number: syscallNumberOf("execve"), args: [6]uint64{0xdead, 0xbeef, 1, 2, 3, 4}, quoted: map[int]string{0: "/bin/true"}, argv: []string{"/bin/true"}}
	want := []string{"0xdead", "0xbeef", "0x1"}
	if got := argValues("execve", c, true); !slices.Equal(got, want) {
		t.Fatalf("raw values got %q, want %q", got, want)
	}

	decoded := argValues("execve", c, false)
	if decoded[0] != `"/bin/true"` || decoded[1] != `["/bin/true"]` {
		t.Fatalf("decoded values got %q", decoded)
	}
}

func TestSyntheticArgValues(t *testing.T) {
	c := &call{number: syscallNumberOf("execve"), synthetic: true, quoted: map[int]string{0: "/bin/true"}, argv: []string{"/bin/true"}}
	want := []string{`"/bin/true"`, `["/bin/true"]`, "?"}
	if got := argValues("execve", c, false); !slices.Equal(got, want) {
		t.Fatalf("synthetic values got %q, want %q", got, want)
	}

	want = []string{"?", "?", "?"}
	if got := argValues("execve", c, true); !slices.Equal(got, want) {
		t.Fatalf("synthetic raw values got %q, want %q", got, want)
	}

	call := jsonCallFor(1, c, 0, false, false)
	for i, arg := range call.Args[2:] {
		if arg.Value != "?" {
			t.Fatalf("synthetic JSON arg %d got %q, want ?", i+2, arg.Value)
		}
	}
}

func TestRawError(t *testing.T) {
	c := &call{number: 9999, args: [6]uint64{1, 2}}
	got := formatCall(palette{}, 1, c, -2, true, options{raw: true})
	want := "syscall_9999(0x1, 0x2, 0x0, 0x0, 0x0, 0x0) = -2"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if call := jsonCallFor(1, c, -2, true, true); call.Error != "2" {
		t.Fatalf("raw error field got %q", call.Error)
	}
}

func TestCategoryFilter(t *testing.T) {
	set, err := parseFilter("trace=%file,%process,brk")
	if err != nil {
		t.Fatal(err)
	}
	if !set["openat"] || !set["execve"] || !set["brk"] || set["connect"] {
		t.Fatal("expected file and process calls plus brk")
	}
	if _, err := parseFilter("trace=%network,%typo"); err == nil {
		t.Fatal("accepted unknown category")
	}
}

func TestReportCallFilters(t *testing.T) {
	c := &call{number: 9999}
	now := time.Now()
	run := func(opts options, failed bool) string {
		var out bytes.Buffer
		opts.output = &out
		if err := reportCall(opts, 1, c, 0, failed, map[string]totals{}, now); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	if run(options{passing: true}, false) == "" {
		t.Fatal("passing call filtered by -z")
	}

	if run(options{passing: true}, true) != "" {
		t.Fatal("failed call kept by -z")
	}

	if run(options{failed: true}, true) == "" {
		t.Fatal("failed call filtered by -Z")
	}

	if run(options{failed: true}, false) != "" {
		t.Fatal("passing call kept by -Z")
	}
	if run(options{failed: true, passing: true}, true) == "" {
		t.Fatal("failed call filtered by -Z with -z")
	}

	if run(options{failed: true, passing: true}, false) != "" {
		t.Fatal("passing call kept with -Z and -z")
	}

	counts := map[string]totals{}
	var out bytes.Buffer
	if err := reportCall(options{passing: true, summary: true, output: &out}, 1, c, 0, true, counts, now); err != nil {
		t.Fatal(err)
	}

	if len(counts) != 0 {
		t.Fatalf("filtered failed call counted %v", counts)
	}

	c.elapsed = 10 * time.Millisecond
	if run(options{minDuration: c.elapsed}, false) == "" || run(options{minDuration: c.elapsed + 1}, false) != "" {
		t.Fatal("duration filter should include calls at the threshold and exclude shorter ones")
	}
}

func TestReportCallPrefixes(t *testing.T) {
	c := &call{number: 9999}
	now := time.Now()
	run := func(opts options) string {
		var out bytes.Buffer
		opts.output = &out
		if err := reportCall(opts, 42, c, 0, false, map[string]totals{}, now); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	plain := run(options{numbers: true, relative: true, follow: true})
	if want := regexp.MustCompile(`^9999 [^\x1b ]+ \[42\] syscall_9999\(`); !want.MatchString(plain) {
		t.Fatalf("plain prefixes got %q", plain)
	}

	if strings.Contains(plain, "\x1b") {
		t.Fatalf("plain text carries escape codes %q", plain)
	}

	coloured := run(options{numbers: true, relative: true, follow: true, colour: true})
	if want := regexp.MustCompile(`^\x1b\[2m9999\x1b\[0m \x1b\[2m[^\x1b ]+\x1b\[0m \x1b\[2m\[42\]\x1b\[0m syscall_9999\x1b\[2m\(`); !want.MatchString(coloured) {
		t.Fatalf("coloured prefixes got %q", coloured)
	}
}

func TestPreviewCount(t *testing.T) {
	read := &call{number: syscallNumberOf("read"), args: [6]uint64{0, 0xdead, 100}}
	rw := bufferSpec{buf: 1, count: 2}
	for _, tc := range []struct {
		name   string
		c      *call
		result int64
		want   int64
		marker bool
		spec   bufferSpec
	}{
		{"read result zero", read, 0, 0, false, rw},
		{"read result negative", read, -1, 0, false, rw},
		{"read short", read, 8, 8, false, rw},
		{"read over cap", read, 100, previewSize, true, rw},
		{"write claim", &call{number: syscallNumberOf("write"), args: [6]uint64{1, 0xdead, 5}}, 5, 5, false, rw},
		{"write zero", &call{number: syscallNumberOf("write"), args: [6]uint64{1, 0xdead}}, 0, 0, false, rw},
		{"write over cap", &call{number: syscallNumberOf("write"), args: [6]uint64{1, 0xdead, 100}}, 100, previewSize, true, rw},
		{"write negative", &call{number: syscallNumberOf("write"), args: [6]uint64{1, 0xdead, ^uint64(0)}}, 0, 0, false, rw},
		{"not a buffer call", &call{number: syscallNumberOf("close")}, 0, 0, false, bufferSpec{}},
	} {
		spec, got, marker := previewCount(tc.c, tc.result, previewSize)
		if got != tc.want || marker != tc.marker {
			t.Fatalf("%s got %d, %v, want %d, %v", tc.name, got, marker, tc.want, tc.marker)
		}

		if spec != tc.spec {
			t.Fatalf("%s spec got %+v, want %+v", tc.name, spec, tc.spec)
		}
	}
}

func TestSummaryNumbers(t *testing.T) {
	if got := percentOf(time.Second, 4*time.Second); got != "25.0" {
		t.Fatalf("percent got %q", got)
	}

	if got := percentOf(time.Second, 0); got != "0.0" {
		t.Fatalf("empty percent got %q", got)
	}

	if got := usecsPerCall(5*time.Microsecond, 2); got != "3" {
		t.Fatalf("average got %q", got)
	}

	if got := usecsPerCall(0, 0); got != "0" {
		t.Fatalf("empty average got %q", got)
	}
}
