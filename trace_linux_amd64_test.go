//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestTraceCommand(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", "cat /dev/null; exit 7"}, options{
		follow: true,
		filter: "trace=openat",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if !strings.Contains(output.String(), `"/dev/null"`) {
		t.Fatalf("missing child open in trace %q", output.String())
	}
}

func TestTraceHexDumpHelper(t *testing.T) {
	path := os.Getenv("X9_HEXDUMP_PAYLOAD")
	if path == "" {
		t.Skip("helper for TestTraceHexDumpAndFD")
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := io.ReadFull(file, make([]byte, 20)); err != nil {
		t.Fatal(err)
	}

	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTraceHexDumpAndFD(t *testing.T) {
	path := t.TempDir() + "/payload"
	if err := os.WriteFile(path, bytes.Repeat([]byte{0, 0xff}, 10), 0600); err != nil {
		t.Fatal(err)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("X9_HEXDUMP_PAYLOAD", path)

	var output bytes.Buffer
	code, err := trace([]string{self, "-test.run=^TestTraceHexDumpHelper$"}, options{
		filter: "trace=read,close", follow: true, hexDump: true, showFD: true, output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	lines := strings.Split(output.String(), "\n")
	var dump, closeFD bool
	for i, line := range lines {
		if !strings.Contains(line, " -> "+strconv.Quote(path)) {
			continue
		}
		_, line, _ = strings.Cut(line, " ")

		if strings.HasPrefix(line, "read(") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "00000000  00 ff 00 ff") {
			dump = true
		}

		if strings.HasPrefix(line, "close(") {
			closeFD = true
		}
	}
	if !dump || !closeFD {
		t.Fatalf("missing dump or close target in trace %q", output.String())
	}
}

func TestTracePathCommand(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"sh", "-c", "exit 5"}, options{
		filter: "trace=execve",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 5 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	// the launch report keeps the typed name even though the exec used the resolved path
	if got := output.String(); !strings.Contains(got, `filename="sh", argv=["sh", "-c", "exit 5"]`) {
		t.Fatalf("missing PATH launch report in trace %q", got)
	}
}

func TestTraceCommandNotFound(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"x9-definitely-not-a-binary"}, options{output: &output})
	skipIfPtraceDenied(t, err)

	if err == nil || code != 1 {
		t.Fatalf("trace returned %d and %v, want a launch error", code, err)
	}

	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unclear launch error %q", err)
	}
}

func TestTraceQuietByDefault(t *testing.T) {
	var output bytes.Buffer
	quiet, err := trace([]string{"/bin/sh", "-c", "echo hi"}, options{
		filter: "trace=write",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || quiet != 0 {
		t.Fatalf("trace returned %d and %v", quiet, err)
	}

	wrote := false
	for _, line := range strings.Split(output.String(), "\n") {
		if line == "hi" {
			t.Fatalf("tracee print reached the trace %q", output.String())
		}
		wrote = wrote || strings.Contains(line, `buf="hi\n"`)
	}

	if !wrote {
		t.Fatalf("missing write buffer in trace %q", output.String())
	}

	// the same print goes to the terminal with -F and never reaches the buffer
	output.Reset()
	code, err := trace([]string{"/bin/sh", "-c", "echo hi"}, options{
		forward: true,
		filter:  "trace=write",
		output:  &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 || output.Len() == 0 {
		t.Fatalf("forward trace returned %d, %v with %q", code, err, output.String())
	}
}

func TestTraceSummaryDuration(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", "cat /dev/null"}, options{
		summary: true,
		follow:  true,
		filter:  "trace=openat",
		output:  &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	want := regexp.MustCompile("(?m)^syscall\\s+calls\\s+errors\\s+time\\s+time %\\s+usecs/call\n(openat\\s+\\d+\\s+\\d+\\s+(0s|\\d+(\\.\\d+)?(ns|µs|ms|s))\\s+\\d+\\.\\d\\s+\\d+\n)+total\\s+\\d+\\s+\\d+\\s+(0s|\\d+(\\.\\d+)?(ns|µs|ms|s))\\s+100\\.0\\s+\\d+$")
	if !want.MatchString(output.String()) {
		t.Fatalf("unexpected summary in trace %q", output.String())
	}
}

func TestTraceInitialExec(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/true"}, options{
		filter: "trace=execve",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	line := strings.TrimSuffix(output.String(), "\n")
	want := `execve(filename="/bin/true", argv=["/bin/true"], envp=?) = 0`
	if line != want {
		t.Fatalf("unexpected initial exec in trace %q, want %q", line, want)
	}

	// raw mode never reports the values the launch stop did not capture
	output.Reset()
	code, err = trace([]string{"/bin/true"}, options{
		filter: "trace=execve",
		raw:    true,
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("raw trace returned %d and %v", code, err)
	}

	line = strings.TrimSuffix(output.String(), "\n")
	want = `execve(filename=?, argv=?, envp=?) = 0`
	if line != want {
		t.Fatalf("unexpected raw initial exec in trace %q, want %q", line, want)
	}
}

// TestTraceUnfinishedExit checks that a call still inside a syscall when its thread dies reports an unknown result.
func TestTraceUnfinishedExit(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		code int
		want string
	}{
		{"true", []string{"/bin/true"}, 0, `exit_group(error_code=0x0) = ?`},
		{"exit 7", []string{"/bin/sh", "-c", "exit 7"}, 7, `exit_group(error_code=0x7) = ?`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			code, err := trace(tc.argv, options{filter: "trace=exit_group", output: &output})
			skipIfPtraceDenied(t, err)

			if err != nil || code != tc.code {
				t.Fatalf("trace returned %d and %v, output %q", code, err, output.String())
			}

			line := strings.TrimSuffix(output.String(), "\n")
			if line != tc.want {
				t.Fatalf("unexpected last call %q, want %q", line, tc.want)
			}
		})
	}

	// JSON carries no result and no error for the unfinished call
	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", "exit 7"}, options{filter: "trace=exit_group", json: true, output: &output})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	line := strings.TrimSuffix(output.String(), "\n")
	if !strings.Contains(line, `"result":null`) || strings.Contains(line, `"error"`) {
		t.Fatalf("unexpected unfinished JSON %q", line)
	}
}

func TestTraceExecResult(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", "exec /bin/true"}, options{
		filter: "trace=execve",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	// the launch exec and the shell exec both report
	got := output.String()
	if strings.Count(got, "execve(") != 2 || !strings.Contains(got, ") = 0\n") {
		t.Fatalf("unexpected exec result in trace %q", got)
	}

	if !strings.Contains(got, `["/bin/true"]`) {
		t.Fatalf("missing exec argv in trace %q", got)
	}
}

func TestTraceArgvTruncation(t *testing.T) {
	// the launch call has a short argv, so the shell must exec a long argv itself
	command := "exec /bin/true" + strings.Repeat(" arg", 70)

	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", command}, options{
		filter: "trace=execve",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if got := output.String(); !strings.Contains(got, `, "..."], envp=`) {
		t.Fatalf("long argv not marked as truncated in trace %q", got)
	}
}

func TestTraceArgvFullCap(t *testing.T) {
	// 64 entries fill the list with no truncation, the next word is the NULL terminator
	command := "exec /bin/true" + strings.Repeat(" arg", 63)

	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", command}, options{
		filter: "trace=execve",
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	got := output.String()
	if strings.Contains(got, `"..."`) {
		t.Fatalf("full argv marked as truncated in trace %q", got)
	}

	if !strings.Contains(got, `, "arg"], envp=`) {
		t.Fatalf("missing last argv entry in trace %q", got)
	}
}

// TestTraceAttachDeadPID checks that a vanished pid gets a clear error instead of an empty trace.
func TestTraceAttachDeadPID(t *testing.T) {
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run tracee: %v", err)
	}
	pid := cmd.Process.Pid

	var output bytes.Buffer
	code, err := trace(nil, options{pid: pid, output: &output})
	skipIfPtraceDenied(t, err)

	if err == nil || code != 1 {
		t.Fatalf("trace returned %d and %v, want a dead pid error", code, err)
	}

	message := err.Error()
	if !strings.Contains(message, strconv.Itoa(pid)) || !strings.Contains(message, "no such process") {
		t.Fatalf("unclear dead pid error %q for pid %d", message, pid)
	}
}

func TestTraceAttach(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "sleep 1; exit 5")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start tracee: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	var output bytes.Buffer
	code, err := trace(nil, options{pid: cmd.Process.Pid, output: &output})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 5 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if output.Len() == 0 {
		t.Fatal("attached trace produced no syscalls")
	}
}

// TestTraceeThreadHelper parks two worker threads on a pipe read while the leader sleeps, so attach meets a thread group.
func TestTraceeThreadHelper(t *testing.T) {
	if os.Getenv("X9_TRACEE_THREADS") != "1" {
		t.Skip("helper for TestTraceAttachThreads")
	}

	// keep the leader on this goroutine so its exit status is the process status
	runtime.LockOSThread()

	var fds [2]int
	if err := syscall.Pipe2(fds[:], 0); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// the blocking read keeps this goroutine on its own OS thread
			var buf [1]byte
			_, _ = syscall.Read(fds[0], buf[:])
			// a fresh call after attach names this thread in the trace
			_ = syscall.Getpid()
		}()
	}

	time.Sleep(3 * time.Second)
	_ = syscall.Close(fds[1])
	wg.Wait()
	os.Exit(7)
}

// blockedReaders counts tasks of pid waiting in read, syscall 0 on amd64.
func blockedReaders(pid int) int {
	dir := "/proc/" + strconv.Itoa(pid) + "/task"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}

	count := 0
	for _, entry := range entries {
		data, err := os.ReadFile(dir + "/" + entry.Name() + "/syscall")
		if err != nil {
			continue
		}

		if strings.HasPrefix(string(data), "0 ") {
			count++
		}
	}
	return count
}

func TestTraceAttachThreads(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(self, "-test.run=TestTraceeThreadHelper")
	cmd.Env = append(os.Environ(), "X9_TRACEE_THREADS=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start tracee: %v", err)
	}
	defer func() { _ = cmd.Wait() }()

	// wait for two real threads, so attaching meets every one of them
	pid := cmd.Process.Pid
	deadline := time.Now().Add(2 * time.Second)
	for blockedReaders(pid) < 2 {
		if time.Now().After(deadline) {
			t.Skip("tracee did not start two blocked threads")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var output bytes.Buffer
	code, err := trace(nil, options{pid: pid, json: true, filter: "trace=close,getpid", output: &output})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v, output %q", code, err, output.String())
	}

	tids := map[int]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n") {
		if line == "" {
			continue
		}

		var got jsonCall
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("decode line %q: %v", line, err)
		}
		tids[got.PID] = true
	}

	if len(tids) < 2 {
		t.Fatalf("attach traced %d threads, want at least 2, output %q", len(tids), output.String())
	}
}

func TestFormatCallArgv(t *testing.T) {
	c := &call{number: 322, args: [6]uint64{1, 2, 0xdead}, paths: map[int]string{1: "/bin/true"}, argv: []string{"/bin/true", "--", "flag"}}
	got := formatCall(42, c, 0, false, false)
	want := `execveat(dfd=0x1, filename="/bin/true", argv=["/bin/true", "--", "flag"], envp=0x0, flags=0x0) = 0`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatCall(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{1, 2}, paths: map[int]string{1: "/missing"}}
	got := formatCall(42, c, -2, true, true)
	if !strings.HasPrefix(got, "[42] openat(dfd=0x1, filename=\"/missing\",") || !strings.HasSuffix(got, "= -2 ENOENT (no such file or directory)") {
		t.Fatalf("unexpected output %q", got)
	}
}

func TestFormatCallArgvFallback(t *testing.T) {
	unreadable := &call{number: 59, args: [6]uint64{0xdead, 0xdead}, paths: map[int]string{}}
	got := formatCall(42, unreadable, -14, true, false)
	want := `execve(filename=0xdead, argv=0xdead, envp=0x0) = -14 EFAULT (bad address)`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	empty := &call{number: 59, args: [6]uint64{0xdead}, paths: map[int]string{}, argv: []string{}}
	if got := formatCall(42, empty, 0, false, false); !strings.Contains(got, "execve(filename=0xdead, argv=[],") {
		t.Fatalf("null argv not rendered as empty list %q", got)
	}
}

func TestFormatCallPalette(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{1, 2}, paths: map[int]string{1: "/missing"}}
	p := palette{dim: "<dim>", args: [3]string{"<a0>", "<a1>", "<a2>"}, ok: "<ok>", err: "<err>"}
	got := formatCallWith(p, 42, c, -2, true, true, false, false)
	want := `<dim>[42]` + reset + ` openat` + `<dim>(` + reset +
		`<dim>dfd=` + reset + `<a0>0x1` + reset + `<dim>, ` + reset +
		`<dim>filename=` + reset + `<a1>"/missing"` + reset + `<dim>, ` + reset +
		`<dim>flags=` + reset + `<a2>O_RDONLY` + reset + `<dim>, ` + reset +
		`<dim>mode=` + reset + `<a0>0x0` + reset +
		`<dim>)` + reset + `<dim> = ` + reset + `<err>-2 ENOENT (no such file or directory)` + reset
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if success := formatCallWith(p, 42, &call{number: 257, args: [6]uint64{}}, 0, false, false, false, false); !strings.Contains(success, "= "+reset+"<ok>0"+reset) {
		t.Fatalf("success not marked green %q", success)
	}
}

func TestFormatCallMultiline(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{0xffffffffffffff9c, 0x1, syscall.O_RDONLY | syscall.O_CLOEXEC}, paths: map[int]string{1: "/etc/ld.so.cache"}}
	want := "openat(\n" +
		"  dfd = AT_FDCWD,\n" +
		"  filename = \"/etc/ld.so.cache\",\n" +
		"  flags = O_RDONLY|O_CLOEXEC,\n" +
		"  mode = 0x0\n" +
		") = 3"
	if got := formatCallWith(palette{}, 42, c, 3, false, false, false, true); got != want {
		t.Fatalf("multiline got %q, want %q", got, want)
	}

	// the single line form stays unchanged when the flag is off
	single := `openat(dfd=AT_FDCWD, filename="/etc/ld.so.cache", flags=O_RDONLY|O_CLOEXEC, mode=0x0) = 3`
	if got := formatCallWith(palette{}, 42, c, 3, false, false, false, false); got != single {
		t.Fatalf("single line got %q, want %q", got, single)
	}
}

func TestSymbolicArgs(t *testing.T) {
	openat := &call{number: 257, args: [6]uint64{0xffffffffffffff9c, 0x1, syscall.O_RDONLY | syscall.O_CLOEXEC}}
	got := formatCall(42, openat, 0, false, false)
	if !strings.Contains(got, "dfd=AT_FDCWD") || !strings.Contains(got, "flags=O_RDONLY|O_CLOEXEC") {
		t.Fatalf("missing symbolic values %q", got)
	}

	// the kernel reads a dirfd as an int, so the upper register half can be zero
	short := &call{number: 257, args: [6]uint64{0xffffff9c, 0x1, syscall.O_RDONLY}}
	if got := formatCall(42, short, 0, false, false); !strings.Contains(got, "dfd=AT_FDCWD") {
		t.Fatalf("32 bit dirfd not symbolic %q", got)
	}

	// unknown flag bits fall back to the raw value
	unknown := &call{number: 257, args: [6]uint64{0, 0x1, 0x80000000}}
	if got := formatCall(42, unknown, 0, false, false); !strings.Contains(got, "flags=0x80000000") {
		t.Fatalf("unknown flags not left raw %q", got)
	}

	// the dirfd and flag tables must not leak into other syscalls
	reader := &call{number: 0, args: [6]uint64{0xffffffffffffff9c}}
	if got := formatCall(42, reader, -9, true, false); !strings.Contains(got, "read(fd=0xffffffffffffff9c,") {
		t.Fatalf("unexpected read rendering %q", got)
	}

	if got := formatCall(42, &call{number: 999, args: [6]uint64{1}}, 0, false, false); got != "syscall_999(0x1, 0x0, 0x0, 0x0, 0x0, 0x0) = 0" {
		t.Fatalf("unknown syscall shape changed %q", got)
	}

	rename := &call{number: 264, args: [6]uint64{0xffffff9c, 0xdead, 0xffffff9c, 0xbeef}, paths: map[int]string{1: "/old", 3: "/new"}}
	if got := formatCall(42, rename, 0, false, false); !strings.Contains(got, `olddfd=AT_FDCWD, oldname="/old", newdfd=AT_FDCWD, newname="/new"`) {
		t.Fatalf("renameat values not symbolic %q", got)
	}
}

func TestTraceJSONLines(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/true"}, options{json: true, output: &output})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	openat := false
	for _, line := range strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("invalid JSON line %q", line)
		}

		var got jsonCall
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("decode line %q: %v", line, err)
		}

		if got.Syscall == "openat" && got.Args[0].Value == "AT_FDCWD" {
			openat = true
		}
	}
	if !openat {
		t.Fatalf("no openat with AT_FDCWD in trace %q", output.String())
	}
}

func TestFormatJSONCall(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{0xffffffffffffff9c, 2, syscall.O_RDONLY}, paths: map[int]string{1: "/missing"}}
	got, err := json.Marshal(jsonCallFor(42, c, -2, true, false))
	if err != nil {
		t.Fatal(err)
	}

	want := `{"pid":42,"syscall":"openat","args":[{"name":"dfd","value":"AT_FDCWD"},{"name":"filename","value":"\"/missing\""},{"name":"flags","value":"O_RDONLY"},{"name":"mode","value":"0x0"}],"result":-2,"error":"ENOENT (no such file or directory)"}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	// a successful call carries no error field
	ok, err := json.Marshal(jsonCallFor(42, &call{number: 3}, 7, false, false))
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(ok), `"error"`) {
		t.Fatalf("unexpected error field in %s", ok)
	}
}

func TestFormatJSONCallNames(t *testing.T) {
	c := &call{number: 157, args: [6]uint64{1, 2, 3, 4, 5, 6}}
	got := jsonCallFor(42, c, 0, false, false)

	if len(got.Args) != 5 {
		t.Fatalf("got %d args, want 5", len(got.Args))
	}

	want := []jsonArg{
		{Name: "option", Value: "0x1"},
		{Name: "arg2", Value: "0x2"},
		{Name: "arg3", Value: "0x3"},
		{Name: "arg4", Value: "0x4"},
		{Name: "arg5", Value: "0x5"},
	}

	for i := range want {
		if got.Args[i] != want[i] {
			t.Fatalf("arg %d is %+v, want %+v", i, got.Args[i], want[i])
		}
	}
}

func TestOpenFlagBits(t *testing.T) {
	for value, want := range map[uint64]string{
		syscall.O_RDONLY:                     "O_RDONLY",
		syscall.O_RDONLY | syscall.O_CLOEXEC: "O_RDONLY|O_CLOEXEC",
		syscall.O_WRONLY | syscall.O_CREAT:   "O_WRONLY|O_CREAT",
		syscall.O_SYNC:                       "O_RDONLY|O_SYNC",
		syscall.O_DSYNC:                      "O_RDONLY|O_DSYNC",
	} {
		got, ok := bitNames(openFlagBits, value)
		if !ok || got != want {
			t.Fatalf("bitNames(%#x) = %q, %v, want %q", value, got, ok, want)
		}
	}

	// both access mode bits set is invalid, even beside a known flag
	for _, value := range []uint64{syscall.O_ACCMODE, syscall.O_ACCMODE | syscall.O_CLOEXEC} {
		if got, ok := bitNames(openFlagBits, value); ok || got != "" {
			t.Fatalf("invalid access mode %#x decoded to %q", value, got)
		}
	}
}

func TestFlagDecoders(t *testing.T) {
	known := []struct {
		name  string
		index int
		value uint64
		want  string
	}{
		{"mmap", 2, syscall.PROT_READ | syscall.PROT_WRITE, "PROT_READ|PROT_WRITE"},
		{"mmap", 2, syscall.PROT_NONE, "PROT_NONE"},
		{"mmap", 3, syscall.MAP_PRIVATE | syscall.MAP_ANONYMOUS, "MAP_PRIVATE|MAP_ANONYMOUS"},
		{"clone", 0, syscall.CLONE_VM | syscall.CLONE_FS, "CLONE_VM|CLONE_FS"},
		{"wait4", 2, syscall.WNOHANG | syscall.WUNTRACED, "WNOHANG|WUNTRACED"},
		{"fcntl", 1, syscall.F_GETFD, "F_GETFD"},
		{"arch_prctl", 0, 0x1001, "ARCH_SET_GS"},
		{"arch_prctl", 0, 0x1003, "ARCH_GET_FS"},
	}

	for _, tc := range known {
		got, ok := symbolicArg(tc.name, tc.index, tc.value)
		if !ok || got != tc.want {
			t.Fatalf("%s argument %d for %#x = %q, %v, want %q", tc.name, tc.index, tc.value, got, ok, tc.want)
		}
	}

	// unknown bits and unknown values stay raw
	for _, tc := range []struct {
		name  string
		index int
		value uint64
	}{
		{"mmap", 2, 1 << 40},
		{"clone", 0, 1 << 40},
		{"fcntl", 1, 0x9999},
		{"arch_prctl", 0, 0x9999},
	} {
		if got, ok := symbolicArg(tc.name, tc.index, tc.value); ok || got != "" {
			t.Fatalf("%s argument %d for %#x decoded to %q", tc.name, tc.index, tc.value, got)
		}
	}
}

func TestFormatCallBuffer(t *testing.T) {
	c := &call{number: syscall.SYS_WRITE, args: [6]uint64{1, 0xdead, 3}, buf: `"hi\n"`}
	want := `write(fd=0x1, buf="hi\n", count=0x3) = 3`
	if got := formatCall(42, c, 3, false, false); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	data, err := json.Marshal(jsonCallFor(42, c, 3, false, false))
	if err != nil {
		t.Fatal(err)
	}

	wantJSON := `{"pid":42,"syscall":"write","args":[{"name":"fd","value":"0x1"},{"name":"buf","value":"\"hi\\n\""},{"name":"count","value":"0x3"}],"result":3}`
	if string(data) != wantJSON {
		t.Fatalf("got %s, want %s", data, wantJSON)
	}
}

func TestArchMatches(t *testing.T) {
	info := make([]byte, 8)
	binary.NativeEndian.PutUint32(info[4:8], 0xC000003E)
	if arch, ok := archMatches(info); !ok || arch != 0xC000003E {
		t.Fatalf("amd64 arch rejected as %#x, %v", arch, ok)
	}

	binary.NativeEndian.PutUint32(info[4:8], 0x40000003)
	if arch, ok := archMatches(info); ok || arch != 0x40000003 {
		t.Fatalf("i386 arch accepted as %#x, %v", arch, ok)
	}
}

// formatCall renders a call in plain single line text
func formatCall(pid int, c *call, result int64, failed, showPID bool) string {
	return formatCallWith(palette{}, pid, c, result, failed, showPID, false, false)
}
