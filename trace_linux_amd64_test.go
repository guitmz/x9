//go:build linux && amd64

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestTraceCommand(t *testing.T) {
	got := traceOutput(t, []string{"/bin/sh", "-c", "cat /dev/null; exit 7"}, options{follow: true, filter: "trace=openat"}, 7)
	if !strings.Contains(got, `"/dev/null"`) {
		t.Fatalf("missing child open in trace %q", got)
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

	output := traceOutput(t, []string{self, "-test.run=^TestTraceHexDumpHelper$"}, options{
		filter: "trace=read,close", follow: true, hexDump: true, showFD: true,
	}, 0)
	lines := strings.Split(output, "\n")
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
		t.Fatalf("missing dump or close target in trace %q", output)
	}
}

func TestTracePathCommand(t *testing.T) {
	got := traceOutput(t, []string{"sh", "-c", "exit 5"}, options{filter: "trace=execve"}, 5)
	if !strings.Contains(got, `filename="sh", argv=["sh", "-c", "exit 5"]`) {
		t.Fatalf("missing PATH launch report in trace %q", got)
	}
}

func TestInvalidTracePreservesOutput(t *testing.T) {
	path := t.TempDir() + "/trace"
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ command, filter string }{
		{"/bin/sh", "trace=no_such_syscall"},
		{"x9-definitely-not-a-binary", ""},
	} {
		if _, err := trace([]string{tc.command}, options{outputPath: path, filter: tc.filter}); err == nil {
			t.Fatalf("accepted %v", tc)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
			t.Fatalf("output after %v: %q, %v", tc, data, err)
		}
	}
}

func TestRenameatPaths(t *testing.T) {
	if from := os.Getenv("X9_RENAME_FROM"); from != "" {
		openDir := func(path string) int {
			fd, err := syscall.Open(path, syscall.O_DIRECTORY|syscall.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = syscall.Close(fd) })
			return fd
		}
		if err := syscall.Renameat(openDir(from), "old", openDir(os.Getenv("X9_RENAME_TO")), "new"); err != syscall.ENOENT {
			t.Fatal(err)
		}
		return
	}
	from, to := t.TempDir(), t.TempDir()
	t.Setenv("X9_RENAME_FROM", from)
	t.Setenv("X9_RENAME_TO", to)
	for _, path := range []string{from + "/old", to + "/new"} {
		got := traceOutput(t, []string{os.Args[0], "-test.run=^TestRenameatPaths$"}, options{follow: true, filter: "trace=renameat", paths: map[string]bool{path: true}}, 0)
		if !strings.Contains(got, "renameat(") {
			t.Fatalf("missing renameat for %s: %q", path, got)
		}
	}
}

func TestTraceTimedWrite(t *testing.T) {
	output := traceOutput(t, []string{"/bin/sh", "-c", "printf abcdef"}, options{
		filter: "trace=write", preview: 3, timing: true, minDuration: time.Nanosecond, json: true,
	}, 0)
	var got jsonCall
	if err := json.Unmarshal([]byte(output), &got); err != nil {
		t.Fatalf("decode trace %q: %v", output, err)
	}
	if got.Error != "" || got.DurationNS == nil || *got.DurationNS < 1 || len(got.Args) != 3 || got.Args[1].Value != `"abc"...` {
		t.Fatalf("unexpected timed write: %s", output)
	}
}

func TestTraceSummaryDuration(t *testing.T) {
	got := traceOutput(t, []string{"/bin/sh", "-c", "cat /dev/null"}, options{
		summary: true, follow: true, filter: "trace=openat",
	}, 0)
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "openat ") {
		t.Fatalf("unexpected filtered summary %q", got)
	}
	total := strings.Fields(lines[2])
	if len(total) != 6 || total[0] != "total" || total[4] != "100.0" {
		t.Fatalf("unexpected total %q", lines[2])
	}
	if _, err := time.ParseDuration(total[3]); err != nil {
		t.Fatal(err)
	}
}

func TestPathSummary(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/selected"
	if err := os.WriteFile(path, []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	output := traceOutput(t, []string{"/bin/sh", "-c", `cd "$1" && exec cat ./selected /dev/null`, "sh", dir}, options{
		paths: map[string]bool{path: true}, filter: "trace=openat,close", summary: true, json: true,
	}, 0)
	var got struct {
		Syscalls map[string]totals `json:"syscalls"`
		Total    totals            `json:"total"`
	}
	if err := json.Unmarshal([]byte(output), &got); err != nil {
		t.Fatal(err)
	}
	if got.Syscalls["openat"].Calls != 1 || got.Syscalls["close"].Calls != 1 || got.Total.Calls != 2 || got.Total.Errors != 0 {
		t.Fatalf("unexpected path summary %s", output)
	}
}

func TestTraceInitialExec(t *testing.T) {
	args := []string{"/bin/true"}
	opts := options{filter: "trace=execve"}
	if got := traceOutput(t, args, opts, 0); got != `execve(filename="/bin/true", argv=["/bin/true"], envp=?) = 0`+"\n" {
		t.Fatalf("initial exec %q", got)
	}
	opts.raw = true
	if got := traceOutput(t, args, opts, 0); got != "execve(filename=?, argv=?, envp=?) = 0\n" {
		t.Fatalf("raw initial exec %q", got)
	}
}

func TestTraceUnfinishedExit(t *testing.T) {
	args := []string{"/bin/sh", "-c", "exit 7"}
	opts := options{filter: "trace=exit_group"}
	if got := traceOutput(t, args, opts, 7); got != "exit_group(error_code=0x7) = ?\n" {
		t.Fatalf("unfinished exit %q", got)
	}
	opts.json = true
	got := traceOutput(t, args, opts, 7)
	if !strings.Contains(got, `"result":null`) || strings.Contains(got, `"error"`) {
		t.Fatalf("unfinished JSON %q", got)
	}
}

func TestTraceArgvTruncation(t *testing.T) {
	for _, n := range []int{63, 64} {
		// argv[0] counts towards the 64-entry limit
		command := "exec /bin/true" + strings.Repeat(" arg", n)
		got := traceOutput(t, []string{"/bin/sh", "-c", command}, options{filter: "trace=execve"}, 0)
		if strings.Count(got, "execve(") != 2 || !strings.HasSuffix(got, ") = 0\n") {
			t.Fatalf("unexpected exec result %q", got)
		}
		if !strings.Contains(got, `argv=["/bin/true", "arg"`) || strings.Contains(got, `, "..."], envp=`) != (n == 64) {
			t.Fatalf("%d arguments: %q", n, got)
		}
	}
}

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

	if traceOutput(t, nil, options{pid: cmd.Process.Pid}, 5) == "" {
		t.Fatal("attached trace produced no syscalls")
	}
}

// park two threads on a pipe so attach meets a thread group
func TestTraceeThreadHelper(t *testing.T) {
	if os.Getenv("X9_TRACEE_THREADS") != "1" {
		t.Skip("helper for TestTraceAttachThreads")
	}

	// keep the leader here for the exit status
	runtime.LockOSThread()

	var fds [2]int
	if err := syscall.Pipe2(fds[:], 0); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			// blocking read = own OS thread
			var buf [1]byte
			_, _ = syscall.Read(fds[0], buf[:])
			// fresh call so attach names this thread
			_ = syscall.Getpid()
		})
	}

	time.Sleep(3 * time.Second)
	_ = syscall.Close(fds[1])
	wg.Wait()
	os.Exit(7)
}

// tasks of pid blocked in read (syscall 0 on amd64)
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

	pid := cmd.Process.Pid
	deadline := time.Now().Add(2 * time.Second)
	for blockedReaders(pid) < 2 {
		if time.Now().After(deadline) {
			t.Skip("tracee did not start two blocked threads")
		}
		time.Sleep(10 * time.Millisecond)
	}

	output := traceOutput(t, nil, options{pid: pid, json: true, filter: "trace=close,getpid"}, 7)
	tids := map[int]bool{}
	for line := range strings.SplitSeq(strings.TrimSuffix(output, "\n"), "\n") {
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
		t.Fatalf("attach traced %d threads, want at least 2, output %q", len(tids), output)
	}
}

func TestFormatCallArgv(t *testing.T) {
	c := &call{number: 322, args: [6]uint64{1, 2, 0xdead}, quoted: map[int]string{1: "/bin/true"}, argv: []string{"/bin/true", "--", "flag"}}
	got := formatCall(palette{}, 42, c, 0, false, options{})
	want := `execveat(dfd=0x1, filename="/bin/true", argv=["/bin/true", "--", "flag"], envp=0x0, flags=0x0) = 0`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatCall(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{1, 2}, quoted: map[int]string{1: "/missing"}}
	got := formatCall(palette{}, 42, c, -2, true, options{follow: true})
	if !strings.HasPrefix(got, "[42] openat(dfd=0x1, filename=\"/missing\",") || !strings.HasSuffix(got, "= -2 ENOENT (no such file or directory)") {
		t.Fatalf("unexpected output %q", got)
	}
}

func TestFormatCallArgvFallback(t *testing.T) {
	unreadable := &call{number: 59, args: [6]uint64{0xdead, 0xdead}, quoted: map[int]string{}}
	got := formatCall(palette{}, 42, unreadable, -14, true, options{})
	want := `execve(filename=0xdead, argv=0xdead, envp=0x0) = -14 EFAULT (bad address)`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	empty := &call{number: 59, args: [6]uint64{0xdead}, quoted: map[int]string{}, argv: []string{}}
	if got := formatCall(palette{}, 42, empty, 0, false, options{}); !strings.Contains(got, "execve(filename=0xdead, argv=[],") {
		t.Fatalf("null argv not rendered as empty list %q", got)
	}
}

func TestFormatCallPalette(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{1, 2}, quoted: map[int]string{1: "/missing"}}
	p := palette{dim: "<dim>", args: [3]string{"<a0>", "<a1>", "<a2>"}, ok: "<ok>", err: "<err>"}
	got := formatCall(p, 42, c, -2, true, options{follow: true})
	want := `<dim>[42]` + reset + ` openat` + `<dim>(` + reset +
		`<dim>dfd=` + reset + `<a0>0x1` + reset + `<dim>, ` + reset +
		`<dim>filename=` + reset + `<a1>"/missing"` + reset + `<dim>, ` + reset +
		`<dim>flags=` + reset + `<a2>O_RDONLY` + reset + `<dim>, ` + reset +
		`<dim>mode=` + reset + `<a0>0x0` + reset +
		`<dim>)` + reset + `<dim> = ` + reset + `<err>-2 ENOENT (no such file or directory)` + reset
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if success := formatCall(p, 42, &call{number: 257, args: [6]uint64{}}, 0, false, options{}); !strings.Contains(success, "= "+reset+"<ok>0"+reset) {
		t.Fatalf("success not marked green %q", success)
	}
}

func TestFormatCallMultiline(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{0xffffffffffffff9c, 0x1, syscall.O_RDONLY | syscall.O_CLOEXEC}, quoted: map[int]string{1: "/etc/ld.so.cache"}}
	want := "openat(\n" +
		"  dfd = AT_FDCWD,\n" +
		"  filename = \"/etc/ld.so.cache\",\n" +
		"  flags = O_RDONLY|O_CLOEXEC,\n" +
		"  mode = 0x0\n" +
		") = 3"
	if got := formatCall(palette{}, 42, c, 3, false, options{multiline: true}); got != want {
		t.Fatalf("multiline got %q, want %q", got, want)
	}

	single := `openat(dfd=AT_FDCWD, filename="/etc/ld.so.cache", flags=O_RDONLY|O_CLOEXEC, mode=0x0) = 3`
	if got := formatCall(palette{}, 42, c, 3, false, options{}); got != single {
		t.Fatalf("single line got %q, want %q", got, single)
	}
}

func TestSymbolicArgs(t *testing.T) {
	openat := &call{number: 257, args: [6]uint64{0xffffffffffffff9c, 0x1, syscall.O_RDONLY | syscall.O_CLOEXEC}}
	got := formatCall(palette{}, 42, openat, 0, false, options{})
	if !strings.Contains(got, "dfd=AT_FDCWD") || !strings.Contains(got, "flags=O_RDONLY|O_CLOEXEC") {
		t.Fatalf("missing symbolic values %q", got)
	}

	// dirfd is an int, upper half may be zero
	short := &call{number: 257, args: [6]uint64{0xffffff9c, 0x1, syscall.O_RDONLY}}
	if got := formatCall(palette{}, 42, short, 0, false, options{}); !strings.Contains(got, "dfd=AT_FDCWD") {
		t.Fatalf("32 bit dirfd not symbolic %q", got)
	}

	unknown := &call{number: 257, args: [6]uint64{0, 0x1, 0x80000000}}
	if got := formatCall(palette{}, 42, unknown, 0, false, options{}); !strings.Contains(got, "flags=0x80000000") {
		t.Fatalf("unknown flags not left raw %q", got)
	}

	reader := &call{number: 0, args: [6]uint64{0xffffffffffffff9c}}
	if got := formatCall(palette{}, 42, reader, -9, true, options{}); !strings.Contains(got, "read(fd=0xffffffffffffff9c,") {
		t.Fatalf("unexpected read rendering %q", got)
	}

	if got := formatCall(palette{}, 42, &call{number: 999, args: [6]uint64{1}}, 0, false, options{}); got != "syscall_999(0x1, 0x0, 0x0, 0x0, 0x0, 0x0) = 0" {
		t.Fatalf("unknown syscall shape changed %q", got)
	}

	rename := &call{number: 264, args: [6]uint64{0xffffff9c, 0xdead, 0xffffff9c, 0xbeef}, quoted: map[int]string{1: "/old", 3: "/new"}}
	if got := formatCall(palette{}, 42, rename, 0, false, options{}); !strings.Contains(got, `olddfd=AT_FDCWD, oldname="/old", newdfd=AT_FDCWD, newname="/new"`) {
		t.Fatalf("renameat values not symbolic %q", got)
	}
}

func TestTraceJSONLines(t *testing.T) {
	output := traceOutput(t, []string{"/bin/true"}, options{json: true}, 0)
	openat := false
	for line := range strings.SplitSeq(strings.TrimSuffix(output, "\n"), "\n") {
		var got jsonCall
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("decode line %q: %v", line, err)
		}
		if got.Syscall == "openat" && len(got.Args) > 0 && got.Args[0].Value == "AT_FDCWD" {
			openat = true
		}
	}
	if !openat {
		t.Fatalf("no openat with AT_FDCWD in trace %q", output)
	}
}

func TestFormatJSONCall(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{0xffffffffffffff9c, 2, syscall.O_RDONLY}, quoted: map[int]string{1: "/missing"}}
	got, err := json.Marshal(jsonCallFor(42, c, -2, true, false))
	if err != nil {
		t.Fatal(err)
	}

	want := `{"pid":42,"syscall":"openat","args":[{"name":"dfd","value":"AT_FDCWD"},{"name":"filename","value":"\"/missing\""},{"name":"flags","value":"O_RDONLY"},{"name":"mode","value":"0x0"}],"result":-2,"error":"ENOENT (no such file or directory)"}`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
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

	// both accmode bits set = invalid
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
		{"mmap", 3, 0x03, "MAP_SHARED_VALIDATE"},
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
	if got := formatCall(palette{}, 42, c, 3, false, options{}); got != want {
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
