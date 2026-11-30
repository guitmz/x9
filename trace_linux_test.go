//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// skipIfPtraceDenied skips a live trace when the kernel or a policy denies ptrace.
func skipIfPtraceDenied(t *testing.T, err error) {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("ptrace is unavailable")
	}
}

// TestTraceeHelper runs inside the traced test binary so tracer and tracee share bitness.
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

	// trace starts the child from the current environment, so the marker reaches it
	t.Setenv("X9_TRACEE", "1")

	var output bytes.Buffer
	code, err := trace([]string{self, "-test.run=TestTraceeHelper"}, options{
		filter: "trace=openat",
		follow: true, // the Go tracee runs on runtime threads the tracer must follow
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

// TestTraceeExecHelper execs the test binary from a worker thread so the kernel reports the exec under a new leader tid.
func TestTraceeExecHelper(t *testing.T) {
	if os.Getenv("X9_TRACEE_EXEC") != "1" {
		t.Skip("helper for TestTraceWorkerExec")
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// one P keeps the exec goroutine off the leader until the leader blocks
	runtime.GOMAXPROCS(1)
	go func() {
		if err := syscall.Exec(self, []string{self, "-test.run=TestTraceeHelper"}, os.Environ()); err != nil {
			os.Exit(1)
		}
	}()

	// a blocking read parks the leader in the kernel so the goroutine execs from another thread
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

	// the helper execs the test binary again, which runs the exit 7 helper
	t.Setenv("X9_TRACEE_EXEC", "1")
	t.Setenv("X9_TRACEE", "1")

	var output bytes.Buffer
	code, err := trace([]string{self, "-test.run=TestTraceeExecHelper"}, options{
		filter: "trace=execve",
		follow: true, // the Go tracee runs on runtime threads the tracer must follow
		output: &output,
	})
	skipIfPtraceDenied(t, err)

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v, output %q", code, err, output.String())
	}
}

func TestReadStrings(t *testing.T) {
	if got := readStrings(0, 0); got == nil || len(got) != 0 {
		t.Fatalf("null argv got %v", got)
	}
	// an unreachable pointer array means the real pointer should stay visible
	if got := readStrings(0, 1); got != nil {
		t.Fatalf("unreadable argv vector got %v", got)
	}
}

func TestDecodeTablesIgnoreUnknownSyscall(t *testing.T) {
	// tables are keyed by name so a number with no name decodes nothing on any arch
	name := syscallName(^uint64(0))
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

	// unknown bits and an empty set with no zero name stay raw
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
	// an errno outside the table falls back to the kernel message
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
	c := &call{number: 59, args: [6]uint64{0xdead, 0xbeef, 1, 2, 3, 4}, paths: map[int]string{0: "/bin/true"}, argv: []string{"/bin/true"}}
	want := []string{"0xdead", "0xbeef", "0x1", "0x2", "0x3", "0x4"}
	if got := argValues("execve", c, true); !slices.Equal(got, want) {
		t.Fatalf("raw values got %q, want %q", got, want)
	}

	decoded := argValues("execve", c, false)
	if decoded[0] != `"/bin/true"` || decoded[1] != `["/bin/true"]` {
		t.Fatalf("decoded values got %q", decoded)
	}
}

func TestRawError(t *testing.T) {
	c := &call{number: 9999, args: [6]uint64{1, 2}}
	got := formatCallWith(palette{}, 1, c, -2, true, false, true, false)
	want := "syscall_9999(0x1, 0x2, 0x0, 0x0, 0x0, 0x0) = -2"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if call := jsonCallFor(1, c, -2, true, true); call.Error != "2" {
		t.Fatalf("raw error field got %q", call.Error)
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
	// -Z wins when both filters are given
	if run(options{failed: true, passing: true}, true) == "" {
		t.Fatal("failed call filtered by -Z with -z")
	}
	if run(options{failed: true, passing: true}, false) != "" {
		t.Fatal("passing call kept with -Z and -z")
	}

	// a call dropped by the filter must also stay out of the summary counts
	counts := map[string]totals{}
	var out bytes.Buffer
	if err := reportCall(options{passing: true, summary: true, output: &out}, 1, c, 0, true, counts, now); err != nil {
		t.Fatal(err)
	}
	if len(counts) != 0 {
		t.Fatalf("filtered failed call counted %v", counts)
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
	read := &call{name: "read", args: [6]uint64{0, 0xdead, 100}}
	for _, tc := range []struct {
		name   string
		c      *call
		result int64
		want   int64
		marker bool
	}{
		{"read result zero", read, 0, 0, false},
		{"read result negative", read, -1, 0, false},
		{"read short", read, 8, 8, false},
		{"read over cap", read, 100, previewSize, true},
		{"write claim", &call{name: "write", args: [6]uint64{1, 0xdead, 5}}, 5, 5, false},
		{"write zero", &call{name: "write", args: [6]uint64{1, 0xdead}}, 0, 0, false},
		{"write over cap", &call{name: "write", args: [6]uint64{1, 0xdead, 100}}, 100, previewSize, true},
		{"write negative", &call{name: "write", args: [6]uint64{1, 0xdead, ^uint64(0)}}, 0, 0, false},
		{"not a buffer call", &call{name: "close"}, 0, 0, false},
	} {
		got, marker := previewCount(tc.c, tc.result)
		if got != tc.want || marker != tc.marker {
			t.Fatalf("%s got %d, %v, want %d, %v", tc.name, got, marker, tc.want, tc.marker)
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
