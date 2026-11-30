//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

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
	if errors.Is(err, syscall.EPERM) {
		t.Skip("ptrace is unavailable")
	}

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if !strings.Contains(output.String(), `"/dev/null"`) {
		t.Fatalf("missing helper open in trace %q", output.String())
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
	if _, ok := openFlagArgs[name]; ok {
		t.Fatalf("open flags for %s", name)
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
	got := formatCallWith(palette{}, 1, c, -2, true, false, true)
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
