//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

func TestTraceCommand(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", "cat /dev/null; exit 7"}, options{
		follow: true,
		filter: "trace=openat",
		output: &output,
	})
	if errors.Is(err, syscall.EPERM) {
		t.Skip("ptrace is unavailable")
	}

	if err != nil || code != 7 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if !strings.Contains(output.String(), `"/dev/null"`) {
		t.Fatalf("missing child open in trace %q", output.String())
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
	if errors.Is(err, syscall.EPERM) {
		t.Skip("ptrace is unavailable")
	}

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	want := regexp.MustCompile(`(?m)^openat  calls \d+  errors \d+  (0s|\d+(\.\d+)?(ns|µs|ms|s))$`)
	if !want.MatchString(output.String()) {
		t.Fatalf("unexpected summary in trace %q", output.String())
	}
}

func TestTraceExecResult(t *testing.T) {
	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", "exec /bin/true"}, options{
		filter: "trace=execve",
		output: &output,
	})
	if errors.Is(err, syscall.EPERM) {
		t.Skip("ptrace is unavailable")
	}

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	got := output.String()
	if strings.Count(got, "execve(") != 1 || !strings.Contains(got, ") = 0\n") {
		t.Fatalf("unexpected exec result in trace %q", got)
	}

	if !strings.Contains(got, `["/bin/true"]`) {
		t.Fatalf("missing exec argv in trace %q", got)
	}
}

func TestTraceArgvTruncation(t *testing.T) {
	// the initial exec is not traced, so the shell must exec a long argv itself
	command := "exec /bin/true" + strings.Repeat(" arg", 70)

	var output bytes.Buffer
	code, err := trace([]string{"/bin/sh", "-c", command}, options{
		filter: "trace=execve",
		output: &output,
	})
	if errors.Is(err, syscall.EPERM) {
		t.Skip("ptrace is unavailable")
	}

	if err != nil || code != 0 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if got := output.String(); !strings.Contains(got, `, "..."], envp=`) {
		t.Fatalf("long argv not marked as truncated in trace %q", got)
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
	if errors.Is(err, syscall.EPERM) {
		t.Skip("ptrace is unavailable")
	}

	if err != nil || code != 5 {
		t.Fatalf("trace returned %d and %v", code, err)
	}

	if output.Len() == 0 {
		t.Fatal("attached trace produced no syscalls")
	}
}

func TestFormatCallArgv(t *testing.T) {
	c := &call{number: 322, args: [6]uint64{1, 2, 0xdead}, paths: map[int]string{1: "/bin/true"}, argv: []string{"/bin/true", "--", "flag"}}
	got := formatCall(42, c, 0, false, false)
	want := `execveat(dfd=0x1, filename="/bin/true", argv=["/bin/true", "--", "flag"], envp=0x0, flags=0x0, 0x0) = 0`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatCall(t *testing.T) {
	c := &call{number: 257, args: [6]uint64{1, 2}, paths: map[int]string{1: "/missing"}}
	got := formatCall(42, c, -2, true, true)
	if !strings.HasPrefix(got, "[42] openat(dfd=0x1, filename=\"/missing\",") || !strings.HasSuffix(got, "= -2 (no such file or directory)") {
		t.Fatalf("unexpected output %q", got)
	}
}

func TestFormatCallArgvFallback(t *testing.T) {
	unreadable := &call{number: 59, args: [6]uint64{0xdead, 0xdead}, paths: map[int]string{}}
	got := formatCall(42, unreadable, -14, true, false)
	want := `execve(filename=0xdead, argv=0xdead, envp=0x0, 0x0, 0x0, 0x0) = -14 (bad address)`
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
	got := formatCallWith(p, 42, c, -2, true, true)
	want := `<dim>[42]` + reset + ` openat` + `<dim>(` + reset +
		`<dim>dfd=` + reset + `<a0>0x1` + reset + `<dim>, ` + reset +
		`<dim>filename=` + reset + `<a1>"/missing"` + reset + `<dim>, ` + reset +
		`<dim>flags=` + reset + `<a2>O_RDONLY` + reset + `<dim>, ` + reset +
		`<dim>mode=` + reset + `<a0>0x0` + reset + `<dim>, ` + reset +
		`<a1>0x0` + reset + `<dim>, ` + reset + `<a2>0x0` + reset +
		`<dim>)` + reset + `<dim> = ` + reset + `<err>-2 (no such file or directory)` + reset
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if plain := formatCallWith(palette{}, 42, c, -2, true, true); plain != formatCall(42, c, -2, true, true) {
		t.Fatalf("plain palette changed output %q", plain)
	}

	if success := formatCallWith(p, 42, &call{number: 257, args: [6]uint64{}}, 0, false, false); !strings.Contains(success, "= "+reset+"<ok>0"+reset) {
		t.Fatalf("success not marked green %q", success)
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

func TestOpenFlagsSync(t *testing.T) {
	for value, want := range map[uint64]string{
		syscall.O_SYNC:  "O_RDONLY|O_SYNC",
		syscall.O_DSYNC: "O_RDONLY|O_DSYNC",
	} {
		got, ok := openFlags(value)
		if !ok || got != want {
			t.Fatalf("openFlags(%#x) = %q, %v, want %q", value, got, ok, want)
		}
	}
}
