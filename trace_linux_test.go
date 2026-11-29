//go:build linux

package main

import (
	"syscall"
	"testing"
)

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

func TestExitCode(t *testing.T) {
	if got := exitCode(syscall.WaitStatus(7 << 8)); got != 7 {
		t.Fatalf("exit status got %d", got)
	}
	if got := exitCode(syscall.WaitStatus(syscall.SIGTERM)); got != 143 {
		t.Fatalf("signal status got %d", got)
	}
}
