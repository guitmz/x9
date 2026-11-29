//go:build linux

package main

import (
	"strings"
	"syscall"
)

// atFDCWD is the dirfd value that names the working directory.
const atFDCWD = -100

var dirfdArgs = map[string][]int{
	"openat": {0}, "mkdirat": {0}, "mknodat": {0}, "fchownat": {0}, "newfstatat": {0}, "unlinkat": {0},
	"renameat": {0, 2}, "linkat": {0, 2}, "symlinkat": {1}, "readlinkat": {0}, "fchmodat": {0},
	"faccessat": {0}, "utimensat": {0}, "fanotify_mark": {3}, "name_to_handle_at": {0}, "execveat": {0},
	"statx": {0}, "openat2": {0},
}

var openFlagArgs = map[string]int{"open": 1, "openat": 2}

// O_SYNC includes O_DSYNC so it must come first.
var openFlagBits = []struct {
	bit  uint64
	name string
}{
	{syscall.O_CREAT, "O_CREAT"},
	{syscall.O_EXCL, "O_EXCL"},
	{syscall.O_NOCTTY, "O_NOCTTY"},
	{syscall.O_TRUNC, "O_TRUNC"},
	{syscall.O_APPEND, "O_APPEND"},
	{syscall.O_NONBLOCK, "O_NONBLOCK"},
	{syscall.O_SYNC, "O_SYNC"},
	{syscall.O_DSYNC, "O_DSYNC"},
	{syscall.O_ASYNC, "O_ASYNC"},
	{syscall.O_DIRECT, "O_DIRECT"},
	{syscall.O_NOFOLLOW, "O_NOFOLLOW"},
	{syscall.O_DIRECTORY, "O_DIRECTORY"},
	{syscall.O_CLOEXEC, "O_CLOEXEC"},
}

// symbolicArg names the working directory for dirfd arguments and decodes open flags.
func symbolicArg(name string, index int, value uint64) (string, bool) {
	// a dirfd is an int, so the upper half of the register can be zero
	for _, i := range dirfdArgs[name] {
		if i == index && int32(value) == atFDCWD {
			return "AT_FDCWD", true
		}
	}

	if i, ok := openFlagArgs[name]; ok && i == index {
		return openFlags(value)
	}
	return "", false
}

// openFlags spells a flag set and reports false when unknown bits remain.
func openFlags(value uint64) (string, bool) {
	var mode string
	switch value & syscall.O_ACCMODE {
	case syscall.O_RDONLY:
		mode = "O_RDONLY"
	case syscall.O_WRONLY:
		mode = "O_WRONLY"
	case syscall.O_RDWR:
		mode = "O_RDWR"
	default:
		return "", false
	}

	rest := value &^ syscall.O_ACCMODE
	names := []string{mode}
	for _, flag := range openFlagBits {
		if rest&flag.bit != flag.bit {
			continue
		}
		names = append(names, flag.name)
		rest &^= flag.bit
	}

	if rest != 0 {
		return "", false
	}
	return strings.Join(names, "|"), true
}
