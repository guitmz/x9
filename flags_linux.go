//go:build linux

package main

import (
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

var signalNames = map[syscall.Signal]string{
	syscall.SIGABRT:   "SIGABRT",
	syscall.SIGALRM:   "SIGALRM",
	syscall.SIGBUS:    "SIGBUS",
	syscall.SIGCHLD:   "SIGCHLD",
	syscall.SIGCONT:   "SIGCONT",
	syscall.SIGFPE:    "SIGFPE",
	syscall.SIGHUP:    "SIGHUP",
	syscall.SIGILL:    "SIGILL",
	syscall.SIGINT:    "SIGINT",
	syscall.SIGIO:     "SIGIO",
	syscall.SIGKILL:   "SIGKILL",
	syscall.SIGPIPE:   "SIGPIPE",
	syscall.SIGPROF:   "SIGPROF",
	syscall.SIGPWR:    "SIGPWR",
	syscall.SIGQUIT:   "SIGQUIT",
	syscall.SIGSEGV:   "SIGSEGV",
	syscall.SIGSTOP:   "SIGSTOP",
	syscall.SIGSYS:    "SIGSYS",
	syscall.SIGTERM:   "SIGTERM",
	syscall.SIGTRAP:   "SIGTRAP",
	syscall.SIGTSTP:   "SIGTSTP",
	syscall.SIGTTIN:   "SIGTTIN",
	syscall.SIGTTOU:   "SIGTTOU",
	syscall.SIGURG:    "SIGURG",
	syscall.SIGUSR1:   "SIGUSR1",
	syscall.SIGUSR2:   "SIGUSR2",
	syscall.SIGVTALRM: "SIGVTALRM",
	syscall.SIGWINCH:  "SIGWINCH",
	syscall.SIGXCPU:   "SIGXCPU",
	syscall.SIGXFSZ:   "SIGXFSZ",
}

func signalName(sig syscall.Signal) string {
	if name := signalNames[sig]; name != "" {
		return name
	}
	// MIPS has SIGEMT at 7 and SIGUSR1 at 16. Other targets have SIGBUS and SIGSTKFLT.
	switch sig {
	case 7:
		return "SIGEMT"
	case 16:
		return "SIGSTKFLT"
	case 32:
		return "SIGRTMIN"
	}
	if sig > 32 {
		return "SIGRTMIN+" + strconv.Itoa(int(sig)-32)
	}
	return "SIG" + strconv.Itoa(int(sig))
}

const atFDCWD = -100

var dirfdArgs = map[string][]int{
	"open_tree": {0}, "open_tree_attr": {0}, "move_mount": {0, 2}, "mount_setattr": {0}, "fspick": {0},
	"file_getattr": {0}, "file_setattr": {0}, "getxattrat": {0}, "setxattrat": {0}, "listxattrat": {0}, "removexattrat": {0},
	"openat": {0}, "fstatat64": {0}, "mkdirat": {0}, "mknodat": {0}, "fchownat": {0}, "newfstatat": {0}, "unlinkat": {0},
	"renameat": {0, 2}, "linkat": {0, 2}, "symlinkat": {1}, "readlinkat": {0}, "fchmodat": {0},
	"faccessat": {0}, "utimensat": {0}, "fanotify_mark": {3}, "name_to_handle_at": {0}, "execveat": {0},
	"statx": {0}, "openat2": {0}, "renameat2": {0, 2}, "faccessat2": {0}, "fchmodat2": {0},
	"futimesat": {0}, "utimensat_time64": {0},
}

type bitName struct {
	bit  uint64
	name string
}

// O_SYNC includes O_DSYNC so it must come before O_DSYNC.
// an empty name masks the access mode field
var openFlagBits = []bitName{
	{syscall.O_ACCMODE, ""},
	{syscall.O_RDONLY, "O_RDONLY"},
	{syscall.O_WRONLY, "O_WRONLY"},
	{syscall.O_RDWR, "O_RDWR"},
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

var protBits = []bitName{
	{0, "PROT_NONE"},
	{syscall.PROT_READ, "PROT_READ"},
	{syscall.PROT_WRITE, "PROT_WRITE"},
	{syscall.PROT_EXEC, "PROT_EXEC"},
	{syscall.PROT_GROWSDOWN, "PROT_GROWSDOWN"},
	{syscall.PROT_GROWSUP, "PROT_GROWSUP"},
}

// no MAP_STACK/HUGETLB/32BIT, not on every 32 bit target
var mmapFlagBits = []bitName{
	{0, "MAP_FILE"},
	{0x03, "MAP_SHARED_VALIDATE"},
	{syscall.MAP_SHARED, "MAP_SHARED"},
	{syscall.MAP_PRIVATE, "MAP_PRIVATE"},
	{syscall.MAP_FIXED, "MAP_FIXED"},
	{syscall.MAP_ANONYMOUS, "MAP_ANONYMOUS"},
	{syscall.MAP_GROWSDOWN, "MAP_GROWSDOWN"},
	{syscall.MAP_DENYWRITE, "MAP_DENYWRITE"},
	{syscall.MAP_EXECUTABLE, "MAP_EXECUTABLE"},
	{syscall.MAP_LOCKED, "MAP_LOCKED"},
	{syscall.MAP_NORESERVE, "MAP_NORESERVE"},
	{syscall.MAP_POPULATE, "MAP_POPULATE"},
	{syscall.MAP_NONBLOCK, "MAP_NONBLOCK"},
}

var cloneBits = []bitName{
	{syscall.CLONE_VM, "CLONE_VM"},
	{syscall.CLONE_FS, "CLONE_FS"},
	{syscall.CLONE_FILES, "CLONE_FILES"},
	{syscall.CLONE_SIGHAND, "CLONE_SIGHAND"},
	{syscall.CLONE_PIDFD, "CLONE_PIDFD"},
	{syscall.CLONE_PTRACE, "CLONE_PTRACE"},
	{syscall.CLONE_VFORK, "CLONE_VFORK"},
	{syscall.CLONE_PARENT, "CLONE_PARENT"},
	{syscall.CLONE_THREAD, "CLONE_THREAD"},
	{syscall.CLONE_NEWNS, "CLONE_NEWNS"},
	{syscall.CLONE_SYSVSEM, "CLONE_SYSVSEM"},
	{syscall.CLONE_SETTLS, "CLONE_SETTLS"},
	{syscall.CLONE_PARENT_SETTID, "CLONE_PARENT_SETTID"},
	{syscall.CLONE_CHILD_CLEARTID, "CLONE_CHILD_CLEARTID"},
	{syscall.CLONE_DETACHED, "CLONE_DETACHED"},
	{syscall.CLONE_UNTRACED, "CLONE_UNTRACED"},
	{syscall.CLONE_CHILD_SETTID, "CLONE_CHILD_SETTID"},
	{syscall.CLONE_NEWCGROUP, "CLONE_NEWCGROUP"},
	{syscall.CLONE_NEWUTS, "CLONE_NEWUTS"},
	{syscall.CLONE_NEWIPC, "CLONE_NEWIPC"},
	{syscall.CLONE_NEWUSER, "CLONE_NEWUSER"},
	{syscall.CLONE_NEWPID, "CLONE_NEWPID"},
	{syscall.CLONE_NEWNET, "CLONE_NEWNET"},
	{syscall.CLONE_IO, "CLONE_IO"},
}

var waitBits = []bitName{
	{syscall.WNOHANG, "WNOHANG"},
	{syscall.WUNTRACED, "WUNTRACED"},
	{syscall.WCONTINUED, "WCONTINUED"},
}

// values, not bit masks
var fcntlCmds = map[uint64]string{
	syscall.F_DUPFD:         "F_DUPFD",
	syscall.F_DUPFD_CLOEXEC: "F_DUPFD_CLOEXEC",
	syscall.F_GETFD:         "F_GETFD",
	syscall.F_SETFD:         "F_SETFD",
	syscall.F_GETFL:         "F_GETFL",
	syscall.F_SETFL:         "F_SETFL",
	syscall.F_GETLK:         "F_GETLK",
	syscall.F_SETLK:         "F_SETLK",
	syscall.F_SETLKW:        "F_SETLKW",
	syscall.F_SETOWN:        "F_SETOWN",
	syscall.F_GETOWN:        "F_GETOWN",
	syscall.F_SETOWN_EX:     "F_SETOWN_EX",
	syscall.F_GETOWN_EX:     "F_GETOWN_EX",
	syscall.F_SETSIG:        "F_SETSIG",
	syscall.F_GETSIG:        "F_GETSIG",
	syscall.F_SETPIPE_SZ:    "F_SETPIPE_SZ",
	syscall.F_GETPIPE_SZ:    "F_GETPIPE_SZ",
	syscall.F_SETLEASE:      "F_SETLEASE",
	syscall.F_GETLEASE:      "F_GETLEASE",
	syscall.F_NOTIFY:        "F_NOTIFY",
}

// values, not bit masks
var archPrctlCodes = map[uint64]string{
	0x1001: "ARCH_SET_GS",
	0x1002: "ARCH_SET_FS",
	0x1003: "ARCH_GET_FS",
	0x1004: "ARCH_GET_GS",
}

type argDecode struct {
	index  int
	bits   []bitName
	values map[uint64]string
}

// amd64 arg layout
var argDecodes = map[string][]argDecode{
	"open":       {{1, openFlagBits, nil}},
	"openat":     {{2, openFlagBits, nil}},
	"mmap":       {{2, protBits, nil}, {3, mmapFlagBits, nil}},
	"mmap2":      {{2, protBits, nil}, {3, mmapFlagBits, nil}},
	"clone":      {{0, cloneBits, nil}},
	"wait4":      {{2, waitBits, nil}},
	"fcntl":      {{1, nil, fcntlCmds}},
	"arch_prctl": {{0, nil, archPrctlCodes}},
}

// s390x, flags in arg1
func init() {
	if runtime.GOARCH == "s390x" {
		argDecodes["clone"] = []argDecode{{1, cloneBits, nil}}
	}
}

func symbolicArg(name string, index int, value uint64) (string, bool) {
	// dirfd is an int, upper register half may be zero
	for _, i := range dirfdArgs[name] {
		if i == index && int32(value) == atFDCWD {
			return "AT_FDCWD", true
		}
	}

	for _, decode := range argDecodes[name] {
		if decode.index != index {
			continue
		}

		if decode.values != nil {
			if text, ok := decode.values[value]; ok {
				return text, true
			}
			return "", false
		}
		return bitNames(decode.bits, value)
	}
	return "", false
}

// false when unknown bits remain
func bitNames(bits []bitName, value uint64) (string, bool) {
	var names []string
	rest := value

	// leading empty name = field mask
	var field uint64
	if len(bits) > 0 && bits[0].name == "" {
		field = bits[0].bit
		bits = bits[1:]
	}

	if field != 0 && value&field == field {
		return "", false
	}

	zero := value == 0
	if field != 0 {
		zero = value&field == 0
	}

	for _, flag := range bits {
		if flag.bit == 0 {
			if zero {
				names = append(names, flag.name)
			}
			continue
		}

		if rest&flag.bit != flag.bit {
			continue
		}

		names = append(names, flag.name)
		rest &^= flag.bit
	}

	if rest != 0 || len(names) == 0 {
		return "", false
	}
	return strings.Join(names, "|"), true
}

// common errnos, so failures show the kernel name
var errnoNames = map[syscall.Errno]string{
	syscall.EPERM:        "EPERM",
	syscall.ENOENT:       "ENOENT",
	syscall.ESRCH:        "ESRCH",
	syscall.EINTR:        "EINTR",
	syscall.EIO:          "EIO",
	syscall.ENXIO:        "ENXIO",
	syscall.E2BIG:        "E2BIG",
	syscall.ENOEXEC:      "ENOEXEC",
	syscall.EBADF:        "EBADF",
	syscall.ECHILD:       "ECHILD",
	syscall.EAGAIN:       "EAGAIN",
	syscall.ENOMEM:       "ENOMEM",
	syscall.EACCES:       "EACCES",
	syscall.EFAULT:       "EFAULT",
	syscall.ENOTBLK:      "ENOTBLK",
	syscall.EBUSY:        "EBUSY",
	syscall.EEXIST:       "EEXIST",
	syscall.EXDEV:        "EXDEV",
	syscall.ENODEV:       "ENODEV",
	syscall.ENOTDIR:      "ENOTDIR",
	syscall.EISDIR:       "EISDIR",
	syscall.EINVAL:       "EINVAL",
	syscall.ENFILE:       "ENFILE",
	syscall.EMFILE:       "EMFILE",
	syscall.ENOTTY:       "ENOTTY",
	syscall.ETXTBSY:      "ETXTBSY",
	syscall.EFBIG:        "EFBIG",
	syscall.ENOSPC:       "ENOSPC",
	syscall.ESPIPE:       "ESPIPE",
	syscall.EROFS:        "EROFS",
	syscall.EMLINK:       "EMLINK",
	syscall.EPIPE:        "EPIPE",
	syscall.EDOM:         "EDOM",
	syscall.ERANGE:       "ERANGE",
	syscall.EDEADLK:      "EDEADLK",
	syscall.ENAMETOOLONG: "ENAMETOOLONG",
	syscall.ENOLCK:       "ENOLCK",
	syscall.ENOSYS:       "ENOSYS",
	syscall.ENOTEMPTY:    "ENOTEMPTY",
	syscall.ELOOP:        "ELOOP",
	syscall.EOPNOTSUPP:   "EOPNOTSUPP",
}

func errnoText(err syscall.Errno) string {
	if name, ok := errnoNames[err]; ok {
		return name + " (" + err.Error() + ")"
	}
	return err.Error()
}
