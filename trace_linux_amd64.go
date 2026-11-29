//go:build linux && amd64

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type call struct {
	number uint64
	args   [6]uint64
	paths  map[int]string
	argv   []string
	start  time.Time
}

type task struct {
	call    *call
	stopped bool
	newborn bool
}

type totals struct {
	count, failed int
	duration      time.Duration
}

func trace(args []string, opts options) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	pid := opts.pid
	if pid == 0 {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
		if err := cmd.Start(); err != nil {
			return 1, err
		}

		pid = cmd.Process.Pid
		defer func() {
			_ = cmd.Process.Release()
		}()
	} else if err := syscall.PtraceAttach(pid); err != nil {
		return 1, fmt.Errorf("attach to %d: %w", pid, err)
	}

	tasks := map[int]*task{pid: {}}
	dead := map[int]bool{}
	defer func() {
		for tid, t := range tasks {
			if t.stopped {
				_ = syscall.PtraceDetach(tid)
			}
		}
	}()

	var status syscall.WaitStatus
	for {
		_, err := syscall.Wait4(pid, &status, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 1, err
		}
		break
	}

	if status.Exited() || status.Signaled() {
		delete(tasks, pid)
		return exitCode(status), nil
	}

	if !status.Stopped() {
		return 1, fmt.Errorf("unexpected initial wait status %v", status)
	}

	tasks[pid].stopped = true
	flags := syscall.PTRACE_O_TRACESYSGOOD | syscall.PTRACE_O_TRACEEXEC
	if opts.follow {
		flags |= syscall.PTRACE_O_TRACECLONE | syscall.PTRACE_O_TRACEFORK | syscall.PTRACE_O_TRACEVFORK
	}
	if err := syscall.PtraceSetOptions(pid, flags); err != nil {
		return 1, err
	}
	if err := syscall.PtraceSyscall(pid, 0); err != nil {
		return 1, err
	}
	tasks[pid].stopped = false

	counts := map[string]totals{}
	rootCode := 0
	for len(tasks) > 0 {
		tid, err := syscall.Wait4(-1, &status, syscall.WALL, nil)
		if err == syscall.EINTR {
			continue
		}

		if err != nil {
			return 1, err
		}

		t := tasks[tid]
		if t == nil {
			if !status.Stopped() {
				continue
			}
			// the initial stop can be reaped before the parent fork event names the child
			t = &task{newborn: true}
			tasks[tid] = t
		}

		if status.Exited() || status.Signaled() {
			if tid == pid {
				rootCode = exitCode(status)
			}
			dead[tid] = true
			delete(tasks, tid)
			continue
		}

		if !status.Stopped() {
			continue
		}

		t.stopped = true
		sig := 0
		cause := status.TrapCause()
		switch {
		case cause == syscall.PTRACE_EVENT_CLONE || cause == syscall.PTRACE_EVENT_FORK || cause == syscall.PTRACE_EVENT_VFORK:
			child, err := syscall.PtraceGetEventMsg(tid)
			if err != nil {
				return 1, err
			}

			if !dead[int(child)] && tasks[int(child)] == nil {
				tasks[int(child)] = &task{newborn: true}
			}
		case cause == syscall.PTRACE_EVENT_EXEC:
			// a successful execve reports this event in place of its syscall exit
			if t.call != nil {
				if err := reportCall(opts, tid, t.call, 0, false, counts); err != nil {
					return 1, err
				}
				t.call = nil
			}
		case cause > 0:
		case status.StopSignal() == syscall.SIGTRAP|0x80:
			var info [88]byte
			_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, 0x420e, uintptr(tid), uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0)
			if errno != 0 {
				return 1, fmt.Errorf("read syscall information: %w", errno)
			}

			switch info[0] {
			case 1:
				c := &call{number: binary.LittleEndian.Uint64(info[24:32]), paths: map[int]string{}, start: time.Now()}
				for i := range c.args {
					c.args[i] = binary.LittleEndian.Uint64(info[32+i*8:])
				}

				for _, i := range pathArgs[c.number] {
					c.paths[i] = readString(tid, c.args[i])
				}

				if i, ok := argvArgs[c.number]; ok {
					// envp stays a raw pointer, its size is unbounded and rarely useful
					c.argv = readStrings(tid, c.args[i])
				}
				t.call = c
			case 2:
				if t.call != nil {
					result := int64(binary.LittleEndian.Uint64(info[24:32]))
					if err := reportCall(opts, tid, t.call, result, info[32] != 0, counts); err != nil {
						return 1, err
					}
					t.call = nil
				}
			}
		case t.newborn && status.StopSignal() == syscall.SIGSTOP:
			t.newborn = false
		default:
			// group stop signals are re-raised here, add suppression if external stops must pass through
			sig = int(status.StopSignal())
		}
		if err := syscall.PtraceSyscall(tid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
			return 1, err
		}
		t.stopped = false
	}
	if opts.summary {
		names := make([]string, 0, len(counts))
		for name := range counts {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			c := counts[name]
			if _, err := fmt.Fprintf(opts.output, "%s  calls %d  errors %d  %s\n", name, c.count, c.failed, c.duration); err != nil {
				return 1, err
			}
		}
	}
	return rootCode, nil
}

func reportCall(opts options, tid int, c *call, result int64, failed bool, counts map[string]totals) error {
	name := syscallName(c.number)
	if !matches(opts.filter, name) || (opts.failed && !failed) {
		return nil
	}
	if opts.summary {
		total := counts[name]
		total.count++
		if failed {
			total.failed++
		}
		total.duration += time.Since(c.start)

		counts[name] = total
		return nil
	}
	_, err := fmt.Fprintln(opts.output, formatCallWith(opts.palette(), tid, c, result, failed, opts.follow))
	return err
}

// palette returns the escape codes for terminal output, or the zero value for plain text.
func (o options) palette() palette {
	if !o.colour {
		return palette{}
	}
	return palette{
		dim:  "\x1b[2m",
		args: [3]string{"\x1b[34m", "\x1b[33m", "\x1b[32m"},
		ok:   "\x1b[32m",
		err:  "\x1b[31m",
	}
}

func matches(filter, name string) bool {
	if filter == "" {
		return true
	}

	for _, item := range strings.Split(strings.TrimPrefix(filter, "trace="), ",") {
		if item == name {
			return true
		}
	}
	return false
}

func readString(pid int, addr uint64) string {
	if addr == 0 {
		return ""
	}

	var data []byte
	for len(data) < 256 {
		var word [8]byte
		n, err := syscall.PtracePeekData(pid, uintptr(addr)+uintptr(len(data)), word[:])
		if err != nil || n == 0 {
			break
		}

		for _, b := range word[:n] {
			if b == 0 {
				return string(data)
			}
			data = append(data, b)
		}
	}
	return string(data)
}

func readStrings(pid int, addr uint64) []string {
	if addr == 0 {
		return []string{}
	}

	list := make([]string, 0, 8)
	for i := 0; i < 64; i++ {
		var word [8]byte
		n, err := syscall.PtracePeekData(pid, uintptr(addr)+uintptr(i*8), word[:])
		if err != nil || n != 8 {
			if i == 0 {
				return nil
			}
			break
		}

		ptr := binary.LittleEndian.Uint64(word[:])
		if ptr == 0 {
			break
		}
		list = append(list, readString(pid, ptr))
	}
	return list
}

var argvArgs = map[uint64]int{59: 1, 322: 2}

var pathArgs = map[uint64][]int{
	2: {0}, 4: {0}, 6: {0}, 21: {0}, 59: {0}, 80: {0}, 82: {0, 1}, 83: {0}, 84: {0}, 87: {0}, 89: {0},
	257: {1}, 262: {1}, 263: {1}, 267: {1}, 322: {1}, 332: {1}, 437: {1},
}

var syscallNames = map[uint64]string{
	0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat", 6: "lstat", 7: "poll", 8: "lseek", 9: "mmap",
	10: "mprotect", 11: "munmap", 12: "brk", 13: "rt_sigaction", 14: "rt_sigprocmask", 15: "rt_sigreturn", 16: "ioctl",
	17: "pread64", 18: "pwrite64", 19: "readv", 20: "writev", 21: "access", 22: "pipe", 23: "select", 24: "sched_yield",
	32: "dup", 33: "dup2", 35: "nanosleep", 39: "getpid", 41: "socket", 42: "connect", 43: "accept", 44: "sendto", 45: "recvfrom",
	46: "sendmsg", 47: "recvmsg", 48: "shutdown", 49: "bind", 50: "listen", 51: "getsockname", 52: "getpeername", 53: "socketpair",
	54: "setsockopt", 55: "getsockopt", 56: "clone", 57: "fork", 58: "vfork", 59: "execve", 60: "exit", 61: "wait4", 62: "kill", 63: "uname",
	72: "fcntl", 79: "getcwd", 80: "chdir", 82: "rename", 83: "mkdir", 84: "rmdir", 87: "unlink", 89: "readlink", 96: "gettimeofday",
	102: "getuid", 104: "getgid", 107: "geteuid", 108: "getegid", 131: "sigaltstack", 158: "arch_prctl", 186: "gettid", 202: "futex",
	217: "getdents64", 218: "set_tid_address", 228: "clock_gettime", 231: "exit_group", 232: "epoll_wait", 233: "epoll_ctl",
	257: "openat", 262: "newfstatat", 263: "unlinkat", 267: "readlinkat", 273: "set_robust_list", 291: "epoll_create1", 292: "dup3", 293: "pipe2",
	302: "prlimit64", 318: "getrandom", 322: "execveat", 332: "statx", 334: "rseq", 435: "clone3", 436: "close_range", 437: "openat2",
}

func syscallName(number uint64) string {
	if name := syscallNames[number]; name != "" {
		return name
	}
	return fmt.Sprintf("syscall_%d", number)
}

type palette struct {
	dim, name string
	args      [3]string
	ok, err   string
}

const reset = "\x1b[0m"

func (p palette) wrap(style, text string) string {
	if style == "" {
		return text
	}
	return style + text + reset
}

// argStyle cycles through three styles so neighbouring argument values differ.
func (p palette) argStyle(i int) string {
	return p.args[i%len(p.args)]
}

func formatCall(pid int, c *call, result int64, failed, showPID bool) string {
	return formatCallWith(palette{}, pid, c, result, failed, showPID)
}

func formatCallWith(p palette, pid int, c *call, result int64, failed, showPID bool) string {
	args := make([]string, len(c.args))
	for i, arg := range c.args {
		args[i] = fmt.Sprintf("%#x", arg)
		if path, ok := c.paths[i]; ok && path != "" {
			args[i] = fmt.Sprintf("%q", path)
		}
	}

	if i, ok := argvArgs[c.number]; ok && c.argv != nil {
		quoted := make([]string, len(c.argv))
		for j, arg := range c.argv {
			quoted[j] = fmt.Sprintf("%q", arg)
		}
		args[i] = "[" + strings.Join(quoted, ", ") + "]"
	}

	for i := range args {
		args[i] = p.wrap(p.argStyle(i), args[i])
	}

	line := p.wrap(p.name, syscallName(c.number)) + p.wrap(p.dim, "(") +
		strings.Join(args, p.wrap(p.dim, ", ")) + p.wrap(p.dim, ")") + p.wrap(p.dim, " = ")
	text := fmt.Sprintf("%d", result)
	style := p.ok
	if failed {
		style = p.err
		if result < 0 && result >= -4095 {
			text += " (" + syscall.Errno(-result).Error() + ")"
		}
	}

	line += p.wrap(style, text)
	if showPID {
		line = p.wrap(p.dim, fmt.Sprintf("[%d]", pid)) + " " + line
	}
	return line
}

func exitCode(status syscall.WaitStatus) int {
	if status.Signaled() {
		return 128 + int(status.Signal())
	}
	return status.ExitStatus()
}
