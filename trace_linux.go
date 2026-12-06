//go:build linux

//go:generate go run ./gen -all -fetch

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type call struct {
	number     uint64
	args       [6]uint64
	paths      map[int]string
	fds        [6]string
	resultFD   string
	argv       []string
	buf        string
	dump       string
	start      time.Time
	synthetic  bool
	unfinished bool
}

type task struct {
	call    *call
	stopped bool
	dying   bool
	launch  bool
}

type totals struct {
	count, failed int
	duration      time.Duration
}

// launch runs in the hidden child. It stops itself so the tracer can seize it, then execs the resolved path
func launch(path string, args []string) {
	if err := syscall.Kill(os.Getpid(), syscall.SIGSTOP); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if err := syscall.Exec(path, args, os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// ptrace requests newer than the syscall package covers
const (
	ptraceSeize          = 0x4206
	ptraceInterrupt      = 0x4207
	ptraceListen         = 0x4208
	ptraceGetSyscallInfo = 0x420e
	ptraceEventStop      = 0x80
)

// ptraceCommand issues a ptrace request whose address argument is 0, data carries the seize flags
func ptraceCommand(request, pid, data uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, request, pid, 0, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func trace(args []string, opts options) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// main validates the trace= prefix, so split the filter once here
	opts.filterSet = parseFilter(opts.filter)
	known := slices.Collect(maps.Values(syscallNames))
	for name := range opts.filterSet {
		if !slices.Contains(known, name) {
			return 1, fmt.Errorf("unknown syscall %q in filter", name)
		}
	}

	pid := opts.pid
	var cmd *exec.Cmd
	if pid == 0 {
		// the launcher execs the resolved path while the typed name stays in the reported argv
		path, err := exec.LookPath(args[0])
		if err != nil {
			return 1, err
		}

		self, err := os.Executable()
		if err != nil {
			return 1, err
		}
		// the launcher stops itself so the tracer can seize it before exec
		cmd = exec.Command(self, append([]string{"__launch", path}, args...)...)
		// a quiet tracee keeps its prints out of the trace
		if opts.forward {
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			// keep tracee prints out of the JSON stream on stdout
			if opts.json && opts.output == os.Stdout {
				cmd.Stdout = os.Stderr
			}
		}

		if err := cmd.Start(); err != nil {
			return 1, err
		}

		pid = cmd.Process.Pid
		defer func() {
			_ = cmd.Process.Release()
		}()
	}

	tasks := map[int]*task{pid: {}}
	// the root exit status comes from the thread group leader, which is the launched pid in launch mode
	rootTID := pid
	// entries stay for the trace lifetime, clear them if a long follow trace of a forking server ever matters
	dead := map[int]bool{}
	defer func() {
		for tid, t := range tasks {
			if t.stopped {
				_ = syscall.PtraceDetach(tid)
			}
		}
	}()

	flags := syscall.PTRACE_O_TRACESYSGOOD | syscall.PTRACE_O_TRACEEXEC
	if opts.follow {
		flags |= syscall.PTRACE_O_TRACECLONE | syscall.PTRACE_O_TRACEFORK | syscall.PTRACE_O_TRACEVFORK
	}

	counts := map[string]totals{}
	start := time.Now()

	var status syscall.WaitStatus
	if cmd != nil {
		// reap the launcher SIGSTOP, seize the stopped child, then continue it into the exec
		for {
			_, err := syscall.Wait4(pid, &status, syscall.WUNTRACED, nil)
			if err == syscall.EINTR {
				continue
			}

			if err != nil {
				return 1, err
			}
			break
		}

		if !status.Stopped() {
			if status.Exited() || status.Signaled() {
				delete(tasks, pid)
				return exitCode(status), nil
			}
			return 1, fmt.Errorf("unexpected launcher wait status %v", status)
		}

		if err := ptraceCommand(ptraceSeize, uintptr(pid), uintptr(flags)); err != nil {
			return 1, fmt.Errorf("seize launch child: %w", err)
		}
		// the launcher's own calls up to its execve are not the user's program, so they stay hidden
		tasks[pid].launch = true

		// the launcher registers hold its own argv, so the typed command stands in and the exec event or exit reports it
		if number := syscallNumberOf("execve"); number != 0 {
			tasks[pid].call = &call{number: number, paths: map[int]string{0: args[0]}, argv: args, start: start, synthetic: true}
		}

		// the seize trap drops injected signals, so a real SIGCONT ends the group stop before the child proceeds into the exec
		if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
			return 1, err
		}

		if err := syscall.PtraceSyscall(pid, 0); err != nil {
			return 1, err
		}
		tasks[pid].stopped = false
	} else {
		// seize and interrupt every thread, then repeat until a pass finds no new tid.
		// stopped threads cannot create another, so an empty pass means the group converged
		tgid := threadGroup(pid)
		rootTID = tgid
		seized := map[int]bool{}
		for {
			var added []int
			tids, err := threadIDs(tgid)
			if err != nil {
				return 1, fmt.Errorf("list threads of %d: %w", tgid, err)
			}

			for _, tid := range tids {
				if seized[tid] {
					continue
				}

				if err := ptraceCommand(ptraceSeize, uintptr(tid), uintptr(flags)); err != nil {
					if errors.Is(err, syscall.ESRCH) {
						// the thread exited before attach reached it
						continue
					}
					return 1, fmt.Errorf("attach to thread %d: %w", tid, err)
				}

				if err := ptraceCommand(ptraceInterrupt, uintptr(tid), 0); err != nil {
					if errors.Is(err, syscall.ESRCH) {
						continue
					}
					return 1, fmt.Errorf("interrupt thread %d: %w", tid, err)
				}

				seized[tid] = true
				added = append(added, tid)
			}

			for _, tid := range added {
				var st syscall.WaitStatus
				var err error
				for {
					_, err = syscall.Wait4(tid, &st, 0, nil)
					if err != syscall.EINTR {
						break
					}
				}

				if err != nil || !st.Stopped() {
					// the thread left the group before its interrupt stop could be reaped
					continue
				}

				tasks[tid] = &task{stopped: true}
			}

			if len(added) == 0 {
				break
			}
		}

		// a vanished pid leaves no task to seize, so name it instead of tracing nothing
		if len(seized) == 0 {
			return 1, fmt.Errorf("attach to %d: no such process", pid)
		}

		// every thread is stopped now, resume them under the options set at seize
		for tid, t := range tasks {
			if err := syscall.PtraceSyscall(tid, 0); err != nil && !errors.Is(err, syscall.ESRCH) {
				return 1, fmt.Errorf("resume thread %d: %w", tid, err)
			}
			t.stopped = false
		}
	}

	// Ctrl-C detaches an attach trace so the summary still prints, a launched child gets it from the terminal
	interrupted := make(chan os.Signal, 1)
	children := make(chan os.Signal, 1)
	signal.Notify(interrupted, syscall.SIGINT)
	signal.Notify(children, syscall.SIGCHLD)
	defer signal.Stop(interrupted)
	defer signal.Stop(children)

	rootCode := 0
loop:
	for len(tasks) > 0 {
		tid, err := syscall.Wait4(-1, &status, syscall.WALL|syscall.WNOHANG, nil)
		if err == nil && tid == 0 {
			select {
			case <-children:
			case <-interrupted:
				if cmd != nil {
					continue
				}
				// stop every running thread so the deferred detach releases it
				for tid, t := range tasks {
					if !t.stopped && ptraceCommand(ptraceInterrupt, uintptr(tid), 0) == nil {
						_, err := syscall.Wait4(tid, &status, syscall.WALL, nil)
						t.stopped = err == nil && status.Stopped()
					}
				}
				break loop
			}
			continue
		}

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
			t = &task{}
			tasks[tid] = t
		}

		if status.Exited() || status.Signaled() {
			if tid == rootTID {
				rootCode = exitCode(status)
			}
			// a thread that dies inside a call leaves only its captured entry
			if t.call != nil {
				t.call.unfinished = true
				if err := reportCall(opts, tid, t.call, 0, false, counts, start); err != nil {
					return 1, err
				}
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
		event := int(status) >> 16
		cause := status.TrapCause()
		switch {
		case event == ptraceEventStop:
			// a seized tracee reports a group stop as an event stop carrying the stop signal, other event stops carry SIGTRAP
			switch status.StopSignal() {
			case syscall.SIGSTOP, syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU:
				// keep the group stopped until SIGCONT arrives
				if err := ptraceCommand(ptraceListen, uintptr(tid), 0); err != nil && !errors.Is(err, syscall.ESRCH) {
					return 1, err
				}
				continue
			}
		case cause == syscall.PTRACE_EVENT_CLONE || cause == syscall.PTRACE_EVENT_FORK || cause == syscall.PTRACE_EVENT_VFORK:
			child, err := syscall.PtraceGetEventMsg(tid)
			if errors.Is(err, syscall.ESRCH) {
				// the thread was killed before its child event could be read
				continue
			}

			if err != nil {
				return 1, err
			}

			if !dead[int(child)] && tasks[int(child)] == nil {
				tasks[int(child)] = &task{}
			}
		case cause == syscall.PTRACE_EVENT_EXEC:
			// a non leader thread execs under the leader tid and reports its old tid here
			msg, err := syscall.PtraceGetEventMsg(tid)
			if errors.Is(err, syscall.ESRCH) {
				// the thread was killed before its exec event could be read
				continue
			}

			if err != nil {
				return 1, err
			}

			if old := tasks[int(msg)]; msg != 0 && int(msg) != tid && old != nil {
				// move the pending execve call to the tid the kernel now reports
				tasks[tid] = old
				delete(tasks, int(msg))
				t = old
			}
			// a successful execve reports this event in place of its syscall exit
			if t.call != nil {
				if err := reportCall(opts, tid, t.call, 0, false, counts, start); err != nil {
					return 1, err
				}
				t.call = nil
			}
		case cause > 0:
		case status.StopSignal() == syscall.SIGTRAP|0x80:
			var info [88]byte
			_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceGetSyscallInfo, uintptr(tid), uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0)
			if errno == syscall.ESRCH {
				// the thread is already dead but its exit event is still queued, keep the task so the exit sets rootCode
				t.call = nil
				t.dying = true
				dead[tid] = true
				break
			}

			if errno != 0 {
				if errno == syscall.EIO {
					return 1, errors.New("x9 needs Linux 5.3 or newer")
				}
				return 1, fmt.Errorf("read syscall information: %w", errno)
			}

			arch, ok := archMatches(info[:])
			if !ok {
				return 1, fmt.Errorf("tracee arch %d does not match the tracer %d, mixed arch tracing is not supported", arch, auditArchs[runtime.GOARCH])
			}

			switch info[0] {
			case 1:
				number := binary.NativeEndian.Uint64(info[24:32])
				if t.launch {
					t.launch = number != syscallNumberOf("execve")
					break
				}

				c := &call{number: number, paths: map[int]string{}, start: time.Now()}
				for i := range c.args {
					c.args[i] = binary.NativeEndian.Uint64(info[32+i*8:])
				}

				name := syscallName(number)
				// raw output never renders paths, argv or buffers, so skip those ptrace reads
				if !opts.raw {
					if opts.hexDump && !opts.summary && (name == "write" || name == "pwrite64") {
						c.buf, c.dump = decodeBuffer(tid, c, 0, true)
					}

					if opts.showFD && !opts.summary {
						for i, label := range argNames[number] {
							switch label {
							case "fd", "dfd", "epfd", "oldfd", "newfd", "olddfd", "newdfd", "from_dfd", "to_dfd", "mountdirfd",
								"fd_in", "fd_out", "fdin", "fdout", "in_fd", "out_fd", "pidfd", "ufd", "group_fd", "fanotify_fd", "fs_fd", "ruleset_fd", "quotactl_fd":
								c.fds[i] = fdTarget(tid, int32(c.args[i]))
							}
						}
					}

					for _, i := range pathArgs[name] {
						c.paths[i] = readString(tid, c.args[i])
					}

					if i, ok := argvArgs[name]; ok {
						// envp stays a raw pointer, its size is unbounded and not really useful
						c.argv = readStrings(tid, c.args[i])
					}
				}
				t.call = c
			case 2:
				if t.call != nil && !t.launch {
					result := int64(binary.NativeEndian.Uint64(info[24:32]))
					failed := info[32] != 0
					if !opts.raw {
						if t.call.buf == "" {
							t.call.buf, t.call.dump = decodeBuffer(tid, t.call, result, opts.hexDump && !opts.summary)
						}

						if opts.showFD && !opts.summary && !failed && result >= 0 && returnsFD(t.call) {
							t.call.resultFD = fdTarget(tid, int32(result))
						}
					}

					if err := reportCall(opts, tid, t.call, result, failed, counts, start); err != nil {
						return 1, err
					}
					// only a failed launch exec gets here, and what follows is the launcher exiting
					t.launch = t.call.synthetic
					t.call = nil
				}
			}
		default:
			// group stop signals are raised again here, add suppression if external stops must pass through
			sig = int(status.StopSignal())
		}
		if !t.dying {
			if err := syscall.PtraceSyscall(tid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
				return 1, err
			}
		}
		t.stopped = false
	}
	if opts.summary {
		names := make([]string, 0, len(counts))
		for name := range counts {
			names = append(names, name)
		}
		sort.Strings(names)

		var sum totals
		for _, c := range counts {
			sum.count += c.count
			sum.failed += c.failed
			sum.duration += c.duration
		}

		header := [6]string{"syscall", "calls", "errors", "time", "time %", "usecs/call"}
		widths := [6]int{}
		for j, s := range header {
			widths[j] = len(s)
		}

		rows := make([][6]string, 0, len(names)+1)
		for _, name := range names {
			c := counts[name]
			rows = append(rows, [6]string{name, strconv.Itoa(c.count), strconv.Itoa(c.failed), c.duration.String(), percentOf(c.duration, sum.duration), usecsPerCall(c.duration, c.count)})
		}

		rows = append(rows, [6]string{"total", strconv.Itoa(sum.count), strconv.Itoa(sum.failed), sum.duration.String(), percentOf(sum.duration, sum.duration), usecsPerCall(sum.duration, sum.count)})
		for _, row := range rows {
			for j, s := range row {
				widths[j] = max(widths[j], len(s))
			}
		}

		if _, err := fmt.Fprintf(opts.output, "%-*s  %*s  %*s  %*s  %*s  %*s\n", widths[0], header[0], widths[1], header[1], widths[2], header[2], widths[3], header[3], widths[4], header[4], widths[5], header[5]); err != nil {
			return 1, err
		}
		for _, row := range rows {
			if _, err := fmt.Fprintf(opts.output, "%-*s  %*s  %*s  %*s  %*s  %*s\n", widths[0], row[0], widths[1], row[1], widths[2], row[2], widths[3], row[3], widths[4], row[4], widths[5], row[5]); err != nil {
				return 1, err
			}
		}
	}
	return rootCode, nil
}

// statusValue reads a numeric field from /proc/<pid>/status
func statusValue(pid int, key string) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}

	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, key+":")
		if !ok {
			continue
		}

		n, err := strconv.Atoi(strings.TrimSpace(value))
		return n, err == nil
	}
	return 0, false
}

// threadGroup returns the leader tid for a thread or the tid itself
func threadGroup(pid int) int {
	if tgid, ok := statusValue(pid, "Tgid"); ok && tgid > 0 {
		return tgid
	}
	return pid
}

// threadIDs lists the tids in a thread group, nil when the group has no task directory
func threadIDs(tgid int) ([]int, error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", tgid))
	if errors.Is(err, os.ErrNotExist) {
		// a vanished or single thread group keeps the initial pid as the only task
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	tids := make([]int, 0, len(entries))
	for _, entry := range entries {
		if tid, err := strconv.Atoi(entry.Name()); err == nil {
			tids = append(tids, tid)
		}
	}
	return tids, nil
}

func reportCall(opts options, tid int, c *call, result int64, failed bool, counts map[string]totals, start time.Time) error {
	name := syscallName(c.number)
	// -Z wins when both filters are given
	if !matchFilter(opts.filterSet, name) || (opts.failed && !failed) || (opts.passing && !opts.failed && failed) {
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
	if opts.json {
		data, err := json.Marshal(jsonCallFor(tid, c, result, failed, opts.raw))
		if err != nil {
			return fmt.Errorf("encode call: %w", err)
		}

		_, err = fmt.Fprintln(opts.output, string(data))
		return err
	}

	p := opts.palette()
	prefix := ""
	if opts.numbers {
		prefix += p.wrap(p.dim, fmt.Sprintf("%3d", c.number)) + " "
	}

	if opts.relative {
		prefix += p.wrap(p.dim, time.Since(start).String()) + " "
	}

	line := prefix + formatCallWith(p, tid, c, result, failed, opts.follow, opts.raw, opts.multiline)
	if c.dump != "" {
		line += "\n" + colourDump(p, c.dump)
	}
	_, err := fmt.Fprintln(opts.output, line)
	return err
}

// jsonCall is the per call model written as one JSON line
type jsonCall struct {
	PID      int       `json:"pid"`
	Syscall  string    `json:"syscall"`
	Args     []jsonArg `json:"args"`
	Result   *int64    `json:"result"`
	Error    string    `json:"error,omitempty"`
	FDTarget string    `json:"fd_target,omitempty"`
	HexDump  string    `json:"hexdump,omitempty"`
}

// jsonArg is one argument entry
type jsonArg struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func jsonCallFor(pid int, c *call, result int64, failed, raw bool) jsonCall {
	name := syscallName(c.number)
	names := argNames[c.number]
	values := argValues(name, c, raw)
	args := make([]jsonArg, len(values))
	for i, value := range values {
		label := names[i]
		if label == "" {
			label = fmt.Sprintf("arg%d", i)
		}

		args[i] = jsonArg{Name: label, Value: value}
	}

	out := jsonCall{PID: pid, Syscall: name, Args: args, FDTarget: c.resultFD, HexDump: c.dump}
	// an unfinished call has no result and no error
	if !c.unfinished {
		out.Result = &result
		if failed && result < 0 && result >= -4095 {
			if raw {
				out.Error = strconv.FormatInt(-result, 10)
			} else {
				out.Error = errnoText(syscall.Errno(-result))
			}
		}
	}
	return out
}

// palette returns the escape codes for terminal output, or the zero value for plain text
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

// parseFilter splits an -e value into the names to show, nil when every call passes
func parseFilter(filter string) map[string]bool {
	if filter == "" {
		return nil
	}

	set := map[string]bool{}
	for _, item := range strings.Split(strings.TrimPrefix(filter, "trace="), ",") {
		set[item] = true
	}
	return set
}

// matchFilter reports whether a call name passes the parsed set
func matchFilter(set map[string]bool, name string) bool {
	return set == nil || set[name]
}

// wordSize is the pointer size used to read argument vectors
// TODO: check if this can be done w/o unsafe
const wordSize = unsafe.Sizeof(uintptr(0))

// wordValue decodes a pointer sized word with the host byte order
func wordValue(word []byte) uint64 {
	if len(word) == 4 {
		return uint64(binary.NativeEndian.Uint32(word))
	}
	return binary.NativeEndian.Uint64(word)
}

// processVMReadv is 0 when the table lacks the call, which leaves only the ptrace path
var processVMReadv = syscallNumberOf("process_vm_readv")

// iovec keeps both fields as plain words so a tracee address never becomes a Go pointer
type iovec struct{ base, len uintptr }

// peekWords reads up to max bytes from a tracee and stops at the first unreadable byte
// When stopAtNUL is set it also stops after the first zero byte
func peekWords(pid int, addr uintptr, max int64, stopAtNUL bool) []byte {
	if max <= 0 {
		return nil
	}

	// one process_vm_readv replaces a ptrace call per word, a partial read stops at the first unmapped page
	if processVMReadv != 0 {
		data := make([]byte, max)
		local := iovec{uintptr(unsafe.Pointer(&data[0])), uintptr(max)}
		remote := iovec{addr, uintptr(max)}
		n, _, errno := syscall.Syscall6(uintptr(processVMReadv), uintptr(pid), uintptr(unsafe.Pointer(&local)), 1, uintptr(unsafe.Pointer(&remote)), 1, 0)
		runtime.KeepAlive(data)

		if errno == 0 {
			data = data[:n]
			if i := bytes.IndexByte(data, 0); stopAtNUL && i >= 0 {
				data = data[:i+1]
			}
			return data
		}
	}

	data := make([]byte, 0, max)
	for int64(len(data)) < max {
		var word [wordSize]byte
		n, err := syscall.PtracePeekData(pid, addr+uintptr(len(data)), word[:])
		if err != nil || n <= 0 {
			break
		}

		chunk := word[:int(min(int64(n), max-int64(len(data))))]
		if stopAtNUL {
			for i, b := range chunk {
				if b == 0 {
					return append(data, chunk[:i+1]...)
				}
			}
		}
		data = append(data, chunk...)
	}
	return data
}

func readString(pid int, addr uint64) string {
	if addr == 0 {
		return ""
	}

	data := peekWords(pid, uintptr(addr), 256, true)
	for i, b := range data {
		if b == 0 {
			return string(data[:i])
		}
	}

	if len(data) == 256 {
		return string(data) + "..."
	}
	return string(data)
}

// previewSize caps the bytes shown for a read or write buffer
const previewSize = 16

// previewCount returns the buffer spec, the bytes to preview, and whether the count outgrew the cap
func previewCount(c *call, result, limit int64) (bufferSpec, int64, bool) {
	name := syscallName(c.number)
	spec, ok := bufferArgs[name]
	if !ok {
		return spec, 0, false
	}

	count := int64(c.args[spec.count])
	switch name {
	case "read", "pread64", "getrandom":
		if result <= 0 {
			return spec, 0, false
		}
		count = result
	}

	if count <= 0 {
		return spec, 0, false
	}

	if count > limit {
		return spec, limit, true
	}
	return spec, count, false
}

// decodeBuffer renders a short preview of the buffer a call moved
func decodeBuffer(pid int, c *call, result int64, dump bool) (string, string) {
	limit := int64(previewSize)
	if dump {
		limit = 4096
	}

	spec, count, truncated := previewCount(c, result, limit)
	if count == 0 {
		return "", ""
	}

	data := peekWords(pid, uintptr(c.args[spec.buf]), count, false)
	if dump && len(data) > previewSize {
		output := strings.TrimSuffix(hex.Dump(data), "\n")
		if truncated || int64(len(data)) < count {
			output += "\n..."
		}
		return fmt.Sprintf("%#x", c.args[spec.buf]), output
	}

	preview := fmt.Sprintf("%q", data)
	if truncated || dump && int64(len(data)) < count {
		preview += "..."
	}
	return preview, ""
}

func fdTarget(pid int, fd int32) string {
	if fd == -100 {
		return "AT_FDCWD"
	}

	if fd < 0 {
		return ""
	}
	target, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	return target
}

func returnsFD(c *call) bool {
	switch syscallName(c.number) {
	case "open", "openat", "openat2", "creat", "open_by_handle_at",
		"dup", "dup2", "dup3", "socket", "accept", "accept4", "eventfd", "eventfd2",
		"signalfd", "signalfd4", "timerfd_create", "epoll_create", "epoll_create1",
		"inotify_init", "inotify_init1", "fanotify_init", "memfd_create", "memfd_secret",
		"pidfd_open", "pidfd_getfd", "userfaultfd", "io_uring_setup", "perf_event_open",
		"mq_open", "open_tree", "fsopen", "fsmount", "fspick":
		return true
	case "fcntl", "fcntl64":
		return c.args[1] == syscall.F_DUPFD || c.args[1] == syscall.F_DUPFD_CLOEXEC
	}
	return false
}

func readStrings(pid int, addr uint64) []string {
	if addr == 0 {
		return []string{}
	}

	list := make([]string, 0, 8)
	for i := 0; i < 64; i++ {
		word := peekWords(pid, uintptr(addr)+uintptr(i)*wordSize, int64(wordSize), false)
		if len(word) != int(wordSize) {
			if i == 0 {
				return nil
			}
			break
		}

		ptr := wordValue(word)
		if ptr == 0 {
			return list
		}
		list = append(list, readString(pid, ptr))
	}
	// a full list is only marked when the next word is not the NULL terminator
	if word := peekWords(pid, uintptr(addr)+64*wordSize, int64(wordSize), false); len(word) == int(wordSize) && wordValue(word) == 0 {
		return list
	}
	return append(list, "...")
}

// decode tables are keyed by name, syscallName resolves the number for the current arch
var argvArgs = map[string]int{"execve": 1, "execveat": 2}

var pathArgs = map[string][]int{
	"open": {0}, "stat": {0}, "lstat": {0}, "stat64": {0}, "lstat64": {0}, "fstatat64": {1}, "access": {0}, "execve": {0}, "chdir": {0}, "rename": {0, 1},
	"mkdir": {0}, "rmdir": {0}, "unlink": {0}, "readlink": {0},
	"openat": {1}, "mkdirat": {1}, "mknodat": {1}, "fchownat": {1}, "newfstatat": {1}, "unlinkat": {1},
	"renameat": {1, 3}, "linkat": {1, 3}, "symlinkat": {0, 2}, "readlinkat": {1}, "fchmodat": {1},
	"faccessat": {1}, "utimensat": {1}, "fanotify_mark": {4}, "name_to_handle_at": {1}, "execveat": {1},
	"statx": {1}, "openat2": {1},
}

// bufferSpec names the buffer and length arguments of a call that moves data
type bufferSpec struct{ buf, count int }

// bufferArgs names the buffer and length arguments of calls that move data
var bufferArgs = map[string]bufferSpec{
	"read":      {1, 2},
	"pread64":   {1, 2},
	"getrandom": {0, 1},
	"write":     {1, 2},
	"pwrite64":  {1, 2},
}

// auditArchs maps each supported Go architecture to the AUDIT_ARCH value in GET_SYSCALL_INFO
// x32 programs share the amd64 audit value
var auditArchs = map[string]uint32{
	"386":      0x40000003,
	"amd64":    0xC000003E,
	"arm":      0x40000028,
	"arm64":    0xC00000B7,
	"loong64":  0xC0000102,
	"mips":     0x00000008,
	"mipsle":   0x40000008,
	"mips64":   0x80000008,
	"mips64le": 0xC0000008,
	"ppc64":    0x80000015,
	"ppc64le":  0xC0000015,
	"riscv64":  0xC00000F3,
	"s390x":    0x80000016,
}

// archMatches reads the tracee architecture from a syscall info buffer and reports whether this tracer can decode it
func archMatches(info []byte) (uint32, bool) {
	arch := binary.NativeEndian.Uint32(info[4:8])
	return arch, arch == auditArchs[runtime.GOARCH]
}

// syscallNumberOf resolves a call name in the generated table, 0 when this architecture has no such call
func syscallNumberOf(name string) uint64 {
	for number, n := range syscallNames {
		if n == name {
			return number
		}
	}
	return 0
}

func syscallName(number uint64) string {
	if name := syscallNames[number]; name != "" {
		return name
	}
	return fmt.Sprintf("syscall_%d", number)
}

type palette struct {
	dim     string
	args    [3]string
	ok, err string
}

const reset = "\x1b[0m"

func (p palette) wrap(style, text string) string {
	if style == "" {
		return text
	}
	return style + text + reset
}

func colourDump(p palette, dump string) string {
	if p.dim == "" {
		return dump
	}

	lines := strings.Split(dump, "\n")
	for i, line := range lines {
		offset, columns, _ := strings.Cut(line, "  ")
		hexBytes, ascii, ok := strings.Cut(columns, "|")
		lines[i] = p.wrap(p.dim, offset)
		if ok {
			lines[i] += "  " + p.wrap(p.err, hexBytes) + p.wrap(p.args[0], "|"+ascii)
		}
	}
	return strings.Join(lines, "\n")
}

// argStyle cycles through three styles so next argument values differ
func (p palette) argStyle(i int) string {
	return p.args[i%len(p.args)]
}

func formatCallWith(p palette, pid int, c *call, result int64, failed, showPID, raw, multiline bool) string {
	name := syscallName(c.number)
	names := argNames[c.number]
	args := argValues(name, c, raw)
	for i := range args {
		value := p.wrap(p.argStyle(i), args[i])
		if names[i] != "" {
			label := names[i] + "="
			if multiline {
				label = names[i] + " = "
			}
			value = p.wrap(p.dim, label) + value
		}
		args[i] = value
	}

	open := p.wrap(p.dim, "(")
	join := p.wrap(p.dim, ", ")
	close := p.wrap(p.dim, ")")
	if multiline {
		open += "\n  "
		join = p.wrap(p.dim, ",") + "\n  "
		close = "\n" + close
	}

	line := name + open + strings.Join(args, join) + close + p.wrap(p.dim, " = ")
	if c.unfinished {
		line += p.wrap(p.dim, "?")
	} else {
		text := fmt.Sprintf("%d", result)
		if c.resultFD != "" && !raw {
			text += " -> " + strconv.Quote(c.resultFD)
		}

		style := p.ok
		if failed {
			style = p.err
			if !raw && result < 0 && result >= -4095 {
				text += " " + errnoText(syscall.Errno(-result))
			}
		}
		line += p.wrap(style, text)
	}
	if showPID {
		line = p.wrap(p.dim, fmt.Sprintf("[%d]", pid)) + " " + line
	}
	return line
}

// argValues renders the six arguments once for both text and JSON output
func argValues(name string, c *call, raw bool) []string {
	// known calls skip the unused trailing registers
	n := len(c.args)
	if names, ok := argNames[c.number]; ok {
		for n > 0 && names[n-1] == "" {
			n--
		}
	}

	args := make([]string, n)
	for i, arg := range c.args[:n] {
		if c.synthetic {
			// the launch stop has no captured registers, so only known slots get a value
			args[i] = "?"
			continue
		}
		args[i] = fmt.Sprintf("%#x", arg)
	}

	if raw {
		return args
	}

	for i, arg := range c.args[:n] {
		if !c.synthetic {
			if value, ok := symbolicArg(name, i, arg); ok {
				args[i] = value
			}
		}

		if path, ok := c.paths[i]; ok && path != "" {
			args[i] = fmt.Sprintf("%q", path)
		}

		if target := c.fds[i]; target != "" {
			if target == "AT_FDCWD" {
				args[i] = target
			} else {
				args[i] = fmt.Sprintf("%d -> %q", int32(arg), target)
			}
		}

		if spec, ok := bufferArgs[name]; ok && spec.buf == i && c.buf != "" {
			args[i] = c.buf
		}
	}

	if i, ok := argvArgs[name]; ok && c.argv != nil {
		quoted := make([]string, len(c.argv))
		for j, arg := range c.argv {
			quoted[j] = fmt.Sprintf("%q", arg)
		}
		args[i] = "[" + strings.Join(quoted, ", ") + "]"
	}
	return args
}

func percentOf(part, total time.Duration) string {
	if total <= 0 {
		return "0.0"
	}
	return fmt.Sprintf("%.1f", float64(part)/float64(total)*100)
}

// usecsPerCall rounds the average call duration to whole microseconds
func usecsPerCall(d time.Duration, count int) string {
	if count <= 0 {
		return "0"
	}

	avg := d / time.Duration(count)
	return strconv.FormatInt(int64((avg+time.Microsecond/2)/time.Microsecond), 10)
}

func exitCode(status syscall.WaitStatus) int {
	if status.Signaled() {
		return 128 + int(status.Signal())
	}
	return status.ExitStatus()
}
