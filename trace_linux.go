//go:build linux

//go:generate go run ./gen -all -fetch

package main

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

type call struct {
	number                uint64
	args                  [6]uint64
	quoted                map[int]string
	fds                   [6]string
	resultFD              string
	socketCall            string
	argv                  []string
	buf, dump             string
	start                 time.Time
	elapsed               time.Duration
	synthetic, unfinished bool
}

type task struct {
	call                   *call
	status                 syscall.WaitStatus
	launch, awaitingParent bool
}

type totals struct {
	Calls    int           `json:"calls"`
	Errors   int           `json:"errors"`
	Duration time.Duration `json:"duration_ns"`
}

func colourEnabled(file *os.File) bool {
	var term syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&term)))
	runtime.KeepAlive(file)
	return errno == 0
}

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

func ptraceCommand(request, pid, data uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, request, pid, 0, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func trace(args []string, opts options) (code int, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	filter, err := parseFilter(opts.filter)
	if err != nil {
		return 1, err
	}

	pid := opts.pid
	var cmd *exec.Cmd
	var launchPath string
	if pid == 0 {
		// exec the resolved path, report the typed name
		launchPath, err = exec.LookPath(args[0])
		if err != nil {
			return 1, err
		}

		self, err := os.Executable()
		if err != nil {
			return 1, err
		}
		cmd = exec.Command(self, append([]string{"__launch", launchPath}, args...)...)
	}
	if opts.outputPath != "" {
		var file *os.File
		file, err = os.Create(opts.outputPath)
		if err != nil {
			return 1, err
		}
		defer func() { err = errors.Join(err, file.Close()) }()
		opts.output = file
	} else if opts.output == nil {
		opts.output = defaultOutput(opts.json)
	}
	if file, ok := opts.output.(*os.File); ok && opts.colour {
		opts.colour = colourEnabled(file)
	}

	if cmd != nil {
		if opts.forward {
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			// keep tracee prints off the stdout JSON stream
			if opts.json && opts.output == os.Stdout {
				cmd.Stdout = os.Stderr
			}
		}

		if err := cmd.Start(); err != nil {
			return 1, err
		}

		pid = cmd.Process.Pid
		defer func() { _ = cmd.Process.Release() }()
	}

	tasks := make(map[int]*task)
	rootCode := 0
	// root exit status comes from the group leader
	rootTID := pid
	dead := map[int]bool{}
	defer func() {
		for tid, t := range tasks {
			if t.status.Stopped() {
				_ = t.detach(tid)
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
		pending := true
		defer func() {
			if pending {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		// reap the SIGSTOP, seize, continue into exec
		status, err = waitThread(syscall.Wait4, pid, syscall.WUNTRACED)
		if err != nil {
			pending = !errors.Is(err, syscall.ECHILD)
			return 1, err
		}

		if !status.Stopped() {
			if status.Exited() || status.Signaled() {
				pending = false
				return exitCode(status), nil
			}
			return 1, fmt.Errorf("unexpected launcher wait status %v", status)
		}

		if err := ptraceCommand(ptraceSeize, uintptr(pid), uintptr(flags)); err != nil {
			return 1, fmt.Errorf("seize launch child: %w", err)
		}
		// the launcher's own calls stay hidden
		tasks[pid] = &task{launch: true}

		// registers hold the launcher argv, so report the typed command
		number := syscallNumberOf("execve")
		if number != unknownSyscall && (filter == nil || filter["execve"]) && (opts.paths == nil || opts.paths[resolvePath(pid, atFDCWD, launchPath)]) {
			argv := args
			if opts.preview > 0 && !opts.raw && !opts.summary {
				argv = make([]string, len(args))
				for i, arg := range args {
					argv[i] = previewString(arg, opts.preview)
				}
			}
			tasks[pid].call = &call{number: number, quoted: map[int]string{0: argv[0]}, argv: argv, start: start, synthetic: true}
		}

		// seize drops injected signals, so send a real SIGCONT
		if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
			return 1, err
		}

		if err := syscall.PtraceSyscall(pid, 0); err != nil {
			return 1, err
		}
		pending = false
	} else {
		rootTID = threadGroup(pid)
		rootCode, err = attachThreads(rootTID, flags, tasks, syscall.Wait4, opts, start)
		if err != nil {
			return 1, err
		}
	}

	// Ctrl C detaches attach traces so the summary still prints
	interrupted := make(chan os.Signal, 1)
	children := make(chan os.Signal, 1)
	signal.Notify(interrupted, syscall.SIGINT)
	signal.Notify(children, syscall.SIGCHLD)
	defer signal.Stop(interrupted)
	defer signal.Stop(children)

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
				// stop running threads so deferred detach works
				for tid, t := range tasks {
					if !t.status.Stopped() {
						_ = t.stop(tid)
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
			// initial stop may arrive before the fork event names the child
			t = &task{awaitingParent: true}
			tasks[tid] = t
		}

		if status.Exited() || status.Signaled() {
			if tid == rootTID {
				rootCode = exitCode(status)
			}
			// died mid call, report what we captured
			if t.call != nil {
				t.call.unfinished = true
				t.call.elapsed = time.Since(t.call.start)
				if err := reportCall(opts, tid, t.call, 0, false, counts, start); err != nil {
					return 1, err
				}
			}
			if t.awaitingParent {
				dead[tid] = true
			}
			delete(tasks, tid)
			continue
		}

		if !status.Stopped() {
			continue
		}

		t.status = status
		cause := status.TrapCause()
		switch {
		case cause == syscall.PTRACE_EVENT_CLONE || cause == syscall.PTRACE_EVENT_FORK || cause == syscall.PTRACE_EVENT_VFORK:
			child, err := syscall.PtraceGetEventMsg(tid)
			if errors.Is(err, syscall.ESRCH) {
				// killed before the child event was read
				continue
			}

			if err != nil {
				return 1, err
			}

			if c := tasks[int(child)]; c != nil {
				c.awaitingParent = false
			} else if dead[int(child)] {
				delete(dead, int(child))
			} else {
				tasks[int(child)] = &task{}
			}
		case cause == syscall.PTRACE_EVENT_EXEC:
			// non leader exec reports its old tid in the msg
			msg, err := syscall.PtraceGetEventMsg(tid)
			if errors.Is(err, syscall.ESRCH) {
				// died before the exec event
				continue
			}

			if err != nil {
				return 1, err
			}

			if old := tasks[int(msg)]; msg != 0 && int(msg) != tid && old != nil {
				// move the pending execve to the new tid
				tasks[tid] = old
				delete(tasks, int(msg))
				old.awaitingParent = t.awaitingParent
				old.status = status
				t = old
			}
			// exec event replaces the syscall exit
			if t.call != nil {
				t.call.elapsed = time.Since(t.call.start)
				if err := reportCall(opts, tid, t.call, 0, false, counts, start); err != nil {
					return 1, err
				}
				t.call = nil
			}
		case status.StopSignal() == syscall.SIGTRAP|0x80:
			// the kernel fills a struct ptrace_syscall_info, 88 bytes on 64 bit and less on 32 bit, so a fixed 88 byte buffer always fits
			var info [88]byte
			_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceGetSyscallInfo, uintptr(tid), uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0)
			if errno == syscall.ESRCH {
				// dead but exit event queued, keep task for rootCode
				t.call = nil
				t.status = 0
				continue
			}

			if errno != 0 {
				if errno == syscall.EIO {
					return 1, errors.New("needs Linux 5.3+")
				}
				return 1, fmt.Errorf("read syscall information: %w", errno)
			}

			arch, ok := archMatches(info[:])
			if !ok {
				return 1, fmt.Errorf("tracee arch %#x != tracer arch %#x", arch, auditArchs[runtime.GOARCH])
			}

			switch info[0] {
			case 1:
				number := binary.NativeEndian.Uint64(info[24:32])
				if t.launch {
					t.launch = number != syscallNumberOf("execve")
					if !t.launch && t.call != nil {
						t.call.start = time.Now()
					}
					break
				}

				name := syscallName(number)
				if filter != nil && !filter[name] {
					t.call = nil
					break
				}
				c := &call{number: number, quoted: map[int]string{}}
				for i := range c.args {
					c.args[i] = binary.NativeEndian.Uint64(info[32+i*8:])
				}

				if !c.capturePaths(tid, name, opts) {
					t.call = nil
					break
				}
				if !opts.raw && !opts.summary {
					if opts.hexDump && (name == "write" || name == "pwrite64") {
						c.buf, c.dump = decodeBuffer(tid, c, 0, true, opts.preview)
					}

					switch name {
					case "connect", "bind":
						c.quoted[1] = readSocketAddress(tid, c.args[1], uint32(c.args[2]), opts.preview)
					case "socketcall":
						c.socketCall = readSocketCall(tid, c, opts.preview)
					}

					if i, ok := argvArgs[name]; ok {
						// envp stays raw, unbounded and not useful
						c.argv = readStrings(tid, c.args[i], opts.preview)
					}
				}
				c.start = time.Now()
				t.call = c
			case 2:
				if t.call != nil && !t.launch {
					t.call.elapsed = time.Since(t.call.start)
					result := int64(binary.NativeEndian.Uint64(info[24:32]))
					failed := info[32] != 0
					if !opts.raw && !opts.summary && t.call.elapsed >= opts.minDuration {
						if t.call.buf == "" {
							t.call.buf, t.call.dump = decodeBuffer(tid, t.call, result, opts.hexDump, opts.preview)
						}

						if opts.showFD && !failed && result >= 0 && returnsFD(t.call) {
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
		}
		if err := t.resume(tid, opts, start); err != nil {
			return 1, err
		}
	}
	if opts.summary {
		if err := writeSummary(opts, counts); err != nil {
			return 1, err
		}
	}
	return rootCode, nil
}

func writeSummary(opts options, counts map[string]totals) error {
	var sum totals
	for _, c := range counts {
		sum.Calls += c.Calls
		sum.Errors += c.Errors
		sum.Duration += c.Duration
	}

	if opts.json {
		return json.NewEncoder(opts.output).Encode(struct {
			Syscalls map[string]totals `json:"syscalls"`
			Total    totals            `json:"total"`
		}{counts, sum})
	}

	rows := [][6]string{{"syscall", "calls", "errors", "time", "time %", "usecs/call"}}
	addRow := func(name string, c totals) {
		rows = append(rows, [6]string{
			name, strconv.Itoa(c.Calls), strconv.Itoa(c.Errors), c.Duration.String(),
			percentOf(c.Duration, sum.Duration), usecsPerCall(c.Duration, c.Calls),
		})
	}
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		addRow(name, counts[name])
	}
	addRow("total", sum)

	var widths [6]int
	for _, row := range rows {
		for j, s := range row {
			widths[j] = max(widths[j], len(s))
		}
	}

	for _, row := range rows {
		if _, err := fmt.Fprintf(opts.output, "%-*s  %*s  %*s  %*s  %*s  %*s\n", widths[0], row[0], widths[1], row[1], widths[2], row[2], widths[3], row[3], widths[4], row[4], widths[5], row[5]); err != nil {
			return err
		}
	}
	return nil
}

type waitFunc func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)

func waitThread(wait waitFunc, tid, flags int) (syscall.WaitStatus, error) {
	var st syscall.WaitStatus
	for {
		if _, err := wait(tid, &st, flags, nil); err != syscall.EINTR {
			return st, err
		}
	}
}

func attachThreads(tgid, flags int, tasks map[int]*task, wait waitFunc, opts options, start time.Time) (code int, err error) {
	seized := map[int]bool{}
	defer func() {
		if err == nil {
			return
		}
		for tid := range seized {
			t := tasks[tid]
			if t == nil {
				t = &task{}
			}
			if !t.status.Stopped() {
				if stopErr := t.stop(tid); stopErr != nil {
					if !errors.Is(stopErr, syscall.ESRCH) {
						err = errors.Join(err, fmt.Errorf("stop thread %d for detach: %w", tid, stopErr))
					}
					continue
				}
			}
			if detachErr := t.detach(tid); detachErr != nil && !errors.Is(detachErr, syscall.ESRCH) {
				err = errors.Join(err, fmt.Errorf("detach thread %d: %w", tid, detachErr))
			}
			delete(tasks, tid)
		}
	}()

	// repeat until all threads are stopped and none can spawn
	for {
		var added []int
		tids, err := threadIDs(tgid)
		if err != nil {
			return 1, fmt.Errorf("list threads of %d: %w", tgid, err)
		}

		var attachErr error
		for _, tid := range tids {
			if seized[tid] {
				continue
			}

			if err := ptraceCommand(ptraceSeize, uintptr(tid), uintptr(flags)); err != nil {
				if errors.Is(err, syscall.ESRCH) {
					// thread exited before we reached it
					continue
				}
				attachErr = fmt.Errorf("attach to thread %d: %w", tid, err)
				break
			}

			seized[tid] = true
			if err := ptraceCommand(ptraceInterrupt, uintptr(tid), 0); err != nil {
				if errors.Is(err, syscall.ESRCH) {
					delete(seized, tid)
					continue
				}
				attachErr = fmt.Errorf("interrupt thread %d: %w", tid, err)
				break
			}

			added = append(added, tid)
		}

		waitErr := waitAttached(added, tasks, tgid, &code, wait)
		if err := errors.Join(attachErr, waitErr); err != nil {
			return 1, err
		}
		if len(added) == 0 {
			break
		}
	}

	if len(seized) == 0 {
		return 1, fmt.Errorf("attach to %d: no such process", tgid)
	}

	for tid, t := range tasks {
		if err := t.resume(tid, opts, start); err != nil {
			return 1, fmt.Errorf("resume thread %d: %w", tid, err)
		}
	}
	return code, nil
}

func (t *task) pending() syscall.Signal {
	sig := t.status.StopSignal()
	if t.status>>16 != 0 || sig == syscall.SIGTRAP|0x80 {
		return 0
	}
	return sig
}

func isGroupStop(sig syscall.Signal) bool {
	return sig == syscall.SIGSTOP || sig == syscall.SIGTSTP || sig == syscall.SIGTTIN || sig == syscall.SIGTTOU
}

func (t *task) resume(tid int, opts options, start time.Time) error {
	sig := t.pending()
	if sig != 0 && opts.signals && !opts.summary && !t.launch {
		if err := reportSignal(opts, tid, sig, start); err != nil {
			return err
		}
	}
	var err error
	if t.status>>16 == ptraceEventStop && isGroupStop(t.status.StopSignal()) {
		err = ptraceCommand(ptraceListen, uintptr(tid), 0)
	} else {
		err = syscall.PtraceSyscall(tid, int(sig))
	}
	if err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	t.status = 0
	return nil
}

func (t *task) detach(tid int) error {
	return ptraceCommand(syscall.PTRACE_DETACH, uintptr(tid), uintptr(t.pending()))
}

func (t *task) stop(tid int) error {
	if err := ptraceCommand(ptraceInterrupt, uintptr(tid), 0); err != nil {
		return err
	}
	st, err := waitThread(syscall.Wait4, tid, syscall.WALL)
	if err != nil {
		return err
	}
	if !st.Stopped() {
		return syscall.ESRCH
	}
	t.status = st
	return nil
}

func waitAttached(tids []int, tasks map[int]*task, leader int, code *int, wait waitFunc) error {
	var waitErr error
	for _, tid := range tids {
		st, err := waitThread(wait, tid, syscall.WALL)
		switch {
		case err != nil:
			waitErr = errors.Join(waitErr, fmt.Errorf("wait for thread %d during attach: %w", tid, err))
		case st.Stopped():
			tasks[tid] = &task{status: st}
		case st.Exited() || st.Signaled():
			if tid == leader {
				*code = exitCode(st)
			}
		default:
			waitErr = errors.Join(waitErr, fmt.Errorf("unexpected attach status for thread %d: %v", tid, st))
		}
	}
	return waitErr
}

func statusValue(pid int, key string) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		value, ok := strings.CutPrefix(line, key+":")
		if !ok {
			continue
		}

		n, err := strconv.Atoi(strings.TrimSpace(value))
		return n, err == nil
	}
	return 0, false
}

func threadGroup(pid int) int {
	if tgid, ok := statusValue(pid, "Tgid"); ok && tgid > 0 {
		return tgid
	}
	return pid
}

func threadIDs(tgid int) ([]int, error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", tgid))
	if errors.Is(err, os.ErrNotExist) {
		// vanished group, keep the initial pid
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

func reportSignal(opts options, tid int, sig syscall.Signal, start time.Time) error {
	name := signalName(sig)
	if opts.json {
		return json.NewEncoder(opts.output).Encode(struct {
			TID    int            `json:"tid"`
			Signal string         `json:"signal"`
			Number syscall.Signal `json:"number"`
		}{tid, name, sig})
	}

	prefix := ""
	if opts.relative {
		prefix = time.Since(start).String() + " "
	}
	_, err := fmt.Fprintf(opts.output, "%s[%d] --- %s ---\n", prefix, tid, name)
	return err
}

func reportCall(opts options, tid int, c *call, result int64, failed bool, counts map[string]totals, start time.Time) error {
	if c.elapsed < opts.minDuration {
		return nil
	}
	name := syscallName(c.number)
	// -Z wins when both filters are given
	if (opts.failed && !failed) || (opts.passing && !opts.failed && failed) {
		return nil
	}
	if opts.summary {
		total := counts[name]
		total.Calls++
		if failed {
			total.Errors++
		}
		total.Duration += c.elapsed
		counts[name] = total
		return nil
	}
	if opts.json {
		record := jsonCallFor(tid, c, result, failed, opts.raw)
		if opts.timing {
			ns := c.elapsed.Nanoseconds()
			record.DurationNS = &ns
		}
		return json.NewEncoder(opts.output).Encode(record)
	}

	p := opts.palette()
	prefix := ""
	if opts.numbers {
		prefix += p.wrap(p.dim, fmt.Sprintf("%3d", c.number)) + " "
	}

	if opts.relative {
		prefix += p.wrap(p.dim, time.Since(start).String()) + " "
	}

	line := prefix + formatCall(p, tid, c, result, failed, opts)
	if opts.timing {
		line += " " + p.wrap(p.dim, "<"+c.elapsed.String()+">")
	}
	if c.dump != "" {
		line += "\n" + colourDump(p, c.dump)
	}
	_, err := fmt.Fprintln(opts.output, line)
	return err
}

type jsonCall struct {
	PID        int       `json:"pid"`
	Syscall    string    `json:"syscall"`
	Args       []jsonArg `json:"args"`
	Result     *int64    `json:"result"`
	Error      string    `json:"error,omitempty"`
	FDTarget   string    `json:"fd_target,omitempty"`
	HexDump    string    `json:"hexdump,omitempty"`
	DurationNS *int64    `json:"duration_ns,omitempty"`
}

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

//go:embed categories.json
var categoryData []byte

func parseFilter(filter string) (map[string]bool, error) {
	if filter == "" {
		return nil, nil
	}

	var categories map[string][]string
	if strings.Contains(filter, "%") {
		if err := json.Unmarshal(categoryData, &categories); err != nil {
			return nil, fmt.Errorf("read syscall categories: %w", err)
		}
	}

	known := make(map[string]bool, len(syscallNames))
	for _, name := range syscallNames {
		known[name] = true
	}

	set := map[string]bool{}
	for item := range strings.SplitSeq(strings.TrimPrefix(filter, "trace="), ",") {
		if category, ok := strings.CutPrefix(item, "%"); ok {
			names, ok := categories[category]
			if !ok {
				return nil, fmt.Errorf("unknown syscall category %q", item)
			}
			for _, name := range names {
				if known[name] {
					set[name] = true
				}
			}
		} else if known[item] {
			set[item] = true
		} else {
			return nil, fmt.Errorf("unknown syscall %q in filter", item)
		}
	}
	return set, nil
}

const wordSize = strconv.IntSize / 8

func wordValue(word []byte) uint64 {
	if len(word) == 4 {
		return uint64(binary.NativeEndian.Uint32(word))
	}
	return binary.NativeEndian.Uint64(word)
}

const unknownSyscall = ^uint64(0)

var processVMReadv = syscallNumberOf("process_vm_readv")

// plain words, never a Go pointer into tracee memory
type iovec struct{ base, len uintptr }

// peekWords returns the readable prefix, including the first NUL for strings.
func peekWords(pid int, addr uintptr, max int64, stopAtNUL bool) []byte {
	if max <= 0 {
		return nil
	}

	// one process_vm_readv instead of a ptrace call per word
	data := make([]byte, max)
	if processVMReadv != unknownSyscall {
		local := iovec{uintptr(unsafe.Pointer(&data[0])), uintptr(max)}
		remote := iovec{addr, uintptr(max)}
		n, _, errno := syscall.Syscall6(uintptr(processVMReadv), uintptr(pid), uintptr(unsafe.Pointer(&local)), 1, uintptr(unsafe.Pointer(&remote)), 1, 0)
		runtime.KeepAlive(data)

		if errno == 0 {
			data = data[:n]
			if stopAtNUL {
				if i := bytes.IndexByte(data, 0); i >= 0 {
					data = data[:i+1]
				}
			}
			return data
		}
	}

	for offset := 0; offset < len(data); {
		chunk := data[offset:min(offset+wordSize, len(data))]
		n, err := syscall.PtracePeekData(pid, addr+uintptr(offset), chunk)
		if err != nil || n <= 0 {
			return data[:offset]
		}
		if stopAtNUL {
			if i := bytes.IndexByte(chunk[:n], 0); i >= 0 {
				return data[:offset+i+1]
			}
		}
		offset += n
	}
	return data
}

func previewString(value string, limit int) string {
	if len(value) > limit {
		return value[:limit] + "..."
	}
	return value
}

func readString(pid int, addr uint64, limit int) string {
	if addr == 0 {
		return ""
	}

	limit = cmp.Or(limit, 256)
	data := peekWords(pid, uintptr(addr), int64(limit)+1, true)
	return stringPreview(data, limit)
}

func stringPreview(data []byte, limit int) string {
	if len(data) == 0 {
		return ""
	}
	if len(data) <= limit+1 && data[len(data)-1] == 0 {
		return string(data[:len(data)-1])
	}
	return string(data[:min(len(data), limit)]) + "..."
}

const previewSize = 16

func previewCount(c *call, result, limit int64) (bufferSpec, int64, bool) {
	name := syscallName(c.number)
	spec, ok := bufferArgs[name]
	if !ok {
		return spec, 0, false
	}

	count := int64(c.args[spec.count])
	switch name {
	case "read", "pread64", "getrandom":
		count = result
	}

	if count <= 0 {
		return spec, 0, false
	}

	return spec, min(count, limit), count > limit
}

func decodeBuffer(pid int, c *call, result int64, dump bool, previewBytes int) (string, string) {
	limit := int64(previewSize)
	if dump {
		limit = 4096
	}
	if previewBytes > 0 {
		limit = int64(previewBytes)
	}

	spec, count, truncated := previewCount(c, result, limit)
	if count == 0 {
		return "", ""
	}

	data := peekWords(pid, uintptr(c.args[spec.buf]), count, false)
	truncated = truncated || int64(len(data)) < count
	if dump && len(data) > previewSize {
		output := strings.TrimSuffix(hex.Dump(data), "\n")
		if truncated {
			output += "\n..."
		}
		return fmt.Sprintf("%#x", c.args[spec.buf]), output
	}

	preview := fmt.Sprintf("%q", data)
	if truncated {
		preview += "..."
	}
	return preview, ""
}

func readSocketCall(pid int, c *call, limit int) string {
	var op string
	switch uint32(c.args[0]) {
	case 2:
		op = "bind"
	case 3:
		op = "connect"
	default:
		return ""
	}

	// socketcall passes fd, sockaddr and addrlen as three native unsigned longs.
	data := peekWords(pid, uintptr(c.args[1]), int64(3*wordSize), false)
	if len(data) != 3*wordSize {
		return ""
	}
	fd := wordValue(data[:wordSize])
	ptr := wordValue(data[wordSize : 2*wordSize])
	size := uint32(wordValue(data[2*wordSize:]))
	addr := readSocketAddress(pid, ptr, size, limit)
	if addr == "" {
		return ""
	}
	return fmt.Sprintf("%s(%#x, %q, %#x)", op, fd, addr, size)
}

func readSocketAddress(pid int, ptr uint64, size uint32, limit int) string {
	if ptr == 0 || size < 2 || size > 128 {
		return ""
	}
	data := peekWords(pid, uintptr(ptr), int64(size), false)
	if len(data) != int(size) {
		return ""
	}
	return socketAddress(data, limit)
}

func socketAddress(data []byte, limit int) string {
	if len(data) < 2 {
		return ""
	}
	var addr netip.Addr
	switch binary.NativeEndian.Uint16(data) {
	case syscall.AF_INET:
		if len(data) < syscall.SizeofSockaddrInet4 {
			return ""
		}
		addr = netip.AddrFrom4([4]byte(data[4:8]))
	case syscall.AF_INET6:
		// older sockaddr_in6 layouts end just before the scope ID
		if len(data) < 24 {
			return ""
		}
		addr = netip.AddrFrom16([16]byte(data[8:24]))
		if len(data) >= syscall.SizeofSockaddrInet6 {
			if scope := binary.NativeEndian.Uint32(data[24:]); scope != 0 {
				addr = addr.WithZone(strconv.FormatUint(uint64(scope), 10))
			}
		}
	case syscall.AF_UNIX:
		if len(data) <= 2 || len(data) > syscall.SizeofSockaddrUnix {
			return ""
		}
		name := string(data[2:])
		if name[0] == 0 {
			// abstract names can contain NULs
			name = "@" + name[1:]
		} else {
			name, _, _ = strings.Cut(name, "\x00")
		}
		if limit > 0 {
			return previewString(name, limit)
		}
		return name
	default:
		return ""
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(data[2:4])).String()
}

func resolvePath(tid int, dirfd int32, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	var base string
	if dirfd == atFDCWD {
		base, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", tid))
	} else {
		base = fdTarget(tid, dirfd)
	}
	if !filepath.IsAbs(base) {
		return ""
	}
	return filepath.Join(base, path)
}

func (c *call) capturePaths(tid int, name string, opts options) bool {
	decode := !opts.raw && !opts.summary
	match := opts.paths == nil
	if !decode && match {
		return true
	}

	for _, i := range pathArgs[name] {
		if opts.paths == nil {
			c.quoted[i] = readString(tid, c.args[i], opts.preview)
			continue
		}
		// -s limits display, not matching
		if c.args[i] == 0 {
			continue
		}
		addr := uintptr(c.args[i])
		const first = 256
		data := peekWords(tid, addr, first, true)
		if len(data) == first && data[first-1] != 0 {
			data = append(data, peekWords(tid, addr+first, syscall.PathMax-first, true)...)
		}
		if decode {
			c.quoted[i] = stringPreview(data, cmp.Or(opts.preview, 256))
		}
		if len(data) == 0 || data[len(data)-1] != 0 {
			continue
		}
		// symlink stores its first argument verbatim
		if i == 0 && (name == "symlink" || name == "symlinkat") {
			continue
		}
		dirfd := int32(atFDCWD)
		if slices.Contains(dirfdArgs[name], i-1) {
			dirfd = int32(c.args[i-1])
		}
		path := string(data[:len(data)-1])
		if (path != "" || dirfd != atFDCWD) && opts.paths[resolvePath(tid, dirfd, path)] {
			match = true
		}
	}

	showFD := decode && opts.showFD
	if !match || showFD {
		for i, label := range argNames[c.number] {
			switch label {
			case "fd", "dfd", "epfd", "oldfd", "newfd", "olddfd", "newdfd", "from_dfd", "to_dfd", "mountdirfd",
				"fd_in", "fd_out", "fdin", "fdout", "in_fd", "out_fd", "pidfd", "ufd", "group_fd", "fanotify_fd", "fs_fd", "ruleset_fd", "quotactl_fd":
				target := fdTarget(tid, int32(c.args[i]))
				if showFD {
					c.fds[i] = target
				}
				if !slices.Contains(dirfdArgs[name], i) && opts.paths[target] {
					match = true
				}
			}
		}
	}
	return match
}

func fdTarget(pid int, fd int32) string {
	if fd == atFDCWD {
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

func readStrings(pid int, addr uint64, limit int) []string {
	if addr == 0 {
		return []string{}
	}

	return readArgv(func(i int) (uint64, bool) {
		word := peekWords(pid, uintptr(addr)+uintptr(i)*wordSize, int64(wordSize), false)
		if len(word) != wordSize {
			return 0, false
		}
		return wordValue(word), true
	}, func(ptr uint64) string { return readString(pid, ptr, limit) })
}

func readArgv(pointer func(int) (uint64, bool), value func(uint64) string) []string {
	list := make([]string, 0, 8)
	for i := 0; ; i++ {
		ptr, ok := pointer(i)
		if !ok && i == 0 {
			return nil
		}
		if ok && ptr == 0 {
			return list
		}
		if !ok || i == 64 {
			return append(list, "...")
		}
		list = append(list, value(ptr))
	}
}

// keyed by name, syscallName resolves per arch
var argvArgs = map[string]int{"execve": 1, "execveat": 2}

var pathArgs = map[string][]int{
	"creat": {0}, "link": {0, 1}, "chmod": {0}, "chown": {0}, "lchown": {0}, "chown32": {0}, "lchown32": {0},
	"oldstat": {0}, "oldlstat": {0}, "uselib": {0}, "acct": {0}, "swapon": {0}, "swapoff": {0}, "quotactl": {1},
	"mount": {0, 1}, "umount": {0}, "umount2": {0}, "pivot_root": {0, 1},
	"open_tree": {1}, "open_tree_attr": {1}, "move_mount": {1, 3}, "mount_setattr": {1}, "fspick": {1},
	"file_getattr": {1}, "file_setattr": {1}, "getxattrat": {1}, "setxattrat": {1}, "listxattrat": {1}, "removexattrat": {1},
	"open": {0}, "stat": {0}, "lstat": {0}, "stat64": {0}, "lstat64": {0}, "fstatat64": {1}, "access": {0}, "execve": {0}, "chdir": {0}, "rename": {0, 1},
	"mkdir": {0}, "rmdir": {0}, "unlink": {0}, "readlink": {0},
	"openat": {1}, "mkdirat": {1}, "mknodat": {1}, "fchownat": {1}, "newfstatat": {1}, "unlinkat": {1},
	"renameat": {1, 3}, "linkat": {1, 3}, "symlinkat": {0, 2}, "readlinkat": {1}, "fchmodat": {1},
	"faccessat": {1}, "utimensat": {1}, "fanotify_mark": {4}, "name_to_handle_at": {1}, "execveat": {1},
	"statx": {1}, "openat2": {1}, "renameat2": {1, 3}, "faccessat2": {1}, "fchmodat2": {1},
	"symlink": {0, 1}, "mknod": {0}, "chroot": {0}, "truncate": {0}, "truncate64": {0}, "statfs": {0}, "statfs64": {0},
	"utime": {0}, "utimes": {0}, "futimesat": {1}, "utimensat_time64": {1}, "inotify_add_watch": {1},
	"getxattr": {0}, "setxattr": {0}, "listxattr": {0}, "removexattr": {0},
	"lgetxattr": {0}, "lsetxattr": {0}, "llistxattr": {0}, "lremovexattr": {0},
}

type bufferSpec struct{ buf, count int }

var bufferArgs = map[string]bufferSpec{
	"read":      {1, 2},
	"pread64":   {1, 2},
	"getrandom": {0, 1},
	"write":     {1, 2},
	"pwrite64":  {1, 2},
}

// auditArchs holds the PTRACE_GET_SYSCALL_INFO architecture IDs.
// x32 and amd64 share an ID.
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

func archMatches(info []byte) (uint32, bool) {
	arch := binary.NativeEndian.Uint32(info[4:8])
	return arch, arch == auditArchs[runtime.GOARCH]
}

func syscallNumberOf(name string) uint64 {
	for number, n := range syscallNames {
		if n == name {
			return number
		}
	}
	return unknownSyscall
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

func (p palette) argStyle(i int) string {
	return p.args[i%len(p.args)]
}

func formatCall(p palette, pid int, c *call, result int64, failed bool, opts options) string {
	name := syscallName(c.number)
	names := argNames[c.number]
	args := argValues(name, c, opts.raw)
	for i := range args {
		value := p.wrap(p.argStyle(i), args[i])
		if names[i] != "" {
			label := names[i] + "="
			if opts.multiline {
				label = names[i] + " = "
			}
			value = p.wrap(p.dim, label) + value
		}
		args[i] = value
	}

	open := p.wrap(p.dim, "(")
	join := p.wrap(p.dim, ", ")
	close := p.wrap(p.dim, ")")
	if opts.multiline {
		open += "\n  "
		join = p.wrap(p.dim, ",") + "\n  "
		close = "\n" + close
	}

	line := name + open + strings.Join(args, join) + close + p.wrap(p.dim, " = ")
	if c.unfinished {
		line += p.wrap(p.dim, "?")
	} else {
		text := fmt.Sprintf("%d", result)
		if c.resultFD != "" && !opts.raw {
			text += " -> " + strconv.Quote(c.resultFD)
		}

		style := p.ok
		if failed {
			style = p.err
			if !opts.raw && result < 0 && result >= -4095 {
				text += " " + errnoText(syscall.Errno(-result))
			}
		}
		line += p.wrap(style, text)
	}
	if opts.follow {
		line = p.wrap(p.dim, fmt.Sprintf("[%d]", pid)) + " " + line
	}
	return line
}

func argValues(name string, c *call, raw bool) []string {
	n := len(c.args)
	if names, ok := argNames[c.number]; ok {
		for n > 0 && names[n-1] == "" {
			n--
		}
	}

	args := make([]string, n)
	for i, arg := range c.args[:n] {
		if c.synthetic {
			// launch stop captured nothing, ? for the rest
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

		if value := c.quoted[i]; value != "" {
			args[i] = strconv.Quote(value)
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

	if c.socketCall != "" {
		args[1] = c.socketCall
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
