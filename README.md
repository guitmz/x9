# x9

*X9 (xis nove) is [Brazilian Portuguese slang for a snitch](https://en.wiktionary.org/wiki/X9), which fits a tracer that tells you what a program is doing.*

A syscall tracer written in Go for Linux on every Go architecture. 

![Example x9 trace](.github/example.png)

x9 started as a reimplementation of [grace](https://github.com/liamg/grace). I wanted its readable output plus some fixes and since I run [syscall.sh](https://syscall.sh) and its [API](https://api.syscall.sh), the kernel tables became the natural data source for the per architecture tables here.

## Install

Get it from the GitHub release, via `go install github.com/guitmz/x9@latest` or build it yourself. 

The generated tables are checked in, so `go build .` is enough. To regenerate the amd64 table, run `go run ./gen -arch amd64 -fetch`. Use `go generate ./...` for all architectures. The generator downloads missing JSON files and reuses the ones in `gen/`.

x9 embeds [categories.json](categories.json) at build time. To refresh it from a neighbouring syscall.sh checkout, run `cp ../syscall.sh/static/categories.json .` and rebuild.

## Usage

```
usage: x9 [options] -- command [args...]
       x9 [options] -p pid
  -F	forward traced process stdio to the terminal
  -N	prefix calls with the syscall number
  -P path
    	trace calls on path (repeatable)
  -R	show raw hex values
  -S	show signal delivery by thread
  -T	show elapsed time per syscall
  -V	print version and exit
  -Z	show failed calls
  -c	show syscall counts and total time
  -e string
    	filter calls by name or category, e.g. trace=%network,close
  -f	follow child processes
  -j	print calls as JSON lines
  -m	print one argument per line
  -min-duration duration
    	hide calls shorter than this duration
  -no-color
    	disable colour output
  -o string
    	write trace to a file
  -p int
    	attach to a process
  -r	prefix calls with time since start
  -s bytes
    	limit string and buffer previews to bytes (1-65536)
  -x	dump buffers longer than 16 bytes in hex
  -y	show file descriptor targets
  -z	show passing calls
```

Run `x9 -- command` to trace a command from its first `execve`, or `x9 -p PID` to attach. Use `-F` if you want to see the command's output too.

Text goes to stderr, JSON lines (`-j`) to stdout. Use `-o` to write either to a file.

```sh
x9 -T --min-duration 10ms -- sleep 1
x9 -P /etc/hostname -c -j -- cat /etc/hostname
x9 -e trace=%network,close -- curl example.com
x9 -s 64 -e trace=openat,read -- cat /etc/hostname
x9 -j -T -Z -- cat /missing > failures.jsonl
```

`-T` shows how long each call took (`duration_ns` in JSON). The first example skips calls under 10 ms. The same filter works with `-c` if you only want those calls in the summary.

`-P` matches an exact path or an open descriptor pointing to it. Repeat it for more paths. Both sides of a rename count. Relative arguments use the traced thread's working directory or the directory descriptor passed to the call. Matching is by name, so symlink aliases and directory contents need their own filters.

`-c -j` writes one JSON object. `syscalls` maps each name to its `calls`, `errors` and `duration_ns`. `total` combines the same fields across matching calls.

You can mix `%file`, `%network`, `%process` and `%memory` with syscall names. The curl example includes every `close`, even on regular files. To see `read` and `write` on sockets, add them explicitly or include `%file`.

`-S` shows which thread received a signal, for example `[1234] --- SIGUSR1 ---`. With `-j`, signal lines look like `{"tid":1234,"signal":"SIGUSR1","number":10}`. Real-time signals use kernel numbering (`SIGRTMIN` is 32). Syscall filters leave these lines alone. Summary mode omits them.

For `connect` and `bind`, x9 prints addresses like `127.0.0.1:443`, `[::1]:80`, `/run/docker.sock` or `@bus` for an abstract Unix socket. On older ABIs, `socketcall` shows the nested operation in `args`. Use `-R` to see the pointer.

See [x9(1)](x9.1) for preview limits, hex dumps and the full list of options. Run `man -l ./x9.1` from the project directory.

## Acknowledgements

The output style and colours come from [grace](https://github.com/liamg/grace) and error focused output from [ctrace](https://github.com/automation-stack/ctrace). The syscall tables come from [syscall.sh](https://syscall.sh) data extracted from kernel sources.

