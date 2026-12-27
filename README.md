# x9

*X9 (xis nove) is [Brazilian Portuguese slang for a snitch](https://en.wiktionary.org/wiki/X9), which fits a tracer that tells you what a program is doing.*

A syscall tracer written in Go for Linux on every Go architecture. 

![Example x9 trace](.github/example.png)

x9 started as a reimplementation of [grace](https://github.com/liamg/grace). I wanted its readable output plus some fixes and since I run [syscall.sh](https://syscall.sh) and its [API](https://api.syscall.sh), the kernel tables became the natural data source for the per architecture tables here.

## Install

Get it from the GitHub release, via `go install github.com/guitmz/x9@latest` or build it yourself. 

The generated tables are checked in, so you can build x9 with `go build .`.

Run `go run ./gen -arch amd64 -fetch` to regenerate the amd64 table or `go generate ./...` for all architectures. The generator downloads missing JSON files from [syscall.sh](https://syscall.sh) and reuses the ones already in `gen/`.

## Usage

```
usage: x9 [options] -- command [args...]
  -F	forward traced process stdio to the terminal
  -N	prefix calls with the syscall number
  -R	show raw hex values
  -V	print version and exit
  -Z	show failed calls
  -c	show syscall counts and total time
  -e string
    	show named calls such as trace=openat,close
  -f	follow child processes
  -j	print calls as JSON lines
  -m	print one argument per line
  -no-color
    	disable colour output
  -o string
    	write trace to a file
  -p int
    	attach to a process
  -r	prefix calls with time since start
  -x	dump buffers longer than 16 bytes in hex
  -y	show file descriptor targets
  -z	show passing calls
```

An unfiltered command launch starts with `execve`. Attaching with `-p` picks up a running process. Pass `-F` to see the launched command's output.

Unless you specify a file with `-o`, x9 writes text traces to stderr and JSON lines (`-j`) to stdout.

```sh
# Files opened and read by cat
x9 -e trace=openat,read -- cat /etc/hostname

# Only failed calls, one JSON object per line
x9 -j -Z -- cat /missing > failures.jsonl
```

## Acknowledgements

The output style and colours come from [grace](https://github.com/liamg/grace) and error focused output from [ctrace](https://github.com/automation-stack/ctrace). The syscall tables come from [syscall.sh](https://syscall.sh) data extracted from kernel sources.

