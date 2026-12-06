# x9

*X9 (xis nove) is [Brazilian Portuguese slang for a snitch](https://www.urbandictionary.com/define.php?term=X9), which fits a tracer that tells you what a program is doing.*

A syscall tracer written in Go for Linux on every Go architecture. 

x9 started as a reimplementation of [grace](https://github.com/liamg/grace). I wanted its readable output plus some fixes and since I run [syscall.sh](https://syscall.sh) and its [API](https://api.syscall.sh), the kernel tables became the natural data source for the per architecture tables here.

## Install

Get it from the GitHub release, via `go install github.com/guitmz/x9@latest` or build it yourself. 

For `amd64` for example, run `go run ./gen -arch amd64` to fetch updated tables from from [syscall.sh](https://syscall.sh) and then `go build .` from the project folder.

Before a cross build, run `go run ./gen -all -fetch` to download the missing tables for every supported architecture. Then `go generate ./...` runs the full flow.

The generated files are also included in the repository but might not be up to date. A new version should be published whenever a new syscall is added to the kernel.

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

The command runs quietly so its outputs stay out of the trace information and on launch the initial execve call that starts the command is reported first, with its path and argument list.

![Example x9 trace](.github/example.png)

## Comparison

| Feature | x9 | strace | grace |
| --- | --- | --- | --- |
| Launch and attach | yes | yes | yes |
| Follow children | yes | yes | yes |
| Failed only filter | yes | yes | yes |
| Kernel argument names | yes | no | yes |
| Flag word decoding | yes | common flags | common flags |
| Path and buffer previews | yes | yes | yes |
| JSON lines | yes | no | no |
| Summary with durations | yes | yes | yes |
| Architectures beyond the host | yes | build per target | amd64 only |
| Stack traces | no | yes | no |
| Syscall tampering | no | yes | no |
| File descriptor labels | yes | yes | yes |
| Hexdump mode | yes | yes | yes |
| Multiline layout | yes | no | yes |

## Acknowledgements

The output style and colours come from [grace](https://github.com/liamg/grace) and error focused output from [ctrace](https://github.com/automation-stack/ctrace). The syscall tables come from [syscall.sh](https://syscall.sh) data extracted from kernel sources.

