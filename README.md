# x9

A Linux syscall tracer written in Go. [X9](https://en.wiktionary.org/wiki/X9) (xis nove) is Brazilian Portuguese slang for a snitch.

![Example x9 trace](.github/example.png)

## Install

Download a [release](https://github.com/guitmz/x9/releases), build with `go build .` or run

```sh
go install github.com/guitmz/x9@latest
```

Requires Linux 5.3+ and permission to trace the process with ptrace.

## Usage

```sh
x9 -- ls -l
x9 -p 1234
```

x9 writes the trace to stderr and hides the command's output. Use `-F` to see both, or `-o trace.log` to save the trace.

```sh
x9 -f -e trace=%network,close -- curl example.com
x9 -T -min-duration 10ms -- sleep 1
x9 -P /etc/hostname -c -- cat /etc/hostname
x9 -j -Z -- cat /missing > failures.jsonl
```

- `-e` accepts syscall names and categories such as `%file` and `%network`.
- `-P` matches an exact path or an open descriptor pointing to it. Repeat it for more paths.
- `-j` writes JSON lines to stdout. Add `-c` to summarise calls, errors and time in nanoseconds for each syscall.

Run `x9 -h` for all options or `man -l ./x9.1` to read the [manual](x9.1).

## Syscall tables

The [syscall.sh](https://syscall.sh) tables are checked in. To regenerate them, run `go generate ./...` or `go run ./gen -arch amd64 -fetch` for amd64 only. The generator reuses JSON files in `gen/` and downloads missing ones.

To update [categories.json](categories.json), run `cp ../syscall.sh/static/categories.json .` and rebuild.

## Credits

x9 started as a rewrite of [grace](https://github.com/liamg/grace). The output style and colours come from grace, and the error filtering from [ctrace](https://github.com/automation-stack/ctrace).
