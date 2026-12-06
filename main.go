package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

type options struct {
	pid       int
	follow    bool
	forward   bool
	failed    bool
	passing   bool
	raw       bool
	hexDump   bool
	showFD    bool
	multiline bool
	numbers   bool
	relative  bool
	summary   bool
	json      bool
	filter    string
	filterSet map[string]bool
	output    io.Writer
	colour    bool
	version   bool
}

var version = "dev"

// the launcher must exec from the leader thread, the only one the tracer seizes
func init() {
	if len(os.Args) > 2 && os.Args[1] == "__launch" {
		runtime.LockOSThread()
	}
}

func main() {
	// the tracer starts its child stopped so it can seize it before exec
	if len(os.Args) > 2 && os.Args[1] == "__launch" {
		launch(os.Args[2], os.Args[3:])
	}

	var opts options
	var output string
	var noColour bool
	flag.IntVar(&opts.pid, "p", 0, "attach to a process")
	flag.BoolVar(&opts.version, "V", false, "print version and exit")
	flag.BoolVar(&opts.follow, "f", false, "follow child processes")
	flag.BoolVar(&opts.forward, "F", false, "forward traced process stdio to the terminal")
	flag.BoolVar(&opts.failed, "Z", false, "show failed calls")
	flag.BoolVar(&opts.passing, "z", false, "show passing calls")
	flag.BoolVar(&opts.raw, "R", false, "show raw hex values")
	flag.BoolVar(&opts.hexDump, "x", false, "dump buffers longer than 16 bytes in hex")
	flag.BoolVar(&opts.showFD, "y", false, "show file descriptor targets")
	flag.BoolVar(&opts.multiline, "m", false, "print one argument per line")
	flag.BoolVar(&opts.numbers, "N", false, "prefix calls with the syscall number")
	flag.BoolVar(&opts.relative, "r", false, "prefix calls with time since start")
	flag.BoolVar(&opts.summary, "c", false, "show syscall counts and total time")
	flag.BoolVar(&opts.json, "j", false, "print calls as JSON lines")
	flag.BoolVar(&noColour, "no-color", false, "disable colour output")
	flag.StringVar(&opts.filter, "e", "", "show named calls such as trace=openat,close")
	flag.StringVar(&output, "o", "", "write trace to a file")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: x9 [options] -- command [args...]")
		flag.PrintDefaults()
	}
	flag.Parse()

	if opts.version {
		fmt.Printf("x9 version %s\n", version)
		os.Exit(0)
	}

	args := flag.Args()
	if (opts.pid > 0) == (len(args) > 0) || opts.pid < 0 {
		flag.Usage()
		os.Exit(2)
	}

	if opts.json && (opts.relative || opts.numbers) {
		fmt.Fprintln(os.Stderr, "-r and -N do not apply to -j")
		os.Exit(2)
	}

	if opts.filter != "" && !strings.HasPrefix(opts.filter, "trace=") {
		fmt.Fprintln(os.Stderr, "filter must start with trace=")
		os.Exit(2)
	}

	opts.output = defaultOutput(opts.json)
	if output != "" {
		file, err := os.Create(output)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		opts.output = file
	}

	// escape codes would break machine parsing of JSON lines
	opts.colour = !noColour && !opts.json && colourEnabled(opts.output)
	code, err := trace(args, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}

	if file, ok := opts.output.(*os.File); ok && output != "" {
		if err := file.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}

// json goes to stdout so it can be piped
func defaultOutput(asJSON bool) io.Writer {
	if asJSON {
		return os.Stdout
	}
	return os.Stderr
}

func colourEnabled(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}

	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
