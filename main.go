package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type options struct {
	pid                  int
	follow, forward      bool
	failed, passing      bool
	raw, hexDump, showFD bool
	multiline            bool
	numbers, relative    bool
	signals, timing      bool
	minDuration          time.Duration
	preview              int
	summary, json        bool
	filter               string
	filterSet            map[string]bool
	paths                map[string]bool
	output               io.Writer
	colour               bool
	version              bool
}

var version = "dev"

// exec has to run on the leader thread
func init() {
	if len(os.Args) > 2 && os.Args[1] == "__launch" {
		runtime.LockOSThread()
	}
}

func main() {
	if len(os.Args) > 2 && os.Args[1] == "__launch" {
		launch(os.Args[2], os.Args[3:])
	}

	var (
		opts     options
		output   string
		noColour bool
	)

	flag.IntVar(&opts.pid, "p", 0, "attach to a process")
	flag.Func("P", "trace calls on `path` (repeatable)", func(path string) error {
		if path == "" {
			return fmt.Errorf("empty path")
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if opts.paths == nil {
			opts.paths = make(map[string]bool)
		}
		opts.paths[abs] = true
		return nil
	})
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
	flag.BoolVar(&opts.signals, "S", false, "show signal delivery by thread")
	flag.BoolVar(&opts.timing, "T", false, "show elapsed time per syscall")
	flag.DurationVar(&opts.minDuration, "min-duration", 0, "hide calls shorter than this duration")
	flag.Func("s", "limit string and buffer previews to `bytes` (1-65536)", func(value string) error {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 65536 {
			return fmt.Errorf("expected 1 to 65536 bytes")
		}
		opts.preview = n
		return nil
	})
	flag.BoolVar(&opts.summary, "c", false, "show syscall counts and total time")
	flag.BoolVar(&opts.json, "j", false, "print calls as JSON lines")
	flag.BoolVar(&noColour, "no-color", false, "disable colour output")
	flag.StringVar(&opts.filter, "e", "", "filter calls by name or category, e.g. trace=%network,close")
	flag.StringVar(&output, "o", "", "write trace to a file")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: x9 [options] -- command [args...]")
		fmt.Fprintln(os.Stderr, "       x9 [options] -p pid")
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

	if opts.minDuration < 0 {
		fmt.Fprintln(os.Stderr, "--min-duration cannot be negative")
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

	file := defaultOutput(opts.json)
	if output != "" {
		var err error
		file, err = os.Create(output)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	opts.output = file

	opts.colour = !noColour && !opts.json && colourEnabled(file)
	code, err := trace(args, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}

	if output != "" {
		if err := file.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}

func defaultOutput(asJSON bool) *os.File {
	if asJSON {
		return os.Stdout
	}
	return os.Stderr
}
