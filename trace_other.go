//go:build !linux

package main

import (
	"errors"
	"fmt"
	"os"
)

var errLinuxOnly = errors.New("tracing requires Linux")

func trace(_ []string, _ options) (int, error) {
	return 1, errLinuxOnly
}

// launch never runs off Linux, report the limit instead of falling through to flag parsing.
func launch(_ string, _ []string) {
	fmt.Fprintln(os.Stderr, errLinuxOnly)
	os.Exit(1)
}
