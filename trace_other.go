//go:build !linux

package main

import (
	"errors"
	"fmt"
	"os"
)

var errLinuxOnly = errors.New("tracing requires Linux")

func colourEnabled(*os.File) bool { return false }

func trace(_ []string, _ options) (int, error) {
	return 1, errLinuxOnly
}

// off Linux there is nothing to launch
func launch(_ string, _ []string) {
	fmt.Fprintln(os.Stderr, errLinuxOnly)
	os.Exit(1)
}
