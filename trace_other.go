//go:build !linux

package main

import "errors"

func trace(_ []string, _ options) (int, error) {
	return 1, errors.New("tracing currently requires Linux on amd64")
}

// launch never runs off Linux, trace reports the limit there.
func launch(_ []string) {}
