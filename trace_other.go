//go:build !linux || !amd64

package main

import "errors"

func trace(_ []string, _ options) (int, error) {
	return 1, errors.New("tracing currently requires Linux on amd64")
}
