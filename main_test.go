package main

import (
	"os"
	"testing"
)

func TestDefaultOutput(t *testing.T) {
	if defaultOutput(false) != os.Stderr {
		t.Error("text trace should go to stderr")
	}
	if defaultOutput(true) != os.Stdout {
		t.Error("JSON trace should go to stdout")
	}
}

func TestColourEnabled(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "trace")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if colourEnabled(file) {
		t.Fatal("regular file reported as a terminal")
	}
}
