package main

import (
	"bytes"
	"os"
	"path/filepath"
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
	t.Run("buffer", func(t *testing.T) {
		if colourEnabled(&bytes.Buffer{}) {
			t.Fatal("buffer reported as a terminal")
		}
	})

	t.Run("file", func(t *testing.T) {
		file, err := os.Create(filepath.Join(t.TempDir(), "trace"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()

		if colourEnabled(file) {
			t.Fatal("regular file reported as a terminal")
		}
	})
}
