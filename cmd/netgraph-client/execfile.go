package main

import (
	"os"
	"path/filepath"
	"runtime"
)

// execFile writes a verified binary to dir, readable and runnable by its
// owner only, and removes it when it's no longer run.
func execFile(bin []byte, dir, name string) (string, func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, bin, 0o700); err != nil {
		return "", nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", nil, err
	}
	return path, func() { _ = os.Remove(path) }, nil
}
