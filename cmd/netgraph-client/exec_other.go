//go:build !linux

package main

// execPath puts a binary where it can be run from: a file in dir, as these
// platforms run nothing from memory.
func execPath(bin []byte, dir, name string) (string, func(), error) {
	return execFile(bin, dir, name)
}
