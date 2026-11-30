//go:build !windows

package main

import (
	"os"
	"syscall"
)

// reexecSelf replaces this process with the client at path, same arguments,
// same environment and same PID, so a service manager sees no restart.
func reexecSelf(path string) error {
	return syscall.Exec(path, os.Args, os.Environ())
}
