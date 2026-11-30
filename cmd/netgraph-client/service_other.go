//go:build !windows

package main

// runService runs the client under a service manager that needs to be
// spoken to: only Windows'. Elsewhere it never does.
func runService([]string) (bool, error) { return false, nil }
