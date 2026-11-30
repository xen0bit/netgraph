package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// execPath puts a binary where it can be run from. On Linux that's memory: a
// sealed memfd, so nothing is written to the disk (a router's flash), and the
// verified bytes can't be changed under it. A kernel without memfd (before
// 3.17) falls back to a file in dir.
func execPath(bin []byte, dir, name string) (string, func(), error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return execFile(bin, dir, name)
	}
	f := os.NewFile(uintptr(fd), name)
	if _, err := f.Write(bin); err != nil {
		f.Close()
		return "", nil, err
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE|unix.F_SEAL_SEAL); err != nil {
		f.Close()
		return "", nil, err
	}
	// The child opens it through its own /proc/self/fd, which fork gave it;
	// close-on-exec drops the descriptor once the binary is loaded.
	return fmt.Sprintf("/proc/self/fd/%d", fd), func() { f.Close() }, nil
}
