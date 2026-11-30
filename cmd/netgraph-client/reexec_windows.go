package main

import (
	"errors"
	"os"
	"os/exec"

	"golang.org/x/sys/windows/svc"
)

// reexecSelf runs the client at path in this one's place. Windows has no
// exec: under the Service Control Manager the service stops with an error,
// and its failure actions start it again from path; at a console this
// process runs it, waits, and exits as it does.
func reexecSelf(path string) error {
	if is, err := svc.IsWindowsService(); err == nil && is {
		return errors.New("restarting as the updated client, through the service's failure actions")
	}
	cmd := exec.Command(path, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	err := cmd.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	if err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
