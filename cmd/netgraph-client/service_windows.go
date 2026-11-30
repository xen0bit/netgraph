package main

import (
	"context"
	"fmt"
	"os"

	"golang.org/x/sys/windows/svc"
)

// runService runs `run` under the Service Control Manager when it started
// the client (the onboarding installer's netgraph-client service). False when
// it didn't: a console runs it as any other program.
func runService(args []string) (bool, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, nil
	}
	return true, svc.Run("netgraph-client", &handler{args: args})
}

type handler struct{ args []string }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runRunCtx(ctx, h.args) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// An error, including the one updating itself ends with, stops
			// the service with an exit code: its failure actions restart it.
			if err != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "netgraph-client:", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
			}
		}
	}
}
