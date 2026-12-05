package local

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/xen0bit/netgraph/internal/edge"
	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/flow"
	"github.com/xen0bit/netgraph/internal/wire"

	// Every production protocol, never TOY.
	_ "github.com/xen0bit/netgraph/internal/edge/protocols"
)

func init() { implemented[RoleEdge] = runEdge }

// runEdge runs the listeners the server signs for its own machine, as a
// controlled netgraph-edge does: each version verified against the
// controller's key, commit-confirmed, and put back if it can't be confirmed.
func runEdge(ctx context.Context, rt *Runtime) error {
	if rt.cfg.EdgeKey == nil {
		return errNoEdgeKey
	}
	log := rt.log.With("role", RoleEdge)
	dir := filepath.Join(rt.cfg.StateDir, "edge")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// The controller proves itself with the credential in its state
	// directory, as a client's edge does: this run's.
	if err := os.WriteFile(filepath.Join(dir, "credential"), []byte(rt.cred+"\n"), 0o600); err != nil {
		return err
	}
	ctl := &edge.Controller{URL: BaseURL, Name: rt.cfg.Name, Key: rt.cfg.EdgeKey, StateDir: dir, Logger: log, HTTP: rt.HTTPClient(30 * time.Second)}
	if err := ctl.Prepare(); err != nil {
		return err
	}
	shipper := wire.NewShipper(wire.ShipperConfig{URL: BaseURL, Token: rt.cred, Sensor: rt.cfg.Name, Dial: rt.cfg.Dial, Logger: log})
	shipCtx, stopShipping := context.WithCancel(context.Background())
	shipped := make(chan struct{})
	go func() { defer close(shipped); shipper.Run(shipCtx) }()
	defer func() {
		stopShipping()
		<-shipped
	}()
	e := edge.New(edge.Config{
		Name: rt.cfg.Name, ListenerDir: ctl.ListenerDir(), Out: shipper, Logger: log, RingBytes: 8 << 20, Firewall: edge.NFT{},
		Flow: flow.Config{ActiveTimeout: 30 * time.Second, TCPIdle: 5 * time.Minute, UDPIdle: time.Minute, MaxFlows: 65536},
	})
	ctl.Apply = e.ApplyListeners
	ctl.SetAccess = e.SetAccess
	ctl.SetShares = e.SetShares
	if err := e.SetShares(ctl.AppliedListeners()); err != nil {
		log.Error("edge: shared ports", "err", err)
	}
	boot := shipper.Boot()
	ctl.Kick = func(k edgeconf.Kick) error {
		if k.Boot != boot {
			return edge.ErrNoSession
		}
		return e.KickSession(k.Session, k.Opened)
	}
	if err := e.SetAccess(ctl.AppliedAccess()); err != nil {
		log.Error("edge: access policy", "err", err)
	}
	ctlCtx, stopCtl := context.WithCancel(ctx)
	defer stopCtl()
	go ctl.Run(ctlCtx)
	err := e.Run(ctx)
	if ctx.Err() != nil {
		return nil
	}
	return err
}
