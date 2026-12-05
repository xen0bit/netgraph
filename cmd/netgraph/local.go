package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/local"
	"github.com/xen0bit/netgraph/internal/store"
)

// startLocal makes the server's own machine, for the roles it runs itself
// when a person turns them on: none under -local-roles none.
func startLocal(ctx context.Context, st *store.Store, roles, name, db string, noAuth bool, log *slog.Logger) (*local.Loopback, *local.Runtime, error) {
	ceiling, err := local.ParseRoles(roles)
	if err != nil {
		return nil, nil, err
	}
	if len(ceiling) == 0 {
		return nil, nil, nil
	}
	if name == "" {
		name, _ = os.Hostname()
	}
	if !edgeconf.ValidEdgeName(name) {
		return nil, nil, fmt.Errorf("-local-name %q: letters, digits, '.', '_' and '-', up to 64", name)
	}
	loop := local.NewLoopback()
	rt, err := local.New(ctx, local.Config{
		Store: st, Name: name, Ceiling: ceiling, Dial: loop.Dial, NoAuth: noAuth,
		StateDir: filepath.Join(filepath.Dir(db), "local"), Logger: log,
	})
	if err != nil {
		// Running nothing itself never stops the server from serving.
		log.Warn("the server won't run roles itself", "err", err)
		return nil, nil, nil
	}
	return loop, rt, nil
}
