package main

import (
	"context"
	"crypto/ed25519"
	"errors"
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
func startLocal(ctx context.Context, st *store.Store, roles, name, db string, noAuth bool, edgeKey ed25519.PrivateKey, log *slog.Logger) (*local.Loopback, *local.Runtime, error) {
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
	var pub ed25519.PublicKey
	if edgeKey != nil {
		pub = edgeKey.Public().(ed25519.PublicKey)
	}
	loop := local.NewLoopback()
	rt, err := local.New(ctx, local.Config{
		Store: st, Name: name, Ceiling: ceiling, Dial: loop.Dial, NoAuth: noAuth, EdgeKey: pub,
		StateDir: filepath.Join(filepath.Dir(db), "local"), Logger: log,
	})
	if err != nil {
		// Running nothing itself never stops the server from serving.
		log.Warn("the server won't run roles itself", "err", err)
		return nil, nil, nil
	}
	return loop, rt, nil
}

// ownEdgeKey reads the server's own edge key, or makes it (mode 0600) the
// first time.
func ownEdgeKey(path string, log *slog.Logger) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		priv, _, gerr := edgeconf.GenerateKey()
		if gerr != nil {
			return nil, gerr
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("edge key: %w", err)
		}
		if _, err := f.WriteString(priv); err != nil {
			f.Close()
			return nil, fmt.Errorf("edge key: %w", err)
		}
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("edge key: %w", err)
		}
		log.Info("made the server's edge key", "file", path)
		b = []byte(priv)
	} else if err != nil {
		return nil, fmt.Errorf("edge key: %w", err)
	}
	k, err := edgeconf.ParsePrivateKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("edge key %s: %w", path, err)
	}
	return k, nil
}
