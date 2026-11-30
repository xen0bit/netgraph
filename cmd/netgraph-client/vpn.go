package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xen0bit/netgraph/internal/clientproto"
)

// wgIdentity is this machine's WireGuard key for the vpn role. The private
// key is made here and never leaves: the server is told only the public key,
// and makes a peer for it on the edge a person chose.
type wgIdentity struct {
	dir, private, public string
}

func loadWGIdentity(dir string) (*wgIdentity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "private.key")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		b = []byte(base64.StdEncoding.EncodeToString(k.Bytes()))
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("%s isn't a WireGuard private key", path)
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return &wgIdentity{dir: dir, private: strings.TrimSpace(string(b)), public: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())}, nil
}

func (w *wgIdentity) configPath() string { return filepath.Join(w.dir, "wg.conf") }

// vpnConfig writes the wg-quick config veepin connects with, from what the
// server made for this machine's key. False if there's none to write yet.
func (s *supervisor) vpnConfig(v *clientproto.VPN) bool {
	if s.vpn == nil || v == nil || v.Endpoint == "" || v.ServerKey == "" || v.Address == "" {
		if s.vpn != nil {
			s.log.Info("the vpn role waits for a person to connect this machine to an edge, under Fleet")
		}
		return false
	}
	clean := func(x string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' {
				return -1
			}
			return r
		}, x)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# netgraph-client: %s on %s/%s\n[Interface]\nPrivateKey = %s\nAddress = %s\n", clean(s.state.Name), clean(v.Edge), clean(v.Listener), s.vpn.private, clean(v.Address))
	if len(v.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", clean(strings.Join(v.DNS, ", ")))
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", clean(v.ServerKey), clean(v.Endpoint), clean(strings.Join(v.Routes, ", ")))
	if v.PresharedB != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", clean(v.PresharedB))
	}
	if err := os.WriteFile(s.vpn.configPath(), []byte(b.String()), 0o600); err != nil {
		s.log.Error("writing the VPN config", "err", err)
		return false
	}
	return true
}
