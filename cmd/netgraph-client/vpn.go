package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xen0bit/netgraph/internal/clientproto"
)

// wgIdentity is what this machine's vpn role holds: its WireGuard key, an
// ECDSA key for protocols that take a certificate, and the secret the server
// made for one that takes a password. The keys are made here and never
// leave: the server is told only the WireGuard public key and a certificate
// request, and makes a peer or signs a certificate for them.
type wgIdentity struct {
	dir, private, public string
	keyPEM, csr          string
	secret               string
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
	id := &wgIdentity{dir: dir, private: strings.TrimSpace(string(b)), public: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())}
	if err := id.loadCertKey(); err != nil {
		return nil, err
	}
	if s, err := os.ReadFile(filepath.Join(dir, "secret")); err == nil {
		id.secret = strings.TrimSpace(string(s))
	}
	return id, nil
}

// loadCertKey loads or makes the ECDSA key, and the request for it.
func (w *wgIdentity) loadCertKey() error {
	path := filepath.Join(w.dir, "client.key")
	b, err := os.ReadFile(path)
	var key *ecdsa.PrivateKey
	if errors.Is(err, os.ErrNotExist) {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		b = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return fmt.Errorf("%s isn't a PEM key", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		var ok bool
		if key, ok = k.(*ecdsa.PrivateKey); !ok {
			return fmt.Errorf("%s isn't an ECDSA key", path)
		}
	}
	// The server decides what the certificate says; the request only proves
	// the key.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "netgraph-client"}}, key)
	if err != nil {
		return err
	}
	w.keyPEM, w.csr = string(b), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	return nil
}

func (w *wgIdentity) configPath() string { return filepath.Join(w.dir, "wg.conf") }

// profileDir is where a protocol's profile and files go.
func (w *wgIdentity) profileDir() string { return filepath.Join(w.dir, "profile") }

// vpnConfig writes what the vpn role connects with, from what the server
// sent: a wg-quick config for a WireGuard peer, or a veepin profile. It
// returns a digest of it, "" if there's nothing to connect with yet.
func (s *supervisor) vpnConfig(v *clientproto.VPN) string {
	if s.vpn == nil || v == nil {
		if s.vpn != nil {
			s.log.Info("the vpn role waits for a person to connect this machine to an edge, under Fleet")
		}
		return ""
	}
	if v.Secret != "" && v.Secret != s.vpn.secret {
		if err := os.WriteFile(filepath.Join(s.vpn.dir, "secret"), []byte(v.Secret), 0o600); err != nil {
			s.log.Error("keeping the VPN secret", "err", err)
			return ""
		}
		s.vpn.secret = v.Secret
	}
	if !v.WireGuard() {
		files, sum, err := v.Profile(s.vpn.profileDir(), s.vpn.secret, s.vpn.keyPEM, s.vpn.private)
		if err != nil {
			s.log.Warn("the VPN profile the server sent", "protocol", v.Protocol, "err", err)
			return ""
		}
		_ = os.RemoveAll(s.vpn.profileDir())
		for path, b := range files {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				s.log.Error("writing the VPN profile", "err", err)
				return ""
			}
			if err := os.WriteFile(path, b, 0o600); err != nil {
				s.log.Error("writing the VPN profile", "err", err)
				return ""
			}
		}
		s.vpnProto, s.vpnRoutes = v.Protocol, v.Routes
		return sum
	}
	if v.Endpoint == "" || v.ServerKey == "" || v.Address == "" {
		return ""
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
		return ""
	}
	s.vpnProto, s.vpnRoutes = "wireguard", nil
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}
