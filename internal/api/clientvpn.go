package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/nebulacert"
	"github.com/xen0bit/netgraph/internal/store"
)

// Managed clients: a netgraph-client's vpn role connects through any listener
// a person marked "managed_clients", in the protocol's own way of telling one
// machine from another, and the server makes and keeps what that takes.
//
//   - A protocol that checks a password the client sends (the SSL VPNs, Cisco
//     XAuth) gets a random secret the server makes for the machine and keeps
//     only as a bcrypt verifier. The client gets the secret once; one that
//     reports not holding it gets a new one, and the old one stops working.
//   - A protocol that computes its answer from the secret (SSTP's and L2TP's
//     MS-CHAPv2, SoftEther's challenge) needs the edge to hold it, so the
//     server keeps it, as it keeps a WireGuard peer's preshared key: random,
//     made for one machine, and deleted when the machine is forgotten.
//   - A protocol that takes client certificates (IKEv2, OpenVPN) gets one the
//     server's VPN CA signs for a key the client made, renewed while the
//     client polls. One taken back before it runs out (the machine forgotten,
//     disconnected, or holding a new key) goes on the revocation list the CA
//     signs, which the listener gets with the next bundle.
//   - Nebula gets a certificate the server's Nebula CA signs for the X25519
//     key the client made (its WireGuard key), naming an overlay address from
//     the lighthouse's network. The lighthouse trusts that CA, and refuses a
//     revoked certificate by fingerprint (its blocklist).
//   - WireGuard and AmneziaWG keep their peers (wgpeers.go): a peer for the
//     key the client made, and for AmneziaWG the listener's disguise.
//
// Every managed client authenticates as "<name>@client", which no VPN user may
// be named. The client verifies the server with the listener's own
// certificate, or the pre-shared key the protocol shares by design.

// managedSuffix makes a client's VPN identity: name + managedSuffix.
const managedSuffix = "@client"

func managedUser(client string) string { return client + managedSuffix }

type credKind int

const (
	credVerifier credKind = iota + 1 // a secret, kept as a verifier
	credPlain                        // a secret the edge needs as it is
	credCert                         // a certificate for the client's key
	credPeer                         // a WireGuard peer
	credNebula                       // a Nebula certificate for the client's X25519 key
)

// managedProto is how a protocol's client is told to connect.
type managedProto struct {
	kind credKind
	// server and user name the client options for the edge's host and the
	// client's identity; secret the one taking the secret.
	server, user, secret string
	// port is the listener's option for its port, and the client's.
	port string
	// ca is the client option verifying the server with the listener's
	// certificate ("" when a pre-shared key does).
	ca string
	// copy are listener options the client needs as they are (group PSKs).
	copy []string
	// copyFiles are listener files the client needs as they are.
	copyFiles []string
	// usersFile is the listener's users file option, for secrets.
	usersFile string
	// trust is the listener file holding CAs that verify client certificates,
	// and crl the one holding the revocation list.
	trust, crl string
	// defaults are client options a managed client always gets.
	defaults map[string]string
}

var managedProtos = map[string]managedProto{
	"anyconnect": {kind: credVerifier, server: "server", user: "user", secret: "password", port: "port", ca: "ca", usersFile: "users-file"},
	"gp":         {kind: credVerifier, server: "server", user: "user", secret: "password", port: "port", ca: "ca", usersFile: "users-file"},
	"fortinet":   {kind: credVerifier, server: "server", user: "user", secret: "password", port: "port", ca: "ca", usersFile: "users-file"},
	"pulse":      {kind: credVerifier, server: "server", user: "user", secret: "password", port: "port", ca: "ca", usersFile: "users-file"},
	"cisco":      {kind: credVerifier, server: "server", user: "user", secret: "password", port: "port", copy: []string{"group", "group-psk"}, usersFile: "users-file"},
	"sstp":       {kind: credPlain, server: "server", user: "user", secret: "password", port: "port", ca: "ca", usersFile: "users-file"},
	"l2tp":       {kind: credPlain, server: "server", user: "user", secret: "password", port: "port", copy: []string{"psk"}, usersFile: "users-file"},
	"softether":  {kind: credPlain, server: "server", user: "user", secret: "password", port: "port", ca: "ca", usersFile: "users-file"},
	"ikev2":      {kind: credCert, server: "gateway", user: "local-id", ca: "ca", trust: "client-ca", crl: "crl"},
	"openvpn":    {kind: credCert, server: "remote", port: "port", ca: "ca", copy: []string{"cipher", "auth", "key-direction"}, copyFiles: []string{"tls-auth", "tls-crypt"}, trust: "ca", crl: "crl-verify"},
	"wireguard":  {kind: credPeer},
	"amneziawg":  {kind: credPeer},
	"nebula":     {kind: credNebula},
}

// notManaged says why a protocol isn't offered to managed clients.
var notManaged = map[string]string{
	"masque": "its one bearer token is shared by every client, so a forgotten machine couldn't be shut out",
	"l2tpv3": "it has no authentication to give a machine",
	"ssh":    "its clients choose their own tunnel address",
	"toy":    "it's a test protocol",
}

// managedFor is how protocol's managed clients connect, by its base protocol:
// pq-anyconnect connects as anyconnect does.
func managedFor(protocol string) (managedProto, error) {
	base := strings.TrimPrefix(protocol, "pq-")
	if m, ok := managedProtos[base]; ok {
		return m, nil
	}
	if why, ok := notManaged[base]; ok {
		return managedProto{}, fmt.Errorf("%s isn't offered to managed clients: %s", protocol, why)
	}
	return managedProto{}, fmt.Errorf("%s isn't offered to managed clients", protocol)
}

// newManagedSecret is a random secret for a machine: 32 bytes, URL-safe.
func newManagedSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// newCred makes a client's credential for a listener's protocol: a secret
// now, or, for a certificate, nothing until the client sends its request.
func newCred(client, edge, listener, protocol string) (store.ClientVPNCred, error) {
	c := store.ClientVPNCred{Client: client, Edge: edge, Listener: listener, Protocol: protocol}
	m, err := managedFor(protocol)
	if err != nil {
		return c, err
	}
	// A verifier's secret is made when the client first asks, since it can
	// be sent only once; one the edge keeps can be made now.
	if m.kind == credPlain {
		if err := rotateSecret(&c, m); err != nil {
			return c, err
		}
	}
	return c, nil
}

// rotateSecret gives c a new secret, kept as the protocol needs it. c.Secret
// holds it for the answer that carries it; keep drops it from a verifier
// protocol's stored row.
func rotateSecret(c *store.ClientVPNCred, m managedProto) error {
	secret, err := newManagedSecret()
	if err != nil {
		return err
	}
	c.SecretSum = clientproto.SecretSum(secret)
	c.Secret, c.Verifier = "", ""
	if m.kind == credPlain {
		c.Secret = secret
	} else {
		v, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		c.Verifier = string(v)
		c.Secret = secret // for this answer only: the store keeps the verifier
	}
	return nil
}

// keep is c as it's stored: a verifier protocol's secret is dropped.
func keep(c store.ClientVPNCred) store.ClientVPNCred {
	if m, err := managedFor(c.Protocol); err == nil && m.kind == credVerifier {
		c.Secret = ""
	}
	return c
}

// VPN CA and client certificates.

const (
	certLife  = 72 * time.Hour // how long a certificate lasts; revoking it ends it sooner
	certRenew = 48 * time.Hour // renewed once it has less than this left
)

// vpnCRL is the CA's revocation list naming exactly revoked (serials in
// hex): kept, if that's what it names, so a bundle carrying it stays the same,
// or a new one, fresh.
func vpnCRL(kept string, revoked map[string]time.Time, ca *x509.Certificate, key *ecdsa.PrivateKey) (crl string, fresh bool, err error) {
	if b, _ := pem.Decode([]byte(kept)); b != nil {
		if l, err := x509.ParseRevocationList(b.Bytes); err == nil && l.CheckSignatureFrom(ca) == nil && len(l.RevokedCertificateEntries) == len(revoked) {
			same := true
			for _, e := range l.RevokedCertificateEntries {
				if _, ok := revoked[e.SerialNumber.Text(16)]; !ok {
					same = false
					break
				}
			}
			if same {
				return kept, false, nil
			}
		}
	}
	now := time.Now().UTC()
	tmpl := &x509.RevocationList{Number: big.NewInt(now.UnixMilli()), ThisUpdate: now, NextUpdate: now.Add(certLife)}
	serials := slices.Sorted(maps.Keys(revoked))
	for _, s := range serials {
		n, ok := new(big.Int).SetString(s, 16)
		if !ok {
			continue
		}
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: now})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, key)
	if err != nil {
		return "", false, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})), true, nil
}

// ensureVPNCRL signs a new revocation list and keeps it, if the kept one
// doesn't name what's revoked now. It runs before an edge is signed, which
// then finds it as it is; there's nothing to do until the CA exists.
func (s *Server) ensureVPNCRL(ctx context.Context) error {
	if c, err := s.cfg.Store.VPNCACert(ctx); err != nil || c == "" {
		return err
	}
	ca, key, err := s.vpnCA(ctx)
	if err != nil {
		return err
	}
	revoked, err := s.cfg.Store.VPNRevoked(ctx)
	if err != nil {
		return err
	}
	revoked, _ = splitRevoked(revoked)
	kept, err := s.cfg.Store.VPNCRL(ctx)
	if err != nil {
		return err
	}
	crl, fresh, err := vpnCRL(kept, revoked, ca, key)
	if err != nil || !fresh {
		return err
	}
	return s.cfg.Store.SetVPNCRL(ctx, crl)
}

// splitRevoked splits what's revoked into X.509 serials and Nebula
// fingerprints (sorted).
func splitRevoked(all map[string]time.Time) (x509 map[string]time.Time, nebula []string) {
	x509 = map[string]time.Time{}
	for k, v := range all {
		if fp, ok := strings.CutPrefix(k, store.NebulaRevokedPrefix); ok {
			nebula = append(nebula, fp)
		} else {
			x509[k] = v
		}
	}
	slices.Sort(nebula)
	return x509, nebula
}

// signingCRL is the revocation list for a bundle being signed, which only
// reads: the one ensureVPNCRL kept, or, if a revocation came after it, one
// made now and not kept.
func (s *Server) signingCRL(ctx context.Context) (string, error) {
	certPEM, keyPEM, err := s.cfg.Store.VPNCA(ctx, func() (string, string, error) { return "", "", errors.New("the server has no VPN CA yet") })
	if err != nil {
		return "", err
	}
	ca, key, err := parseVPNCA(certPEM, keyPEM)
	if err != nil {
		return "", err
	}
	revoked, err := s.cfg.Store.VPNRevokedNow(ctx)
	if err != nil {
		return "", err
	}
	revoked, _ = splitRevoked(revoked)
	kept, err := s.cfg.Store.VPNCRL(ctx)
	if err != nil {
		return "", err
	}
	crl, _, err := vpnCRL(kept, revoked, ca, key)
	return crl, err
}

func (s *Server) vpnCA(ctx context.Context) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, keyPEM, err := s.cfg.Store.VPNCA(ctx, makeVPNCA)
	if err != nil {
		return nil, nil, err
	}
	return parseVPNCA(certPEM, keyPEM)
}

func parseVPNCA(certPEM, keyPEM string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode([]byte(certPEM))
	kb, _ := pem.Decode([]byte(keyPEM))
	if cb == nil || kb == nil {
		return nil, nil, errors.New("the VPN CA in the database isn't PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("the VPN CA's key isn't ECDSA")
	}
	return cert, key, nil
}

func makeVPNCA() (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "netgraph VPN clients CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})), nil
}

// csrKey checks a client's certificate request and returns its public key and
// that key's digest. Only the key is used: everything the certificate says,
// the server decides.
func csrKey(csrPEM string) (any, string, error) {
	if len(csrPEM) > 8<<10 {
		return nil, "", errors.New("certificate request too large")
	}
	b, _ := pem.Decode([]byte(csrPEM))
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, "", errors.New("not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("the certificate request's signature: %w", err)
	}
	pk, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk.Curve != elliptic.P256() {
		return nil, "", errors.New("the certificate request's key isn't ECDSA P-256")
	}
	der, err := x509.MarshalPKIXPublicKey(pk)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(der)
	return pk, hex.EncodeToString(sum[:]), nil
}

// issueCert signs a certificate naming the client, for key.
func (s *Server) issueCert(ctx context.Context, client string, key any) (string, time.Time, error) {
	ca, caKey, err := s.vpnCA(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	id := managedUser(client)
	tmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: id},
		EmailAddresses: []string{id}, // IKEv2 binds an RFC 822 identity to this
		NotBefore:      now.Add(-5 * time.Minute),
		NotAfter:       now.Add(certLife),
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key, caKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), tmpl.NotAfter, nil
}

// draftListenerOf is an edge's listener as a person wrote it.
func (s *Server) draftListenerOf(ctx context.Context, edge, listener string) (*draftListener, error) {
	raw, err := s.cfg.Store.EdgeDraft(ctx, edge)
	if errors.Is(err, store.ErrNoEdge) || raw == nil {
		return nil, fmt.Errorf("edge %q has no configuration", edge)
	} else if err != nil {
		return nil, err
	}
	var d edgeDraft
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	for i := range d.Listeners {
		if d.Listeners[i].Name == listener {
			return &d.Listeners[i], nil
		}
	}
	return nil, fmt.Errorf("edge %q has no listener %q", edge, listener)
}

// managedVPN is what a client's vpn role connects to a managed listener
// with, and the credential as it's to be kept after this answer (changed
// when it is true).
func (s *Server) managedVPN(ctx context.Context, c store.Client, cred store.ClientVPNCred, rep clientproto.Report) (*clientproto.VPN, store.ClientVPNCred, bool, error) {
	l, err := s.draftListenerOf(ctx, c.VPN.Edge, c.VPN.Listener)
	if err != nil {
		return nil, cred, false, err
	}
	if l.Protocol != cred.Protocol || !l.ManagedClients {
		return nil, cred, false, nil // changed under it: a person reconnects it
	}
	m, err := managedFor(l.Protocol)
	if err != nil {
		return nil, cred, false, nil
	}
	host, port := splitEndpoint(c.VPN.Endpoint)
	v := &clientproto.VPN{Edge: c.VPN.Edge, Listener: c.VPN.Listener, Endpoint: c.VPN.Endpoint, Routes: c.VPN.Routes, DNS: c.VPN.DNS,
		Protocol: l.Protocol, Options: map[string]string{m.server: host}, Files: map[string]string{}}
	if m.user != "" {
		v.Options[m.user] = managedUser(c.Name)
	}
	if m.port != "" {
		if port == "" {
			port = l.Options[m.port]
		}
		if port != "" {
			v.Options[m.port] = port
		}
	}
	for _, k := range m.copy {
		if val := l.Options[k]; val != "" {
			v.Options[k] = val
		}
	}
	maps.Copy(v.Options, m.defaults)
	for _, k := range m.copyFiles {
		if f := l.Files[k]; f != "" {
			v.Files[k] = f
		}
	}
	if m.ca != "" && l.Files["cert"] != "" {
		// The listener's own certificate: the client trusts that, and
		// nothing else, for this server.
		v.Files[m.ca] = l.Files["cert"]
	}
	if m.server == "gateway" && l.Options["id"] != "" {
		v.Options["server-id"] = l.Options["id"]
	}
	changed := false
	switch m.kind {
	case credVerifier, credPlain:
		v.SecretOption = m.secret
		if rep.VPNSecretSum != cred.SecretSum || cred.SecretSum == "" {
			if m.kind == credVerifier || cred.Secret == "" {
				// The server can't send a verifier's secret again: make a new one.
				if err := rotateSecret(&cred, m); err != nil {
					return nil, cred, false, err
				}
				changed = true
			}
			v.Secret = cred.Secret
		}
	case credNebula:
		return s.managedNebula(ctx, c, cred, rep, l, v)
	case credCert:
		v.CertOption, v.KeyOption = "cert", "key"
		if rep.VPNCSR != "" {
			key, sum, err := csrKey(rep.VPNCSR)
			if err != nil {
				return nil, cred, false, err
			}
			if cred.Cert == "" || cred.KeySum != sum || time.Until(cred.NotAfter) < certRenew {
				if cred.Cert, cred.NotAfter, err = s.issueCert(ctx, c.Name, key); err != nil {
					return nil, cred, false, err
				}
				cred.KeySum = sum
				changed = true
			}
		}
		if cred.Cert == "" {
			return nil, cred, changed, nil // nothing to connect with until it sends a request
		}
		v.Cert = cred.Cert
	}
	return v, cred, changed, nil
}

// managedNebula is a Nebula client's profile: a certificate for its X25519
// key naming an overlay address on the lighthouse's network, the lighthouse
// as its static host, and the client's routes beyond the overlay through it.
func (s *Server) managedNebula(ctx context.Context, c store.Client, cred store.ClientVPNCred, rep clientproto.Report, l *draftListener, v *clientproto.VPN) (*clientproto.VPN, store.ClientVPNCred, bool, error) {
	pub, err := base64.StdEncoding.DecodeString(rep.VPNKey)
	if err != nil || len(pub) != 32 {
		return nil, cred, false, nil // nothing to certify until it reports its key
	}
	lh, err := nebulacert.ParsePEM(l.Files["cert"])
	if err != nil || len(lh.Networks) == 0 {
		return nil, cred, false, fmt.Errorf("listener %q: its own Nebula certificate (cert): %v", l.Name, err)
	}
	overlay := lh.Networks[0]
	changed := false
	addr, err := netip.ParseAddr(cred.Address)
	if err != nil || !overlay.Contains(addr) {
		if addr, err = s.nebulaAddress(ctx, c, overlay); err != nil {
			return nil, cred, false, err
		}
		cred.Address, cred.Cert, changed = addr.String(), "", true
	}
	if cred.Cert == "" || cred.KeySum != rep.VPNKey || time.Until(cred.NotAfter) < certRenew {
		caPEM, keyPEM, err := s.cfg.Store.NebulaCA(ctx, makeNebulaCA)
		if err != nil {
			return nil, cred, false, err
		}
		ca, err := nebulacert.ParsePEM(caPEM)
		if err != nil {
			return nil, cred, false, err
		}
		key, err := nebulacert.ParseCAKeyPEM(keyPEM)
		if err != nil {
			return nil, cred, false, err
		}
		cert, err := nebulacert.Issue(ca, key, managedUser(c.Name), netip.PrefixFrom(addr, overlay.Bits()), pub, time.Now().Add(certLife))
		if err != nil {
			return nil, cred, false, err
		}
		cred.Cert, cred.NotAfter, cred.KeySum, changed = cert.PEM(), cert.NotAfter, rep.VPNKey, true
	}
	caPEM, err := s.cfg.Store.NebulaCACert(ctx)
	if err != nil {
		return nil, cred, false, err
	}
	host, port := splitEndpoint(c.VPN.Endpoint)
	if port == "" {
		port = "4242"
	}
	lhAddr := overlay.Addr()
	v.Options = map[string]string{
		"static-hosts": lhAddr.String() + "=" + net.JoinHostPort(host, port),
		"lighthouses":  lhAddr.String(),
		"listen":       ":0",
	}
	var unsafe []string
	for _, r := range c.VPN.Routes {
		if p, err := netip.ParsePrefix(r); err == nil && p.Addr().Is4() && !overlay.Overlaps(p) {
			unsafe = append(unsafe, p.Masked().String()+"="+lhAddr.String())
		}
	}
	if len(unsafe) > 0 {
		v.Options["unsafe-routes"] = strings.Join(unsafe, ",")
	}
	trust := l.Files["ca"]
	if trust != "" && !strings.HasSuffix(trust, "\n") {
		trust += "\n"
	}
	v.Files = map[string]string{"ca": trust + caPEM, "cert": cred.Cert}
	v.NebulaKeyOption = "key"
	return v, cred, changed, nil
}

// nebulaAddress is a free overlay address for a client, from the top of the
// lighthouse's network down: neither the lighthouse's nor another managed
// client's on that listener. A person's own hosts should keep to the bottom.
func (s *Server) nebulaAddress(ctx context.Context, c store.Client, overlay netip.Prefix) (netip.Addr, error) {
	creds, err := s.cfg.Store.ClientVPNCreds(ctx, c.VPN.Edge)
	if err != nil {
		return netip.Addr{}, err
	}
	taken := map[netip.Addr]bool{overlay.Addr(): true}
	for _, o := range creds {
		if o.Listener == c.VPN.Listener && o.Client != c.Name {
			if a, err := netip.ParseAddr(o.Address); err == nil {
				taken[a] = true
			}
		}
	}
	base := overlay.Masked().Addr().As4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint32(1) << (32 - overlay.Bits())
	for i := size - 2; i >= 1 && i < size; i-- {
		v := n + i
		a := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("the overlay %s has no address left for a managed client", overlay)
}

func makeNebulaCA() (string, string, error) {
	ca, key, err := nebulacert.NewCA("netgraph VPN clients CA", time.Now().AddDate(20, 0, 0))
	if err != nil {
		return "", "", err
	}
	return ca.PEM(), nebulacert.CAKeyPEM(key), nil
}

// splitEndpoint is host and port from "host", "host:port" or "[v6]:port".
func splitEndpoint(ep string) (string, string) {
	if h, p, err := net.SplitHostPort(ep); err == nil {
		return h, p
	}
	return strings.Trim(ep, "[]"), ""
}

// expandManaged adds a listener's managed clients to it as it's signed: their
// secrets or verifiers to its users file, or the VPN CA to the CAs it trusts,
// with the CA's revocation list.
func expandManaged(l *edgeconf.Listener, mc managedSigning) error {
	creds, caCert := mc.creds, mc.caCert
	m, err := managedFor(l.Protocol)
	if err != nil {
		return err
	}
	var mine []store.ClientVPNCred
	for _, c := range creds {
		if c.Listener == l.Name && c.Protocol == l.Protocol {
			mine = append(mine, c)
		}
	}
	switch m.kind {
	case credVerifier, credPlain:
		if len(mine) == 0 {
			return nil
		}
		var b strings.Builder
		b.WriteString(l.Files[m.usersFile])
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		for _, c := range mine {
			secret := c.Verifier
			if m.kind == credPlain {
				secret = c.Secret
			}
			if secret == "" {
				continue
			}
			fmt.Fprintf(&b, "%s:%s\n", managedUser(c.Client), secret)
		}
		l.Files = maps.Clone(l.Files)
		if l.Files == nil {
			l.Files = map[string]string{}
		}
		l.Files[m.usersFile] = b.String()
	case credCert:
		if l.Files["cert"] == "" || l.Files["key"] == "" {
			return fmt.Errorf("%s takes managed clients' certificates only with a certificate of its own (cert and key)", l.Protocol)
		}
		if caCert == "" {
			return errors.New("the server has no VPN CA yet") // ensureVPNCA makes it first
		}
		l.Files = maps.Clone(l.Files)
		t := l.Files[m.trust]
		if t != "" && !strings.HasSuffix(t, "\n") {
			t += "\n"
		}
		l.Files[m.trust] = t + caCert
		if m.crl != "" && mc.crl != "" {
			if l.Files[m.crl] != "" {
				return fmt.Errorf("%s takes the VPN CA's revocation list for its managed clients: leave %s out", l.Protocol, m.crl)
			}
			l.Files[m.crl] = mc.crl
		}
	case credNebula:
		if l.Files["cert"] == "" || l.Files["ca"] == "" {
			return errors.New("nebula takes managed clients only as a lighthouse with its own ca, cert and key")
		}
		if mc.nebulaCA == "" {
			return errors.New("the server has no Nebula CA yet") // ensureVPNCA makes it first
		}
		l.Files = maps.Clone(l.Files)
		t := l.Files["ca"]
		if !strings.HasSuffix(t, "\n") {
			t += "\n"
		}
		l.Files["ca"] = t + mc.nebulaCA
		if len(mc.nebulaBlocked) > 0 {
			l.Options = maps.Clone(l.Options)
			if l.Options == nil {
				l.Options = map[string]string{}
			}
			list := mc.nebulaBlocked
			if own := l.Options["blocklist"]; own != "" {
				list = append([]string{own}, list...)
			}
			l.Options["blocklist"] = strings.Join(list, ",")
		}
	}
	return nil
}

// setManagedClientVPN connects a client through a listener that takes
// managed clients: the credential is made now, or for a certificate when the
// client next sends its request, and the edge is re-signed with it.
func (s *Server) setManagedClientVPN(w http.ResponseWriter, r *http.Request, c store.Client, edge string, l *draftListener, body wgPeerReq) {
	ctx := r.Context()
	if !l.ManagedClients {
		httpError(w, http.StatusBadRequest, fmt.Errorf("listener %q doesn't take managed clients: set \"managed_clients\": true in its configuration", l.Name))
		return
	}
	if _, err := managedFor(l.Protocol); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if !endpointRE.MatchString(body.Endpoint) {
		httpError(w, http.StatusBadRequest, errors.New("the endpoint the client reaches the edge at is required (host or host:port)"))
		return
	}
	for _, rt := range append(append([]string{}, body.Routes...), body.DNS...) {
		if _, err := netip.ParsePrefix(rt); err != nil {
			if _, err := netip.ParseAddr(rt); err != nil {
				httpError(w, http.StatusBadRequest, fmt.Errorf("%q is neither a prefix nor an address", rt))
				return
			}
		}
	}
	if c.VPN != nil {
		s.dropClientVPN(ctx, c.Name, c.VPN)
	}
	cred, err := newCred(c.Name, edge, l.Name, l.Protocol)
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.cfg.Store.PutClientVPNCred(ctx, keep(cred)); err != nil {
		s.fail(w, err)
		return
	}
	v := &store.ClientVPN{Edge: edge, Listener: l.Name, Protocol: l.Protocol, Endpoint: body.Endpoint, Routes: body.Routes, DNS: body.DNS}
	if err := s.cfg.Store.SetClientVPN(ctx, c.Name, v); err != nil {
		s.fail(w, err)
		return
	}
	version, err := s.cfg.Store.SetEdgeConfig(ctx, edge, nil, s.signer(ctx, edge, false))
	if err != nil {
		_ = s.cfg.Store.SetClientVPN(ctx, c.Name, nil)
		_ = s.cfg.Store.DeleteClientVPNCred(ctx, c.Name)
		s.fail(w, err)
		return
	}
	s.wake.bump(c.Name)
	writeJSON(w, map[string]any{"vpn": v, "version": version})
}

// ensureVPNCA makes the VPN CA, if a draft's managed listeners take
// certificates and there's none yet. It runs before an edge is signed, which
// only reads it.
func (s *Server) ensureVPNCA(ctx context.Context, draft []byte) error {
	var d edgeDraft
	if err := json.Unmarshal(draft, &d); err != nil {
		return nil // the signer says what's wrong with it
	}
	for _, l := range d.Listeners {
		m, err := managedFor(l.Protocol)
		if !l.ManagedClients || err != nil {
			continue
		}
		switch m.kind {
		case credCert:
			if _, _, err := s.vpnCA(ctx); err != nil {
				return err
			}
			if err := s.ensureVPNCRL(ctx); err != nil {
				return err
			}
		case credNebula:
			if _, _, err := s.cfg.Store.NebulaCA(ctx, makeNebulaCA); err != nil {
				return err
			}
		}
	}
	return nil
}
