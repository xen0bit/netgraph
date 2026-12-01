package api

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/nebulacert"
)

func testCertPEM(t *testing.T) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.example"}, DNSNames: []string{"vpn.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func testCSR(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "whatever the client says"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), k
}

// A netgraph-client's vpn role connects through any listener a person marked
// managed_clients, in the protocol's own way:
//   - a password protocol gets a secret made for the machine and kept as a
//     verifier, sent once and replaced if the client says it lacks it;
//   - an MS-CHAPv2 one gets a secret the edge holds as it is;
//   - a certificate one gets a certificate the server's VPN CA signs for the
//     client's own key, which the listener then trusts.
//
// Each is "<name>@client". Forgetting the machine takes it out of the edge's
// configuration. A protocol with no way to tell one machine from another isn't
// offered. If this fails, a machine connects with what another holds, or
// keeps connecting once it's forgotten.
func TestManagedClientsConnectByProtocol(t *testing.T) {
	srv, pubText := edgeServer(t, true)
	pub, _ := edgeconf.ParsePublicKey(pubText)
	u := srv.URL
	ok := func(c edgeCall) []byte {
		t.Helper()
		code, body := c.do(t, u)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
		return body
	}
	var issued struct{ Token string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/branch/enrollment", "adm-tok", "", nil}), &issued)
	var edgeCred struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch", "token": issued.Token}}), &edgeCred)
	bundle := func() edgeconf.Bundle {
		t.Helper()
		var s edgeconf.Signed
		_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", edgeCred.Credential, "branch", nil}), &s)
		b, err := edgeconf.Open(pub, s, "branch")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	listener := func(b edgeconf.Bundle, name string) edgeconf.Listener {
		for _, l := range b.Listeners {
			if l.Name == name {
				return l
			}
		}
		t.Fatalf("no listener %s", name)
		return edgeconf.Listener{}
	}

	cert, key := testCertPEM(t)
	tls := map[string]string{"cert": cert, "key": key}
	if code, body := (edgeCall{"PUT", "/api/v1/edges/branch/config", "adm-tok", "", map[string]any{"listeners": []any{
		map[string]any{"name": "tok", "protocol": "masque", "managed_clients": true, "files": tls},
	}}}).do(t, u); code != http.StatusBadRequest || !strings.Contains(string(body), "shared by every client") {
		t.Fatalf("a protocol that can't tell machines apart: %d %s", code, body)
	}
	if code, body := (edgeCall{"PUT", "/api/v1/edges/branch/config", "adm-tok", "", map[string]any{"listeners": []any{
		map[string]any{"name": "ike", "protocol": "ikev2", "managed_clients": true, "options": map[string]string{"psk": "p", "id": "vpn.example"}},
	}}}).do(t, u); code != http.StatusBadRequest || !strings.Contains(string(body), "certificate of its own") {
		t.Fatalf("certificates for clients of a listener with none of its own: %d %s", code, body)
	}
	ok(edgeCall{"PUT", "/api/v1/edges/branch/config", "adm-tok", "", map[string]any{"listeners": []any{
		map[string]any{"name": "ssl", "protocol": "anyconnect", "managed_clients": true, "options": map[string]string{"port": "8443", "user": "carol", "password": "static"}, "files": tls},
		map[string]any{"name": "sstp", "protocol": "sstp", "managed_clients": true, "files": tls},
		map[string]any{"name": "ovpn", "protocol": "openvpn", "managed_clients": true, "options": map[string]string{"cipher": "AES-256-GCM"},
			"files": map[string]string{"ca": "OWN-CA\n", "cert": cert, "key": key, "tls-crypt": "STATIC-KEY"}},
		map[string]any{"name": "plain", "protocol": "fortinet", "files": tls},
	}}})
	if code, _ := (edgeCall{"PUT", "/api/v1/vpn/users/x@client", "adm-tok", "", map[string]any{"password": "p"}}).do(t, u); code != http.StatusBadRequest {
		t.Errorf("a VPN user named as a machine: %d", code)
	}

	// Three machines, enrolled, each connected through one listener.
	machine := func(name string) string {
		t.Helper()
		var iss struct{ Token string }
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/clients/" + name + "/enrollment", "adm-tok", "", map[string]any{"roles": []string{"vpn"}}}), &iss)
		var c struct{ Credential string }
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/enroll", "", "", map[string]string{"client": name, "token": iss.Token}}), &c)
		return c.Credential
	}
	manifest := func(cred string, rep clientproto.Report) *clientproto.VPN {
		t.Helper()
		rep.Allowed = []string{"vpn"}
		var m clientproto.Manifest
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/manifest", cred, "", rep}), &m)
		return m.VPN
	}
	laptop, kiosk, server := machine("laptop"), machine("kiosk"), machine("server")
	if code, body := (edgeCall{"PUT", "/api/v1/clients/laptop/vpn", "adm-tok", "", map[string]any{"edge": "branch", "listener": "plain", "endpoint": "vpn.example"}}).do(t, u); code != http.StatusBadRequest || !strings.Contains(string(body), "managed_clients") {
		t.Fatalf("a listener that doesn't take managed clients: %d %s", code, body)
	}
	ok(edgeCall{"PUT", "/api/v1/clients/laptop/vpn", "adm-tok", "", map[string]any{"edge": "branch", "listener": "ssl", "endpoint": "vpn.example"}})
	ok(edgeCall{"PUT", "/api/v1/clients/kiosk/vpn", "adm-tok", "", map[string]any{"edge": "branch", "listener": "sstp", "endpoint": "vpn.example:4443"}})
	ok(edgeCall{"PUT", "/api/v1/clients/server/vpn", "adm-tok", "", map[string]any{"edge": "branch", "listener": "ovpn", "endpoint": "vpn.example"}})

	// AnyConnect: a secret, sent once, kept as a verifier.
	v := manifest(laptop, clientproto.Report{})
	if v == nil || v.Protocol != "anyconnect" || v.Secret == "" || v.SecretOption != "password" || v.Options["user"] != "laptop@client" ||
		v.Options["server"] != "vpn.example" || v.Options["port"] != "8443" || v.Files["ca"] != cert {
		t.Fatalf("laptop's profile: %+v", v)
	}
	secret := v.Secret
	users := listener(bundle(), "ssl").Files["users-file"]
	line := ""
	for _, l := range strings.Split(users, "\n") {
		if strings.HasPrefix(l, "laptop@client:") {
			line = l
		}
	}
	if line == "" || bcrypt.CompareHashAndPassword([]byte(strings.TrimPrefix(line, "laptop@client:")), []byte(secret)) != nil || strings.Contains(users, secret) {
		t.Fatalf("the ssl listener's users: %q", users)
	}
	if l := listener(bundle(), "ssl"); l.Options["user"] != "carol" {
		t.Errorf("the listener's own user went: %+v", l.Options)
	}
	before := bundle().Version
	if v := manifest(laptop, clientproto.Report{VPNSecretSum: clientproto.SecretSum(secret)}); v == nil || v.Secret != "" {
		t.Fatalf("sent the secret again: %+v", v)
	}
	if bundle().Version != before {
		t.Error("re-signed the edge with nothing changed")
	}
	if v := manifest(laptop, clientproto.Report{}); v == nil || v.Secret == "" || v.Secret == secret {
		t.Fatalf("a client that lost its secret: %+v", v)
	}
	if strings.Contains(listener(bundle(), "ssl").Files["users-file"], line) {
		t.Error("the old secret still works after it was replaced")
	}

	// SSTP: the edge needs the secret itself; it's sent again as it is.
	v = manifest(kiosk, clientproto.Report{})
	if v == nil || v.Secret == "" || v.Options["port"] != "4443" || !strings.Contains(listener(bundle(), "sstp").Files["users-file"], "kiosk@client:"+v.Secret+"\n") {
		t.Fatalf("kiosk: %+v, users %q", v, listener(bundle(), "sstp").Files["users-file"])
	}
	if again := manifest(kiosk, clientproto.Report{}); again.Secret != v.Secret {
		t.Error("an SSTP secret was replaced, not sent again")
	}

	// OpenVPN: nothing until the client sends a request, then a certificate
	// for its key, naming it, from the CA the listener now trusts.
	if v := manifest(server, clientproto.Report{}); v != nil {
		t.Fatalf("a profile with no certificate: %+v", v)
	}
	csr, _ := testCSR(t)
	v = manifest(server, clientproto.Report{VPNCSR: csr})
	if v == nil || v.Cert == "" || v.CertOption != "cert" || v.KeyOption != "key" || v.Files["tls-crypt"] != "STATIC-KEY" || v.Options["cipher"] != "AES-256-GCM" || v.Options["remote"] != "vpn.example" {
		t.Fatalf("server's profile: %+v", v)
	}
	b, _ := pem.Decode([]byte(v.Cert))
	leaf, _ := x509.ParseCertificate(b.Bytes)
	trust := listener(bundle(), "ovpn").Files["ca"]
	if !strings.HasPrefix(trust, "OWN-CA\n") {
		t.Fatalf("the listener's own CA went: %q", trust)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(trust))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("the client's certificate doesn't chain to what the listener trusts: %v", err)
	}
	if leaf.Subject.CommonName != "server@client" || len(leaf.EmailAddresses) != 1 || leaf.EmailAddresses[0] != "server@client" || time.Until(leaf.NotAfter) > certLife {
		t.Fatalf("the certificate: %v %v until %v", leaf.Subject, leaf.EmailAddresses, leaf.NotAfter)
	}
	if again := manifest(server, clientproto.Report{VPNCSR: csr}); again.Cert != v.Cert {
		t.Error("a new certificate for the same key, well within its life")
	}
	if crl := listener(bundle(), "ovpn").Files["crl-verify"]; len(revokedBy(t, crl, trust)) != 0 {
		t.Errorf("a list naming certificates before any was revoked: %v", revokedBy(t, crl, trust))
	}
	csr2, _ := testCSR(t)
	rekeyed := manifest(server, clientproto.Report{VPNCSR: csr2})
	if rekeyed.Cert == v.Cert {
		t.Error("a new key kept the old certificate")
	}
	// The certificate for the key it no longer holds is revoked, on the list
	// the CA signs, at the listener; the new one isn't.
	crl := listener(bundle(), "ovpn").Files["crl-verify"]
	if got := revokedBy(t, crl, trust); len(got) != 1 || got[0] != leaf.SerialNumber.Text(16) {
		t.Fatalf("revoked after a new key: %v, want %s", got, leaf.SerialNumber.Text(16))
	}
	if code, _ := (edgeCall{"POST", "/api/v1/client/manifest", server, "", clientproto.Report{Allowed: []string{"vpn"}, VPNCSR: "garbage"}}).do(t, u); code/100 == 2 {
		t.Error("a request that isn't one")
	}

	// The profile a client writes from it.
	files, sum, err := v.Profile("/state/vpn", "", "KEY", "")
	if err != nil || sum == "" || !strings.Contains(string(files["/state/vpn/profiles/netgraph.json"]), `"cert": "/state/vpn/files/cert"`) || string(files["/state/vpn/files/key"]) != "KEY" {
		t.Fatalf("profile: %v %v", files, err)
	}

	// Forgotten, it's gone from the edge.
	ok(edgeCall{"DELETE", "/api/v1/clients/kiosk", "adm-tok", "", nil})
	if listener(bundle(), "ovpn").Files["crl-verify"] != crl {
		t.Error("the list changed with nothing more revoked: listeners would restart for nothing")
	}
	if strings.Contains(listener(bundle(), "sstp").Files["users-file"], "kiosk@client") {
		t.Error("a forgotten client's secret is still at the edge")
	}
	// Disconnected, too.
	ok(edgeCall{"DELETE", "/api/v1/clients/laptop/vpn", "adm-tok", "", nil})
	if strings.Contains(listener(bundle(), "ssl").Files["users-file"], "laptop@client") {
		t.Error("a disconnected client's verifier is still at the edge")
	}
	// A forgotten machine's certificate stops working now, not when it runs
	// out.
	b2, _ := pem.Decode([]byte(rekeyed.Cert))
	leaf2, _ := x509.ParseCertificate(b2.Bytes)
	ok(edgeCall{"DELETE", "/api/v1/clients/server", "adm-tok", "", nil})
	if got := revokedBy(t, listener(bundle(), "ovpn").Files["crl-verify"], trust); len(got) != 2 || !slices.Contains(got, leaf2.SerialNumber.Text(16)) {
		t.Errorf("revoked after forgetting it: %v, want %s too", got, leaf2.SerialNumber.Text(16))
	}
	list := ok(edgeCall{"GET", "/api/v1/clients", "adm-tok", "", nil})
	if strings.Contains(string(list), "$2") || strings.Contains(string(list), "CERTIFICATE") {
		t.Errorf("the client list holds credentials: %s", list)
	}
}

// revokedBy is the serials (hex) a revocation list names, after checking a
// CA in trust signed it.
func revokedBy(t *testing.T, crlPEM, trust string) []string {
	t.Helper()
	b, _ := pem.Decode([]byte(crlPEM))
	if b == nil || b.Type != "X509 CRL" {
		t.Fatalf("no revocation list: %q", crlPEM)
	}
	l, err := x509.ParseRevocationList(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signed := false
	for rest := []byte(trust); ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if ca, err := x509.ParseCertificate(blk.Bytes); err == nil && l.CheckSignatureFrom(ca) == nil {
			signed = true
		}
	}
	if !signed {
		t.Fatal("the list isn't signed by a CA the listener trusts")
	}
	var out []string
	for _, e := range l.RevokedCertificateEntries {
		out = append(out, e.SerialNumber.Text(16))
	}
	return out
}

// A client's certificate request is bytes a client sent: bounded, and only
// an ECDSA P-256 key whose signature checks comes out of it.
func FuzzCSRKey(f *testing.F) {
	csr, _ := testCSR(&testing.T{})
	f.Add(csr)
	f.Add("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")
	f.Fuzz(func(t *testing.T, s string) {
		k, sum, err := csrKey(s)
		if err == nil && (k == nil || len(sum) != 64) {
			t.Fatalf("a key with no digest: %v %q", k, sum)
		}
	})
}

// AmneziaWG is WireGuard in disguise: a netgraph-client gets a peer for the
// key it made, as on WireGuard, and a profile carrying the listener's
// disguise, which both ends must share, and the option its own private key
// goes in. A person's device isn't offered one: its config couldn't say the
// disguise.
func TestManagedClientsOnAmneziaWG(t *testing.T) {
	srv, pubText := edgeServer(t, true)
	pub, _ := edgeconf.ParsePublicKey(pubText)
	u := srv.URL
	ok := func(c edgeCall) []byte {
		t.Helper()
		code, body := c.do(t, u)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
		return body
	}
	var issued struct{ Token string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/branch/enrollment", "adm-tok", "", nil}), &issued)
	var edgeCred struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch", "token": issued.Token}}), &edgeCred)

	serverKey := wgKey(make([]byte, 32))
	serverPub, _ := wgPublic(serverKey)
	ok(edgeCall{"PUT", "/api/v1/edges/branch/config", "adm-tok", "", map[string]any{"listeners": []any{
		map[string]any{"name": "awg", "protocol": "amneziawg", "options": map[string]string{
			"private-key": serverKey, "address": "10.79.0.1/24", "listen-port": "51999",
			"type-init": "1185921471", "type-resp": "1449393287", "pad-init": "37", "pad-resp": "91"}},
	}}})
	if code, body := (edgeCall{"POST", "/api/v1/edges/branch/peers", "adm-tok", "", map[string]any{"listener": "awg", "name": "phone", "endpoint": "vpn.example"}}).do(t, u); code != http.StatusBadRequest || !strings.Contains(string(body), "netgraph-client") {
		t.Fatalf("a person's peer on AmneziaWG: %d %s", code, body)
	}

	var iss struct{ Token string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/clients/box/enrollment", "adm-tok", "", map[string]any{"roles": []string{"vpn"}}}), &iss)
	var c struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/enroll", "", "", map[string]string{"client": "box", "token": iss.Token}}), &c)
	clientPriv := wgKey(append(make([]byte, 31), 7))
	clientPub, _ := wgPublic(clientPriv)
	manifest := func() *clientproto.VPN {
		t.Helper()
		var m clientproto.Manifest
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/manifest", c.Credential, "", clientproto.Report{Allowed: []string{"vpn"}, VPNKey: clientPub}}), &m)
		return m.VPN
	}
	manifest() // reports its key
	ok(edgeCall{"PUT", "/api/v1/clients/box/vpn", "adm-tok", "", map[string]any{"edge": "branch", "listener": "awg", "endpoint": "vpn.example", "routes": []string{"10.79.0.0/24", "192.168.5.0/24"}}})

	v := manifest()
	if v == nil || v.Protocol != "amneziawg" || v.WireGuard() || v.WGKeyOption != "private-key" || v.Secret != "" {
		t.Fatalf("box's profile: %+v", v)
	}
	want := map[string]string{"endpoint": "vpn.example:51999", "public-key": serverPub, "address": "10.79.0.2/32", "allowed-ips": "10.79.0.0/24,192.168.5.0/24",
		"type-init": "1185921471", "type-resp": "1449393287", "pad-init": "37", "pad-resp": "91"}
	for k, val := range want {
		if v.Options[k] != val {
			t.Errorf("option %s = %q, want %q", k, v.Options[k], val)
		}
	}
	if v.Options["preshared-key"] == "" || v.Options["private-key"] != "" {
		t.Errorf("keys: %+v", v.Options)
	}
	files, _, err := v.Profile("/state/vpn", "", "", clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	var prof struct{ Options map[string]string }
	_ = json.Unmarshal(files["/state/vpn/profiles/netgraph.json"], &prof)
	if prof.Options["private-key"] != clientPriv {
		t.Errorf("the profile's private key: %q", prof.Options["private-key"])
	}

	// The edge has the peer, for the client's key.
	var s edgeconf.Signed
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", edgeCred.Credential, "branch", nil}), &s)
	b, err := edgeconf.Open(pub, s, "branch")
	if err != nil {
		t.Fatal(err)
	}
	if peers := b.Listeners[0].Options["peers"]; !strings.Contains(peers, clientPub) || !strings.Contains(peers, v.Options["preshared-key"]) || !strings.Contains(peers, "10.79.0.2/32") {
		t.Fatalf("the listener's peers: %s", peers)
	}
	// A client reporting another key gets nothing for the old peer.
	var m clientproto.Manifest
	other, _ := wgPublic(wgKey(append(make([]byte, 31), 9)))
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/manifest", c.Credential, "", clientproto.Report{Allowed: []string{"vpn"}, VPNKey: other}}), &m)
	if m.VPN != nil {
		t.Errorf("a profile for a key the client no longer holds: %+v", m.VPN)
	}
	// Disconnected, the peer goes.
	ok(edgeCall{"DELETE", "/api/v1/clients/box/vpn", "adm-tok", "", nil})
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", edgeCred.Credential, "branch", nil}), &s)
	if b, _ = edgeconf.Open(pub, s, "branch"); strings.Contains(b.Listeners[0].Options["peers"], clientPub) {
		t.Error("a disconnected client's peer is still at the edge")
	}
}

// Nebula: the server's Nebula CA signs a certificate for the X25519 key the
// client made (its WireGuard key), naming an overlay address from the
// lighthouse's network, top down; the lighthouse trusts that CA beside its
// own, and once the machine is disconnected refuses the certificate by
// fingerprint.
func TestManagedClientsOnNebula(t *testing.T) {
	srv, pubText := edgeServer(t, true)
	pub, _ := edgeconf.ParsePublicKey(pubText)
	u := srv.URL
	ok := func(c edgeCall) []byte {
		t.Helper()
		code, body := c.do(t, u)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
		return body
	}
	var issued struct{ Token string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/branch/enrollment", "adm-tok", "", nil}), &issued)
	var edgeCred struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch", "token": issued.Token}}), &edgeCred)
	bundle := func() edgeconf.Listener {
		t.Helper()
		var s edgeconf.Signed
		_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", edgeCred.Credential, "branch", nil}), &s)
		b, err := edgeconf.Open(pub, s, "branch")
		if err != nil {
			t.Fatal(err)
		}
		return b.Listeners[0]
	}

	// A person's own mesh CA and lighthouse.
	personCA, personKey, _ := nebulacert.NewCA("home", time.Now().AddDate(1, 0, 0))
	lhKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	lh, _ := nebulacert.Issue(personCA, personKey, "lighthouse", netip.MustParsePrefix("10.42.0.1/24"), lhKey.PublicKey().Bytes(), time.Now().AddDate(1, 0, 0))
	ok(edgeCall{"PUT", "/api/v1/edges/branch/config", "adm-tok", "", map[string]any{"listeners": []any{
		map[string]any{"name": "mesh", "protocol": "nebula", "managed_clients": true, "options": map[string]string{"listen": ":4242"},
			"files": map[string]string{"ca": personCA.PEM(), "cert": lh.PEM(), "key": nebulacert.KeyPEM(lhKey.Bytes())}},
	}}})

	var iss struct{ Token string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/clients/box/enrollment", "adm-tok", "", map[string]any{"roles": []string{"vpn"}}}), &iss)
	var c struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/enroll", "", "", map[string]string{"client": "box", "token": iss.Token}}), &c)
	ck, _ := ecdh.X25519().GenerateKey(rand.Reader)
	clientPriv, clientPub := wgKey(ck.Bytes()), wgKey(ck.PublicKey().Bytes())
	manifest := func() *clientproto.VPN {
		t.Helper()
		var m clientproto.Manifest
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/client/manifest", c.Credential, "", clientproto.Report{Allowed: []string{"vpn"}, VPNKey: clientPub}}), &m)
		return m.VPN
	}
	manifest()
	ok(edgeCall{"PUT", "/api/v1/clients/box/vpn", "adm-tok", "", map[string]any{"edge": "branch", "listener": "mesh", "endpoint": "vpn.example", "routes": []string{"10.78.0.0/24"}}})

	v := manifest()
	if v == nil || v.Protocol != "nebula" || v.NebulaKeyOption != "key" {
		t.Fatalf("box's profile: %+v", v)
	}
	if v.Options["static-hosts"] != "10.42.0.1=vpn.example:4242" || v.Options["lighthouses"] != "10.42.0.1" || v.Options["unsafe-routes"] != "10.78.0.0/24=10.42.0.1" {
		t.Errorf("options %+v", v.Options)
	}
	cert, err := nebulacert.ParsePEM(v.Files["cert"])
	if err != nil {
		t.Fatal(err)
	}
	ourCA, err := nebulacert.ParsePEM(strings.TrimPrefix(v.Files["ca"], personCA.PEM()))
	if err != nil || !strings.HasPrefix(v.Files["ca"], personCA.PEM()) {
		t.Fatalf("the client's trust: %v", err)
	}
	if cert.Name != "box@client" || cert.Networks[0].String() != "10.42.0.254/24" || wgKey(cert.PublicKey) != clientPub || !cert.CheckSignature(ourCA.PublicKey) {
		t.Fatalf("the certificate: %+v", cert)
	}
	files, _, err := v.Profile("/state/vpn", "", "", clientPriv)
	if err != nil || !strings.Contains(string(files["/state/vpn/files/key"]), "NEBULA X25519 PRIVATE KEY") {
		t.Fatalf("profile: %v", err)
	}
	if again := manifest(); again.Files["cert"] != v.Files["cert"] {
		t.Error("a new certificate for the same key, well within its life")
	}
	l := bundle()
	if !strings.Contains(l.Files["ca"], ourCA.PEM()) || !strings.HasPrefix(l.Files["ca"], personCA.PEM()) || l.Options["blocklist"] != "" {
		t.Fatalf("the lighthouse: ca %q, blocklist %q", l.Files["ca"], l.Options["blocklist"])
	}
	ok(edgeCall{"DELETE", "/api/v1/clients/box/vpn", "adm-tok", "", nil})
	if got := bundle().Options["blocklist"]; got != cert.Fingerprint() {
		t.Errorf("blocklist after disconnecting: %q, want %s", got, cert.Fingerprint())
	}
}
