package api

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
	"github.com/xen0bit/netgraph/internal/wire"
)

// An admin makes a WireGuard peer for a person's laptop: the server picks the
// next free tunnel address, signs the peer into the edge's configuration,
// lets an access rule name it, and answers with the client config once. The
// private key is in that answer and nowhere else. A session from the peer is
// named after it. If this fails, handing someone a WireGuard profile means
// editing keys by hand, or a peer's private key is kept where it can leak.
func TestAWireGuardPeerIsMadeSignedInAndNamed(t *testing.T) {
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
	var issued struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "adm-tok", "", nil}), &issued)
	var cred struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch-1", "token": issued.Token}}), &cred)

	serverKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	office := map[string]any{"name": "office", "protocol": "wireguard", "options": map[string]string{
		"private-key": wgKey(serverKey.Bytes()), "address": "10.10.10.1/24", "listen-port": "51999", "peer-allowed-ips": "10.10.10.2/32"},
		"access": map[string]any{"default": "deny", "rules": []map[string]any{{"action": "allow", "users": []string{"carol-laptop"}, "to": []string{"10.78.0.0/24"}}}}}
	ok(edgeCall{"PUT", "/api/v1/edges/branch-1/config", "adm-tok", "", map[string]any{"listeners": []any{office}}})

	if code, _ := (edgeCall{"POST", "/api/v1/edges/branch-1/peers", "rd-tok", "", map[string]any{"listener": "office", "name": "x", "endpoint": "vpn.example.com"}}).do(t, u); code != http.StatusForbidden {
		t.Fatalf("a viewer made a peer: %d", code)
	}
	var made struct {
		Peer    store.WGPeer `json:"peer"`
		Version uint64       `json:"version"`
		Config  string       `json:"config"`
	}
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/branch-1/peers", "adm-tok", "", map[string]any{
		"listener": "office", "name": "carol-laptop", "endpoint": "vpn.example.com", "routes": []string{"10.10.10.0/24", "10.78.0.0/24"}}}), &made)
	serverPub := wgKey(serverKey.PublicKey().Bytes())
	for _, want := range []string{"Address = 10.10.10.3/32", "PublicKey = " + serverPub, "Endpoint = vpn.example.com:51999", "AllowedIPs = 10.10.10.0/24, 10.78.0.0/24", "PrivateKey = ", "PresharedKey = "} {
		if !strings.Contains(made.Config, want) {
			t.Errorf("the client config lacks %q:\n%s", want, made.Config)
		}
	}
	if made.Peer.Address != "10.10.10.3/32" || made.Version != 2 {
		t.Fatalf("the peer: %+v, version %d", made.Peer, made.Version)
	}
	if code, _ := (edgeCall{"POST", "/api/v1/edges/branch-1/peers", "adm-tok", "", map[string]any{"listener": "office", "name": "carol-laptop", "endpoint": "vpn.example.com"}}).do(t, u); code != http.StatusConflict {
		t.Errorf("a second peer with the same name: %d", code)
	}

	var s edgeconf.Signed
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", cred.Credential, "branch-1", nil}), &s)
	b, err := edgeconf.Open(pub, s, "branch-1")
	if err != nil {
		t.Fatal(err)
	}
	l := b.Listeners[0]
	if !strings.Contains(l.Options["peers"], made.Peer.PublicKey) || !strings.Contains(l.Options["peers"], `"10.10.10.3/32"`) {
		t.Errorf("the edge's peers option: %s", l.Options["peers"])
	}
	if got := l.Access.Rules[0].Users; len(got) != 1 || got[0] != made.Peer.PublicKey {
		t.Errorf("the rule naming carol-laptop names %v, want her key", got)
	}
	private := strings.TrimSpace(strings.SplitN(strings.SplitN(made.Config, "PrivateKey = ", 2)[1], "\n", 2)[0])
	list := ok(edgeCall{"GET", "/api/v1/edges/branch-1/peers", "rd-tok", "", nil})
	draft := ok(edgeCall{"GET", "/api/v1/edges/branch-1/config", "adm-tok", "", nil})
	for name, b := range map[string][]byte{"the peer list": list, "the configuration": draft, "the edge's bundle": s.Bundle} {
		if bytes.Contains(b, []byte(private)) {
			t.Errorf("%s holds the peer's private key", name)
		}
	}
	psk := strings.TrimSpace(strings.SplitN(strings.SplitN(made.Config, "PresharedKey = ", 2)[1], "\n", 2)[0])
	if len(psk) != 44 || bytes.Contains(list, []byte(psk)) || bytes.Contains(list, []byte(`"psk"`)) {
		t.Error("the peer list holds the preshared key")
	}

	// A session from the peer is named after it.
	at := time.Now().Add(-time.Minute).UTC()
	ev, _ := json.Marshal(wire.Event{Seq: 1, Type: wire.TypeVPNSession, TS: at, VPNSession: &wire.VPNSession{
		Listener: "office", Protocol: "wireguard", ID: 1, Open: true, User: made.Peer.PublicKey, Auth: "public-key",
		Addrs: []netip.Prefix{netip.MustParsePrefix("10.10.10.3/32")}}})
	req, _ := http.NewRequest("POST", u+"/api/v1/ingest", bytes.NewReader(append(ev, '\n')))
	req.Header.Set("Content-Type", wire.ContentType)
	req.Header.Set(wire.HeaderSensor, "branch-1")
	req.Header.Set(wire.HeaderBoot, "b")
	req.Header.Set("Authorization", "Bearer "+cred.Credential)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode/100 != 2 {
		t.Fatalf("ingest: %v %v", err, resp)
	}
	resp.Body.Close()
	sessions := ok(edgeCall{"GET", "/api/v1/vpn/sessions?from=-1h", "rd-tok", "", nil})
	if !bytes.Contains(sessions, []byte(`"name":"carol-laptop"`)) {
		t.Errorf("the session isn't named after its peer: %s", sessions)
	}

	ok(edgeCall{"DELETE", "/api/v1/edges/branch-1/peers/" + jsonNum(made.Peer.ID), "adm-tok", "", nil})
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", cred.Credential, "branch-1", nil}), &s)
	b, _ = edgeconf.Open(pub, s, "branch-1")
	if strings.Contains(b.Listeners[0].Options["peers"], made.Peer.PublicKey) || len(b.Listeners[0].Access.Rules[0].Users) != 1 || b.Listeners[0].Access.Rules[0].Users[0] != "carol-laptop" {
		t.Errorf("after deleting the peer: %+v", b.Listeners[0])
	}
}

func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }
