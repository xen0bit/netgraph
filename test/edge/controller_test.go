//go:build edgelab

package edge

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/nebulacert"
	gossh "golang.org/x/crypto/ssh"
)

// The WireGuard listener's own key. Its one peer, wg-laptop, is made by the
// server (wgPeer), keys and all.
const wgServerPrivate = "+IRmjL6NRpthikeXn+jGUJNLe1ZJKQaqeWubiG9+GHs="

func adminCall(method, path string, body any) ([]byte, error) {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, api+path, rd)
	req.Header.Set("Authorization", "Bearer "+readToken) // with no admin token, the read token is the admin's
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, out.String())
	}
	return out.Bytes(), nil
}

func fileFrom(t *testing.T, svc, path string) string {
	t.Helper()
	return compose(t, "exec", "-T", svc, "cat", path)
}

// labListener is a listener as a person writes it: users_from takes its
// users from the server.
type labListener struct {
	edgeconf.Listener
	UsersFrom      []string `json:"users_from,omitempty"`
	ManagedClients bool     `json:"managed_clients,omitempty"`
}

// labListeners is the edge's whole configuration, as a person would write
// it at the server: certificates and user lists travel as content, and carol
// is a server-held user in group remote.
func labListeners(t *testing.T, wan string) []labListener {
	cert, key := fileFrom(t, "anyconnect-client", "/pki/server.crt"), fileFrom(t, "anyconnect-client", "/pki/server.key")
	tls := func() map[string]string { return map[string]string{"cert": cert, "key": key} }
	nat := func(l edgeconf.Listener) labListener { l.SetupNAT, l.WAN = true, wan; return labListener{Listener: l} }
	// Every listener whose protocol can tell machines apart takes managed
	// netgraph-clients too (managedClients), alongside its own users.
	managed := func(l labListener) labListener { l.ManagedClients = true; return l }
	ssl := nat(edgeconf.Listener{Name: "ssl", Protocol: "anyconnect", Options: map[string]string{
		"port": "8443", "pool": "10.12.12.0/24", "tun": "ac-ssl"}, Files: tls(),
		// remote may reach their iperf3 server and ping, and nothing else.
		Access: &edgeconf.Access{Default: "deny", Rules: []edgeconf.AccessRule{
			{Action: "allow", Users: []string{"group:remote"}, To: []string{"10.78.0.30/32"}, Ports: []string{"tcp/5203", "icmp"}},
			{Action: "allow", Users: []string{"m-ssl@client", "m-ssl-shared@client"}, To: []string{"10.78.0.30/32"}, Ports: []string{"icmp"}}}}})
	ssl.UsersFrom = []string{"group:remote"}
	ssl.ManagedClients = true
	// Five TLS listeners also share port 7443, by the name a client asks for;
	// AnyConnect takes whatever asks for none of them.
	ssl.Share = &edgeconf.Share{Port: 7443, Names: []string{"ac.vpn.example.com"}, Default: true}
	share := func(l labListener, name string) labListener {
		l.Share = &edgeconf.Share{Port: 7443, Names: []string{name + ".vpn.example.com"}}
		return l
	}
	// A Nebula lighthouse, from a mesh CA made here, whose certificate names
	// the inside network it routes for.
	meshCA, meshKey, err := nebulacert.NewCA("edge-lab mesh", time.Now().AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	lhKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	lh, err := nebulacert.Issue(meshCA, meshKey, "lighthouse", netip.MustParsePrefix("10.42.0.1/24"), lhKey.PublicKey().Bytes(), time.Now().AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	lh.Subnets = []netip.Prefix{netip.MustParsePrefix("10.78.0.0/24")}
	lh.Sign(meshKey)
	// An SSH tunnel listener: kate logs in by password (sshSession).
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostPEM, err := gossh.MarshalPrivateKey(hostKey, "")
	if err != nil {
		t.Fatal(err)
	}
	return []labListener{
		ssl,
		managed(nat(edgeconf.Listener{Name: "mesh", Protocol: "nebula", Options: map[string]string{"listen": "0.0.0.0:4242", "tun": "nb-mesh"},
			Files: map[string]string{"ca": meshCA.PEM(), "cert": lh.PEM(), "key": nebulacert.KeyPEM(lhKey.Bytes())}})),
		nat(edgeconf.Listener{Name: "tunnel", Protocol: "ssh", Options: map[string]string{
			"user": "kate", "password": "deckard", "port": "2222", "pool": "10.22.22.0/24", "tun": "sh-tunnel"},
			Files: map[string]string{"host-key": string(pem.EncodeToMemory(hostPEM))}}),
		nat(edgeconf.Listener{Name: "office", Protocol: "wireguard", Options: map[string]string{
			"private-key": wgServerPrivate, "address": "10.10.10.1/24", "listen-port": "51820", "tun": "wg-office"}}),
		// IKE has one pair of ports, so the one IKEv2 listener takes alice by
		// EAP and managed clients by certificate: with a certificate of its
		// own, which a PSK or EAP client never sees.
		managed(nat(edgeconf.Listener{Name: "remote", Protocol: "ikev2", Options: map[string]string{
			"psk": "edge-lab-psk", "id": "vpn.example.com", "listen": "198.18.1.10", "public": "198.18.1.10", "pool": "10.11.11.0/24",
			"tun": "ike-remote", "dpd-delay": "3", "dpd-timeout": "6"},
			Files: map[string]string{"eap-users": "alice:wonderland\n", "cert": cert, "key": key}})),
		managed(nat(edgeconf.Listener{Name: "gp", Protocol: "gp", Options: map[string]string{
			"user": "dave", "pass": "opensesame", "port": "443", "esp-port": "4501", "public": "198.18.1.10",
			"pool": "10.13.13.0/24", "tun": "gp-gp"}, Files: tls()})),
		share(managed(nat(edgeconf.Listener{Name: "forti", Protocol: "fortinet", Options: map[string]string{
			"user": "erin", "pass": "swordfish", "port": "10443", "no-dtls": "true", "pool": "10.14.14.0/24", "tun": "ft-forti"},
			Files: tls()})), "forti"),
		managed(nat(edgeconf.Listener{Name: "ovpn", Protocol: "openvpn", Options: map[string]string{
			"port": "1194", "pool": "10.15.15.0/24", "tun": "ov-ovpn"},
			Files: map[string]string{
				"ca":   fileFrom(t, "openvpn-client", "/pki/ovpn-ca.crt"),
				"cert": fileFrom(t, "openvpn-client", "/pki/ovpn-server.crt"),
				"key":  fileFrom(t, "openvpn-client", "/pki/ovpn-server.key")}})),
		share(managed(nat(edgeconf.Listener{Name: "sstp", Protocol: "sstp", Options: map[string]string{
			"user": "grace", "password": "hopper", "port": "4443", "pool": "10.16.16.0/24", "tun": "st-sstp"}, Files: tls()})), "sstp"),
		// AmneziaWG: WireGuard with its packets disguised, the disguise
		// handed to each managed client with its peer.
		managed(nat(edgeconf.Listener{Name: "awg", Protocol: "amneziawg", Options: map[string]string{
			"private-key": wgServerPrivate, "address": "10.18.18.1/24", "listen-port": "51821", "tun": "aw-awg",
			"type-init": "1185921471", "type-resp": "1449393287", "type-cookie": "2017226371", "type-trans": "1593712340",
			"pad-init": "37", "pad-resp": "91"}})),
		// SoftEther's challenge needs the secret itself: the edge holds each
		// managed client's, beside ivan's.
		share(managed(nat(edgeconf.Listener{Name: "se", Protocol: "softether", Options: map[string]string{
			"user": "ivan", "pass": "tank", "port": "5555", "tun": "se-se"}, Files: tls()})), "se"),
		// Cisco IPsec and L2TP: the other two on UDP 500 and 4500, each on an
		// edge address of its own. The group key and the PSK are shared by
		// design; each machine's XAuth or MS-CHAPv2 secret is its own.
		managed(nat(edgeconf.Listener{Name: "cisco", Protocol: "cisco", Options: map[string]string{
			"group": "lab", "group-psk": "cisco-lab-psk", "user": "judy", "pass": "secret",
			"listen": "198.18.2.10", "public": "198.18.2.10", "pool": "10.20.20.0/24", "tun": "ci-cisco"}})),
		managed(nat(edgeconf.Listener{Name: "l2tp", Protocol: "l2tp", Options: map[string]string{
			"psk": "l2tp-lab-psk", "user": "ken", "password": "secret",
			"listen": "198.18.3.10", "public": "198.18.3.10", "pool": "10.21.21.0/24", "tun": "l2-l2tp"}})),
		share(managed(nat(edgeconf.Listener{Name: "pulse", Protocol: "pulse", Options: map[string]string{
			"user": "heidi", "pass": "trustno1", "port": "9443", "no-esp": "true", "public": "198.18.1.10",
			"pool": "10.17.17.0/24", "tun": "pl-pulse"}, Files: tls()})), "pulse"),
	}
}

// enrollAndConfigure does what a person does for a new edge: issue its
// enrollment token, write its listeners, and hand the token to the box.
func enrollAndConfigure(t *testing.T) {
	t.Helper()
	waitFor(t, "the server's API", time.Minute, func() bool { _, err := sessions(); return err == nil })
	var wan string
	waitFor(t, "the edge to find its WAN", time.Minute, func() bool {
		out, err := composeErr("exec", "-T", "edge", "cat", "/run/wan")
		wan = strings.TrimSpace(out)
		return err == nil && wan != ""
	})
	b, err := adminCall("POST", "/api/v1/edges/edge-lab/enrollment", nil)
	if err != nil {
		t.Fatal(err)
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(b, &issued); err != nil || issued.Token == "" {
		t.Fatalf("enrollment: %s, %v", b, err)
	}
	if _, err := adminCall("PUT", "/api/v1/vpn/users/carol", map[string]any{"password": "letmein-now", "groups": []string{"remote"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := adminCall("PUT", "/api/v1/edges/edge-lab/config", map[string]any{"listeners": labListeners(t, wan)}); err != nil {
		t.Fatal(err)
	}
	writeInto(t, "edge", "/run/enroll.token", issued.Token+"\n")

	// The WireGuard client's profile, made by the server.
	b, err = adminCall("POST", "/api/v1/edges/edge-lab/peers", map[string]any{
		"listener": "office", "name": "wg-laptop", "endpoint": "198.18.1.10", "routes": []string{"10.10.10.1/32", "10.78.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	var made struct {
		Peer struct {
			PublicKey string `json:"public_key"`
		} `json:"peer"`
		Config string `json:"config"`
	}
	if err := json.Unmarshal(b, &made); err != nil || made.Config == "" {
		t.Fatalf("making the WireGuard peer: %s, %v", b, err)
	}
	wgPeerKey = made.Peer.PublicKey
	writeInto(t, "wg-client", "/run/wg0.conf", made.Config)
}

// wgPeerKey is the public key the server made for wg-laptop.
var wgPeerKey string

func writeInto(t *testing.T, svc, path, content string) {
	t.Helper()
	cmd := exec.Command("docker", "compose", "-f", "compose.yml", "exec", "-T", svc, "sh", "-c", "cat > "+path)
	cmd.Stdin = strings.NewReader(content)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("writing %s in %s: %v\n%s", path, svc, err, out)
	}
}

type edgeRow struct {
	Name             string `json:"name"`
	Version          uint64 `json:"version"`
	ConfirmedVersion uint64 `json:"confirmed_version"`
	Report           string `json:"report"`
}

// confirmedClean waits for the edge to confirm the latest version it was
// given (making the WireGuard peer signed a second) with every listener
// running.
func confirmedClean(t *testing.T) {
	t.Helper()
	var last edgeRow
	waitFor(t, "the edge to confirm its configuration", time.Minute, func() bool {
		b, err := adminCall("GET", "/api/v1/edges", nil)
		var rows []edgeRow
		if err != nil || json.Unmarshal(b, &rows) != nil || len(rows) != 1 {
			return false
		}
		last = rows[0]
		return last.Version > 0 && last.ConfirmedVersion == last.Version
	})
	if last.Report != `{"errors":{}}` && last.Report != `{"errors":null}` {
		t.Errorf("the edge confirmed version %d with errors: %s", last.ConfirmedVersion, last.Report)
	}
}

// accessEnforced checks carol's policy in force: her own transfer got
// through (the caller checked), her address is in the allow rule's set, and
// any other destination is dropped at the edge.
func accessEnforced(t *testing.T) {
	t.Helper()
	table := compose(t, "exec", "-T", "edge", "nft", "list", "table", "inet", "netgraph_edge")
	if !strings.Contains(table, "10.12.12.") || !strings.Contains(table, `iifname "ac-ssl"`) {
		t.Errorf("the edge's access table lacks carol's session:\n%s", table)
	}
	out, err := composeErr("exec", "-T", "anyconnect-client", "iperf3", "-c", "10.78.0.30", "-p", "5201", "-n", "64K", "--connect-timeout", "3000")
	if err == nil {
		t.Errorf("carol reached a port her policy doesn't allow:\n%s", out)
	} else if strings.Contains(out, "busy") {
		t.Errorf("carol's connection to a denied port was answered (the server was busy), not dropped:\n%s", out)
	}
}

// reconfigure writes the edge's listeners again with the WAN it now has,
// after it started again, and waits for it to run them.
func reconfigure(t *testing.T) {
	t.Helper()
	confirmedClean(t) // running again, so edge.sh has written /run/wan afresh
	var wan string
	waitFor(t, "the restarted edge to find its WAN", time.Minute, func() bool {
		out, err := composeErr("exec", "-T", "edge", "cat", "/run/wan")
		wan = strings.TrimSpace(out)
		return err == nil && wan != ""
	})
	if _, err := adminCall("PUT", "/api/v1/edges/edge-lab/config", map[string]any{"listeners": labListeners(t, wan)}); err != nil {
		t.Fatal(err)
	}
	confirmedClean(t)
}
