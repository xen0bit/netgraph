//go:build edgelab

package edge

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/clientproto"
)

// clientCall is a netgraph-client's own call, with its credential.
func clientCall(cred, path string, body any) ([]byte, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", api+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+cred)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s: %s: %s", path, resp.Status, out.String())
	}
	return out.Bytes(), nil
}

// managedClients connects a netgraph-client's vpn role through each listener
// that takes managed clients, one at a time, with real veepin: the server
// makes each machine its credential (a secret kept as a verifier for the SSL
// VPNs, one the edge holds for SSTP and SoftEther, a certificate for its own
// key for OpenVPN and IKEv2, a peer for its WireGuard key on AmneziaWG), the
// client's profile is what clientproto makes of the server's answer, and each
// reaches the inside network and shows at the server as "<name>@client" (or
// its key, for AmneziaWG). If this fails, the server hands a machine a profile that
// doesn't connect, or a session that isn't the machine's.
func managedClients(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "netgraph-client"}}, key)
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))

	wgKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	wgPriv, wgPub := base64.StdEncoding.EncodeToString(wgKey.Bytes()), base64.StdEncoding.EncodeToString(wgKey.PublicKey().Bytes())

	type cell struct{ listener, protocol, auth, edge, as string }
	for _, tc := range []cell{
		{"ssl", "anyconnect", "password", "198.18.1.10", ""},
		{"gp", "gp", "password", "198.18.1.10", ""},
		{"forti", "fortinet", "password", "198.18.1.10", ""},
		{"pulse", "pulse", "password", "198.18.1.10", ""},
		{"sstp", "sstp", "password", "198.18.1.10", ""},
		{"ovpn", "openvpn", "certificate", "198.18.1.10", ""},
		{"awg", "amneziawg", "public-key", "198.18.1.10", ""},
		{"remote", "ikev2", "certificate", "198.18.1.10", ""},
		{"se", "softether", "password", "198.18.1.10", ""},
		{"cisco", "cisco", "password", "198.18.2.10", ""},
		{"l2tp", "l2tp", "password", "198.18.3.10", ""},
		{"mesh", "nebula", "certificate", "198.18.1.10:4242", ""},
		// The same five TLS listeners again, reached by name on the port
		// they share.
		{"ssl", "anyconnect", "password", "ac.vpn.example.com:7443", "m-ssl-shared"},
		{"sstp", "sstp", "password", "sstp.vpn.example.com:7443", "m-sstp-shared"},
		{"se", "softether", "password", "se.vpn.example.com:7443", "m-se-shared"},
		{"forti", "fortinet", "password", "forti.vpn.example.com:7443", "m-forti-shared"},
		{"pulse", "pulse", "password", "pulse.vpn.example.com:7443", "m-pulse-shared"},
	} {
		name := tc.as
		if name == "" {
			name = "m-" + tc.listener
		}
		t.Run(name, func(t *testing.T) {
			b, err := adminCall("POST", "/api/v1/clients/"+name+"/enrollment", map[string]any{"roles": []string{"vpn"}})
			if err != nil {
				t.Fatal(err)
			}
			var iss struct{ Token string }
			_ = json.Unmarshal(b, &iss)
			b, err = clientCall("", "/api/v1/client/enroll", map[string]string{"client": name, "token": iss.Token})
			if err != nil {
				t.Fatal(err)
			}
			var c struct{ Credential string }
			_ = json.Unmarshal(b, &c)
			rep := clientproto.Report{Allowed: []string{"vpn"}, VPNCSR: csr, VPNKey: wgPub}
			// It reports its keys before a person connects it.
			if _, err := clientCall(c.Credential, "/api/v1/client/manifest", rep); err != nil {
				t.Fatal(err)
			}
			if _, err := adminCall("PUT", "/api/v1/clients/"+name+"/vpn", map[string]any{
				"edge": "edge-lab", "listener": tc.listener, "endpoint": tc.edge, "routes": []string{"10.78.0.0/24"}}); err != nil {
				t.Fatal(err)
			}
			b, err = clientCall(c.Credential, "/api/v1/client/manifest", rep)
			if err != nil {
				t.Fatal(err)
			}
			var m clientproto.Manifest
			_ = json.Unmarshal(b, &m)
			if m.VPN == nil {
				t.Fatalf("no VPN in the manifest: %s", b)
			}
			dir := "/run/" + name
			files, _, err := m.VPN.Profile(dir, m.VPN.Secret, keyPEM, wgPriv)
			if err != nil {
				t.Fatal(err)
			}
			compose(t, "exec", "-T", "managed", "mkdir", "-p", dir+"/files", dir+"/profiles")
			for path, content := range files {
				writeInto(t, "managed", path, string(content))
			}
			// The edge takes the new credential in a new version first.
			confirmedClean(t)
			args := "-full-tunnel=false"
			for _, r := range m.VPN.Routes {
				args += " -route " + r
			}
			compose(t, "exec", "-d", "managed", "sh", "-c",
				"VEEPIN_PROFILE_DIR="+filepath.Join(dir, "profiles")+" veepin connect "+clientproto.ProfileName+" "+args+" >/tmp/"+name+".log 2>&1")
			defer func() {
				if t.Failed() {
					out, _ := composeErr("exec", "-T", "managed", "cat", "/tmp/"+name+".log")
					t.Logf("veepin:\n%s", out)
					out, _ = composeErr("exec", "-T", "edge", "sh", "-c", "cat /run/wan; ip -o -4 addr; ip route; iptables -t nat -S; iptables -S FORWARD")
					t.Logf("edge:\n%s", out)
				}
				_, _ = composeErr("exec", "-T", "managed", "pkill", "-INT", "veepin")
				waitFor(t, "veepin to stop", 30*time.Second, func() bool {
					_, err := composeErr("exec", "-T", "managed", "pgrep", "veepin")
					return err != nil
				})
			}()
			waitFor(t, name+" to reach the inside network", time.Minute, func() bool {
				_, err := composeErr("exec", "-T", "managed", "ping", "-c1", "-W1", "10.78.0.30")
				return err == nil
			})
			var held session
			waitFor(t, name+"'s session at the server", time.Minute, func() bool {
				all, err := sessions()
				if err != nil {
					return false
				}
				for _, s := range all {
					user := name + "@client"
					if tc.protocol == "amneziawg" {
						user = wgPub // a peer is its key, and named after the machine
					}
					if s.Listener == tc.listener && s.User == user && s.End == nil {
						if s.Protocol != tc.protocol || s.Auth != tc.auth || !strings.HasPrefix(s.Outer, outerOf(tc.edge)) || (tc.protocol == "amneziawg" && s.Name != name) {
							t.Errorf("%s's session: %+v", name, s)
						}
						held = s
						return true
					}
				}
				return false
			})

			// An admin disconnects it: the edge ends it through the protocol,
			// and the session closes as kicked.
			if _, err := adminCall("POST", fmt.Sprintf("/api/v1/vpn/sessions/%d/disconnect", held.ID), nil); err != nil {
				t.Fatal(err)
			}
			waitFor(t, name+"'s session to end as kicked", time.Minute, func() bool {
				all, err := sessions()
				if err != nil {
					return false
				}
				for _, s := range all {
					if s.ID == held.ID {
						return s.End != nil && s.Reason == "kicked"
					}
				}
				return false
			})
		})
	}
}

// outerOf is the address the managed container reaches an endpoint from: its
// own on the edge address's network, which a shared port's names are on.
func outerOf(endpoint string) string {
	host := strings.Split(endpoint, ":")[0]
	if strings.HasSuffix(host, ".vpn.example.com") {
		host = "198.18.1.10"
	}
	return strings.Replace(host, ".10", ".60", 1) + ":"
}

// sshSession connects veepin's SSH client to the edge's SSH listener by
// password: the session is kate's, by password, holding the address the
// client chose, and an admin can disconnect it.
func sshSession(t *testing.T) {
	t.Run("ssh", func(t *testing.T) {
		prof := `{"name":"lab-ssh","protocol":"ssh","options":{"server":"198.18.1.10","port":"2222","user":"kate","password":"deckard","insecure":"true","address":"10.22.22.7/24"}}`
		compose(t, "exec", "-T", "managed", "mkdir", "-p", "/run/ssh/profiles")
		writeInto(t, "managed", "/run/ssh/profiles/lab-ssh.json", prof)
		compose(t, "exec", "-d", "managed", "sh", "-c",
			"VEEPIN_PROFILE_DIR=/run/ssh/profiles veepin connect lab-ssh -full-tunnel=false -route 10.78.0.0/24 >/tmp/ssh.log 2>&1")
		defer func() {
			if t.Failed() {
				out, _ := composeErr("exec", "-T", "managed", "cat", "/tmp/ssh.log")
				t.Logf("veepin:\n%s", out)
			}
			_, _ = composeErr("exec", "-T", "managed", "pkill", "-INT", "veepin")
			waitFor(t, "veepin to stop", 30*time.Second, func() bool {
				_, err := composeErr("exec", "-T", "managed", "pgrep", "veepin")
				return err != nil
			})
		}()
		waitFor(t, "kate to reach the inside network over SSH", time.Minute, func() bool {
			_, err := composeErr("exec", "-T", "managed", "ping", "-c1", "-W1", "10.78.0.30")
			return err == nil
		})
		var held session
		waitFor(t, "kate's SSH session at the server", time.Minute, func() bool {
			all, err := sessions()
			if err != nil {
				return false
			}
			for _, s := range all {
				if s.Listener == "tunnel" && s.End == nil {
					held = s
					return true
				}
			}
			return false
		})
		if held.Protocol != "ssh" || held.User != "kate" || held.Auth != "password" || len(held.Prefixes) != 1 || held.Prefixes[0] != "10.22.22.7/32" || !strings.HasPrefix(held.Outer, "198.18.1.60:") {
			t.Errorf("kate's session: %+v", held)
		}
		if _, err := adminCall("POST", fmt.Sprintf("/api/v1/vpn/sessions/%d/disconnect", held.ID), nil); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "kate's session to end as kicked", time.Minute, func() bool {
			all, err := sessions()
			if err != nil {
				return false
			}
			for _, s := range all {
				if s.ID == held.ID {
					return s.End != nil && s.Reason == "kicked"
				}
			}
			return false
		})
	})
}
