//go:build edgelab

package edge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	selfAPI   = "http://127.0.0.1:18445"
	selfToken = "self-read-token"
)

func selfCall(method, path string, body any) ([]byte, error) {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, selfAPI+path, rd)
	req.Header.Set("Authorization", "Bearer "+selfToken)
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

// A server that is its own edge: given the capabilities, its edge role is
// turned on as any machine's is, runs the listener the server signs for it,
// and a real WireGuard client's session and traffic are attributed to it as
// a remote edge's are. Started again, it runs what it ran.
func serverRunsItsOwnEdge(t *testing.T) {
	t.Helper()
	waitFor(t, "the self server's API", time.Minute, func() bool { _, err := selfCall("GET", "/api/v1/local", nil); return err == nil })
	var st struct {
		Local struct {
			Roles []struct {
				Role     string `json:"role"`
				Ready    bool   `json:"ready"`
				Disabled string `json:"disabled"`
			} `json:"roles"`
		} `json:"local"`
	}
	b, err := selfCall("GET", "/api/v1/local", nil)
	if err != nil || json.Unmarshal(b, &st) != nil {
		t.Fatalf("local status: %s %v", b, err)
	}
	for _, r := range st.Local.Roles {
		if r.Role == "edge" && (!r.Ready || r.Disabled != "") {
			t.Fatalf("the edge role can't run with NET_ADMIN, NET_RAW and a TUN: %s", b)
		}
		if r.Role == "agent" && r.Ready {
			t.Errorf("the agent role is ready in a container of its own: %s", b)
		}
	}
	if _, err := selfCall("PUT", "/api/v1/clients/agentless", map[string]any{"roles": []string{"agent"}}); err == nil {
		t.Error("turned a role on for a machine that doesn't exist")
	}
	if _, err := selfCall("PUT", "/api/v1/clients/self", map[string]any{"roles": []string{"agent"}}); err == nil {
		t.Error("turned on a role the server can't run")
	}
	if _, err := selfCall("PUT", "/api/v1/clients/self", map[string]any{"roles": []string{"edge"}}); err != nil {
		t.Fatal(err)
	}
	wan := strings.TrimSpace(compose(t, "exec", "-T", "self", "sh", "-c", `ip -o -4 addr show | awk '$4 ~ /^10\.78\.0\./ {print $2; exit}'`))
	if wan == "" {
		t.Fatal("no WAN in the self server")
	}
	listener := map[string]any{"name": "home", "protocol": "wireguard", "setup_nat": true, "wan": wan, "options": map[string]string{
		"private-key": wgServerPrivate, "address": "10.19.19.1/24", "listen-port": "51821", "tun": "wg-home"}}
	if _, err := selfCall("PUT", "/api/v1/edges/self/config", map[string]any{"listeners": []any{listener}}); err != nil {
		t.Fatal(err)
	}
	b, err = selfCall("POST", "/api/v1/edges/self/peers", map[string]any{
		"listener": "home", "name": "self-laptop", "endpoint": "198.18.1.11", "routes": []string{"10.19.19.1/32", "10.78.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	var made struct {
		Config string `json:"config"`
	}
	if err := json.Unmarshal(b, &made); err != nil || made.Config == "" {
		t.Fatalf("the peer: %s %v", b, err)
	}
	writeInto(t, "self-wg", "/run/wg0.conf", made.Config)
	waitFor(t, "self-wg to finish its transfer", 2*time.Minute, func() bool {
		_, err := composeErr("exec", "-T", "self-wg", "test", "-f", "/tmp/done")
		return err == nil
	})
	var got session
	waitFor(t, "the session and its traffic at the self server", time.Minute, func() bool {
		b, err := selfCall("GET", "/api/v1/vpn/sessions?from=-1h", nil)
		var all []session
		if err != nil || json.Unmarshal(b, &all) != nil || len(all) != 1 {
			return false
		}
		got = all[0]
		return got.Flows > 0 && got.BytesOut >= 1<<20
	})
	if got.Sensor != "self" || got.Listener != "home" || got.Name != "self-laptop" || got.Auth != "public-key" ||
		len(got.Prefixes) != 1 || got.Prefixes[0] != "10.19.19.2/32" || !strings.HasPrefix(got.Outer, "198.18.1.61:") {
		t.Errorf("session = %+v", got)
	}

	// Started again, the server takes up its edge from what it applied.
	restarted := time.Now()
	compose(t, "restart", "-t", "20", "self")
	waitFor(t, "its edge running again", time.Minute, func() bool {
		b, err := selfCall("GET", "/api/v1/clients", nil)
		var cs []struct {
			Name    string            `json:"name"`
			Local   bool              `json:"local"`
			Running map[string]string `json:"running"`
			Health  map[string]struct {
				Since *time.Time `json:"since"`
			} `json:"health"`
		}
		if err != nil || json.Unmarshal(b, &cs) != nil {
			return false
		}
		for _, c := range cs {
			if since := c.Health["edge"].Since; c.Name == "self" && c.Local && c.Running["edge"] != "" && since != nil && since.After(restarted) {
				return true
			}
		}
		return false
	})
	if out, err := composeErr("exec", "-T", "self", "ip", "link", "show", "wg-home"); err != nil {
		t.Errorf("no wg-home TUN after the restart: %v\n%s", err, out)
	}
}
