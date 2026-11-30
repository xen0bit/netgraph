package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/xen0bit/netgraph/internal/wire"
)

// A client enrolls once with its token, and its credential then does what its
// roles allow and nothing else: it ships events and asks for settings as
// itself, and a host agent it runs reports under its name. It can't report as
// another sensor or agent, an admin's routes refuse it, and forgetting the
// client revokes it. If this fails, one machine's credential can speak for
// another, or outlive the machine.
func TestAClientReportsAsItselfOnly(t *testing.T) {
	srv, st, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"})
	enroll := func(name, roles string) string {
		t.Helper()
		resp, body := do(t, srv, call{method: "POST", path: "/api/v1/clients/" + name + "/enrollment", body: `{"roles": ` + roles + `}`, token: "admin"})
		if resp.StatusCode != 200 {
			t.Fatalf("issue: %d %s", resp.StatusCode, body)
		}
		var issued struct{ Token string }
		_ = json.Unmarshal([]byte(body), &issued)
		resp, body = do(t, srv, call{method: "POST", path: "/api/v1/client/enroll", body: `{"client": "` + name + `", "token": "` + issued.Token + `"}`})
		if resp.StatusCode != 200 {
			t.Fatalf("enroll: %d %s", resp.StatusCode, body)
		}
		if resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/client/enroll", body: `{"client": "` + name + `", "token": "` + issued.Token + `"}`}); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("a token enrolled twice: %d", resp.StatusCode)
		}
		var cred struct{ Credential string }
		_ = json.Unmarshal([]byte(body), &cred)
		return cred.Credential
	}
	if resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/clients/x/enrollment", body: `{"roles": ["sensor"]}`, token: "read"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer issued a token: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/clients/x/enrollment", body: `{"roles": ["root"]}`, token: "admin"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a made-up role: %d", resp.StatusCode)
	}
	router := enroll("router", `["sensor"]`)
	laptop := enroll("laptop", `["agent"]`)

	hello := `{"seq":1,"type":"hello","ts":"2026-11-29T12:00:00Z","hello":{"name":"router"}}` + "\n"
	ingest := func(cred, as string) int {
		resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/ingest", body: hello, token: cred,
			headers: map[string]string{"Content-Type": wire.ContentType, wire.HeaderSensor: as, wire.HeaderBoot: "b"}})
		return resp.StatusCode
	}
	if got := ingest(router, "router"); got/100 != 2 {
		t.Errorf("the router's own ingest: %d", got)
	}
	if got := ingest(router, "someone-else"); got != http.StatusUnauthorized {
		t.Errorf("the router shipped as another sensor: %d", got)
	}
	if got := ingest(laptop, "laptop"); got != http.StatusUnauthorized {
		t.Errorf("an agent-only client shipped as a sensor: %d", got)
	}
	if resp, _ := do(t, srv, call{method: "GET", path: "/api/v1/sensor/config", token: router, headers: map[string]string{wire.HeaderSensor: "router"}}); resp.StatusCode != 200 {
		t.Errorf("the router's settings: %d", resp.StatusCode)
	}
	agentHello := func(cred, name string) int {
		resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/agent/hello", body: `{"name":"` + name + `"}`, token: cred})
		return resp.StatusCode
	}
	if got := agentHello(laptop, "laptop"); got != http.StatusNoContent {
		t.Errorf("the laptop's agent: %d", got)
	}
	if got := agentHello(laptop, "router"); got != http.StatusForbidden {
		t.Errorf("the laptop's agent reported as another: %d", got)
	}
	if got := agentHello(router, "router"); got == http.StatusNoContent {
		t.Errorf("a sensor-only client ran an agent: %d", got)
	}
	if resp, _ := do(t, srv, call{method: "GET", path: "/api/v1/clients", token: router}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a client's credential read the clients: %d", resp.StatusCode)
	}
	_, list := do(t, srv, call{method: "GET", path: "/api/v1/clients", token: "read"})
	if !strings.Contains(list, `"router"`) || strings.Contains(list, router) {
		t.Errorf("list: %s", list)
	}

	if resp, _ := do(t, srv, call{method: "DELETE", path: "/api/v1/clients/router", token: "admin"}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("forget: %d", resp.StatusCode)
	}
	if got := ingest(router, "router"); got != http.StatusUnauthorized {
		t.Errorf("a forgotten client still ships: %d", got)
	}
	if all, _ := st.Sensors(t.Context()); len(all) != 0 {
		t.Errorf("its sensor is still listed: %+v", all)
	}
}

// Without authentication there's nothing for a credential to guard.
func TestNoClientsUnderNoAuth(t *testing.T) {
	srv, _, _ := authServer(t, Config{})
	if resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/client/enroll", body: `{"client":"a","token":"b"}`}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("enroll under -no-auth: %d", resp.StatusCode)
	}
}
