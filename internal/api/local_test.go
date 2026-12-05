package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type fakeLocal struct {
	allowed  []string
	settings string
	changed  int
}

func (f *fakeLocal) Name() string      { return "server" }
func (f *fakeLocal) Allowed() []string { return f.allowed }
func (f *fakeLocal) Changed()          { f.changed++ }
func (f *fakeLocal) Status(context.Context) (any, error) {
	return map[string]any{"name": "server"}, nil
}
func (f *fakeLocal) SetSettings(_ context.Context, raw json.RawMessage) error {
	f.settings = string(raw)
	return nil
}

// The server's own machine takes only the roles it can run now, and only an
// admin turns them on or changes what they capture.
func TestLocalRoles(t *testing.T) {
	loc := &fakeLocal{allowed: []string{"sensor"}}
	srv, st, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Local: loc})
	if err := st.EnsureLocalClient(context.Background(), "server", []byte("hash")); err != nil {
		t.Fatal(err)
	}
	if resp, body := do(t, srv, call{method: "GET", path: "/api/v1/local", token: "read"}); resp.StatusCode != 200 || !strings.Contains(body, `"available":true`) {
		t.Errorf("status: %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, srv, call{method: "PUT", path: "/api/v1/clients/server", body: `{"roles":["edge"]}`, token: "admin"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a role it can't run: %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, srv, call{method: "PUT", path: "/api/v1/clients/server", body: `{"roles":["sensor"]}`, token: "read"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a viewer turned a role on: %d %s", resp.StatusCode, body)
	}
	if resp, body := do(t, srv, call{method: "PUT", path: "/api/v1/clients/server", body: `{"roles":["sensor"]}`, token: "admin"}); resp.StatusCode != http.StatusNoContent {
		t.Errorf("turning the sensor on: %d %s", resp.StatusCode, body)
	}
	if loc.changed != 1 {
		t.Errorf("not told of the change: %d", loc.changed)
	}
	if resp, body := do(t, srv, call{method: "PUT", path: "/api/v1/local/settings", body: `{"sensor":{"interfaces":["eth0"]}}`, token: "admin"}); resp.StatusCode != http.StatusNoContent || !strings.Contains(loc.settings, "eth0") {
		t.Errorf("settings: %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, srv, call{method: "DELETE", path: "/api/v1/clients/server", token: "admin"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("forgot the server's own machine: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, call{method: "POST", path: "/api/v1/clients/server/enrollment", body: `{"roles":[]}`, token: "admin"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("re-enrolled the server's own machine: %d", resp.StatusCode)
	}
}

func TestNoLocalRoles(t *testing.T) {
	srv, _, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"})
	if resp, body := do(t, srv, call{method: "GET", path: "/api/v1/local", token: "read"}); resp.StatusCode != 200 || !strings.Contains(body, `"available":false`) {
		t.Errorf("status: %d %s", resp.StatusCode, body)
	}
	if resp, _ := do(t, srv, call{method: "PUT", path: "/api/v1/local/settings", body: `{}`, token: "admin"}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("settings with no local roles: %d", resp.StatusCode)
	}
}
