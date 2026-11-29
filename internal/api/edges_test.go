package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
	"github.com/xen0bit/netgraph/internal/wire"
)

func edgeServer(t *testing.T, tokens bool) (*httptest.Server, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	privText, pubText, _ := edgeconf.GenerateKey()
	key, _ := edgeconf.ParsePrivateKey(privText)
	cfg := Config{Store: st, EdgeKey: key}
	if tokens {
		cfg.IngestToken, cfg.ReadToken, cfg.AdminToken = "in-tok", "rd-tok", "adm-tok"
	}
	srv := httptest.NewServer(New(cfg))
	t.Cleanup(srv.Close)
	return srv, pubText
}

type edgeCall struct {
	method, path, token, edge string
	body                      any
}

func (c edgeCall) do(t *testing.T, base string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if c.body != nil {
		b, _ := json.Marshal(c.body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(c.method, base+c.path, rd)
	if c.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.edge != "" {
		req.Header.Set(wire.HeaderSensor, c.edge)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// The whole controller side of an edge: an admin enrolls it and writes its
// listeners; the edge spends its token for a credential, fetches the
// configuration the controller signed for it, and confirms it. Nobody else
// gets a configuration -- not a viewer, not a sensor with the shared ingest
// token, not another edge -- because it holds listener secrets. If this
// fails, an edge runs something unsigned, or a configuration's keys leak.
func TestAnEdgeEnrollsFetchesItsSignedConfigAndConfirms(t *testing.T) {
	srv, pubText := edgeServer(t, true)
	pub, _ := edgeconf.ParsePublicKey(pubText)
	u := srv.URL

	if code, _ := (edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "rd-tok", "", nil}).do(t, u); code != http.StatusForbidden {
		t.Fatalf("a viewer issued an enrollment token: %d", code)
	}
	code, body := edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "adm-tok", "", nil}.do(t, u)
	var issued struct {
		Token         string `json:"token"`
		ControllerKey string `json:"controller_key"`
	}
	if err := json.Unmarshal(body, &issued); code != 200 || err != nil || issued.Token == "" || issued.ControllerKey != pubText {
		t.Fatalf("enrollment: %d %s", code, body)
	}

	if code, _ := (edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch-1", "token": "guess"}}).do(t, u); code != http.StatusUnauthorized {
		t.Fatalf("a wrong token enrolled: %d", code)
	}
	code, body = edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch-1", "token": issued.Token}}.do(t, u)
	var cred struct{ Credential string }
	if err := json.Unmarshal(body, &cred); code != 200 || err != nil || cred.Credential == "" {
		t.Fatalf("enroll: %d %s", code, body)
	}
	if code, _ := (edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch-1", "token": issued.Token}}).do(t, u); code != http.StatusUnauthorized {
		t.Fatalf("an enrollment token worked twice: %d", code)
	}

	if code, _ := (edgeCall{"GET", "/api/v1/edge/config", cred.Credential, "branch-1", nil}).do(t, u); code != http.StatusNoContent {
		t.Fatalf("before any configuration: %d, want 204", code)
	}
	listeners := map[string]any{"listeners": []edgeconf.Listener{{Name: "office", Protocol: "wireguard", Options: map[string]string{"private-key": "secret!"}}}}
	if code, _ := (edgeCall{"PUT", "/api/v1/edges/branch-1/config", "rd-tok", "", listeners}).do(t, u); code != http.StatusForbidden {
		t.Fatalf("a viewer wrote a configuration: %d", code)
	}
	bad := map[string]any{"listeners": []edgeconf.Listener{{Name: "../x", Protocol: "wireguard"}}}
	if code, _ := (edgeCall{"PUT", "/api/v1/edges/branch-1/config", "adm-tok", "", bad}).do(t, u); code != http.StatusBadRequest {
		t.Fatalf("an invalid configuration was accepted: %d", code)
	}
	if code, body := (edgeCall{"PUT", "/api/v1/edges/branch-1/config", "adm-tok", "", listeners}).do(t, u); code != 200 || string(bytes.TrimSpace(body)) != `{"version":1}` {
		t.Fatalf("writing the configuration: %d %s", code, body)
	}

	for name, c := range map[string]edgeCall{
		"the ingest token": {"GET", "/api/v1/edge/config", "in-tok", "branch-1", nil},
		"another edge":     {"GET", "/api/v1/edge/config", cred.Credential, "branch-2", nil},
		"no credential":    {"GET", "/api/v1/edge/config", "", "branch-1", nil},
	} {
		if code, _ := c.do(t, u); code != http.StatusUnauthorized {
			t.Errorf("%s fetched the configuration: %d", name, code)
		}
	}
	if code, _ := (edgeCall{"GET", "/api/v1/edges/branch-1/config", "rd-tok", "", nil}).do(t, u); code != http.StatusForbidden {
		t.Errorf("a viewer read a configuration, secrets and all: %d", code)
	}

	code, body = edgeCall{"GET", "/api/v1/edge/config", cred.Credential, "branch-1", nil}.do(t, u)
	var signed edgeconf.Signed
	if err := json.Unmarshal(body, &signed); code != 200 || err != nil {
		t.Fatalf("fetch: %d %s", code, body)
	}
	b, err := edgeconf.Open(pub, signed, "branch-1")
	if err != nil || b.Version != 1 || b.Listeners[0].Options["private-key"] != "secret!" {
		t.Fatalf("the served configuration: %+v, %v", b, err)
	}

	if code, _ := (edgeCall{"POST", "/api/v1/edge/confirm", cred.Credential, "branch-1", map[string]any{"version": 2}}).do(t, u); code != http.StatusConflict {
		t.Errorf("confirmed a version never issued: %d", code)
	}
	if code, _ := (edgeCall{"POST", "/api/v1/edge/confirm", cred.Credential, "branch-1", map[string]any{"version": 1, "errors": map[string]string{"office": "bad key"}}}).do(t, u); code != http.StatusNoContent {
		t.Fatalf("confirm: %d", code)
	}
	code, body = edgeCall{"GET", "/api/v1/edges", "rd-tok", "", nil}.do(t, u)
	var list []store.Edge
	if err := json.Unmarshal(body, &list); code != 200 || err != nil || len(list) != 1 || list[0].ConfirmedVersion != 1 || list[0].Report == "" {
		t.Fatalf("list: %d %s", code, body)
	}
	if bytes.Contains(body, []byte("secret!")) {
		t.Error("the edge list carries a configuration's secret")
	}

	// Re-enrolling (a lost box) cuts the old credential off.
	edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "adm-tok", "", nil}.do(t, u)
	if code, _ := (edgeCall{"GET", "/api/v1/edge/config", cred.Credential, "branch-1", nil}).do(t, u); code != http.StatusUnauthorized {
		t.Errorf("a revoked credential still fetched: %d", code)
	}
}

// Under -no-auth there is nothing to keep a configuration's secrets from
// whoever asks, so edges can't be managed at all.
func TestEdgesAreOffUnderNoAuth(t *testing.T) {
	srv, _ := edgeServer(t, false)
	if code, _ := (edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "", "", nil}).do(t, srv.URL); code != http.StatusForbidden {
		t.Fatalf("issued an enrollment token under -no-auth: %d", code)
	}
}

// A controlled edge ships its events with its own credential, and only under
// its own name: the ingest token every sensor shares isn't needed on an edge,
// and a stolen credential can't report as another sensor.
func TestAnEdgeIngestsWithItsOwnCredentialAsItself(t *testing.T) {
	srv, _ := edgeServer(t, true)
	u := srv.URL
	_, body := edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "adm-tok", "", nil}.do(t, u)
	var issued struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(body, &issued)
	_, body = edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch-1", "token": issued.Token}}.do(t, u)
	var cred struct{ Credential string }
	_ = json.Unmarshal(body, &cred)

	post := func(sensor, token string) int {
		req, _ := http.NewRequest("POST", u+"/api/v1/ingest", strings.NewReader(`{"seq":1,"type":"stats","ts":"2026-10-25T12:00:00Z"}`+"\n"))
		req.Header.Set("Content-Type", wire.ContentType)
		req.Header.Set(wire.HeaderSensor, sensor)
		req.Header.Set(wire.HeaderBoot, "b")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("branch-1", cred.Credential); code/100 != 2 {
		t.Fatalf("the edge's own credential: %d", code)
	}
	if code := post("router", cred.Credential); code != http.StatusUnauthorized {
		t.Fatalf("the edge's credential under another sensor's name: %d", code)
	}
	if code := post("branch-1", "in-tok"); code/100 != 2 {
		t.Fatalf("the ingest token still works: %d", code)
	}
}
