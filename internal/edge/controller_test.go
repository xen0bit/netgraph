package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/api"
	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
	"github.com/xen0bit/netgraph/vpn/supervisor"

	_ "github.com/xen0bit/netgraph/vpn/anyconnect"
	_ "github.com/xen0bit/netgraph/vpn/wireguard"
)

type controllerLab struct {
	t        *testing.T
	st       *store.Store
	srv      *httptest.Server
	pub      string
	failConf atomic.Bool // the confirm route fails, as if the new config cut the edge off
	forge    atomic.Pointer[edgeconf.Signed]
	applies  atomic.Int32
}

func newControllerLab(t *testing.T) *controllerLab {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	privText, pubText, _ := edgeconf.GenerateKey()
	key, _ := edgeconf.ParsePrivateKey(privText)
	l := &controllerLab{t: t, st: st, pub: pubText}
	h := api.New(api.Config{Store: st, IngestToken: "in", ReadToken: "rd", AdminToken: "adm", EdgeKey: key})
	l.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/edge/confirm" && l.failConf.Load() {
			http.Error(w, "unreachable", http.StatusBadGateway)
			return
		}
		if s := l.forge.Load(); s != nil && r.URL.Path == "/api/v1/edge/config" {
			_ = json.NewEncoder(w).Encode(s)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func (l *controllerLab) admin(method, path string, body any) map[string]any {
	l.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, l.srv.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer adm")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		l.t.Fatalf("%s %s: %s", method, path, resp.Status)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func (l *controllerLab) controller(dir, token string) *Controller {
	key, _ := edgeconf.ParsePublicKey(l.pub)
	c := &Controller{URL: l.srv.URL, Name: "branch-1", Key: key, StateDir: dir, EnrollTok: token, ConfirmWithin: 300 * time.Millisecond,
		Apply: func() map[string]string { l.applies.Add(1); return map[string]string{} }}
	if err := c.Prepare(); err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *controllerLab) confirmed() uint64 {
	edges, _ := l.st.Edges(context.Background())
	if len(edges) != 1 {
		return 0
	}
	return edges[0].ConfirmedVersion
}

var (
	wgListener  = edgeconf.Listener{Name: "office", Protocol: "wireguard", Options: map[string]string{"private-key": "k", "listen-port": "51820"}}
	sslListener = edgeconf.Listener{Name: "ssl", Protocol: "anyconnect", Options: map[string]string{"port": "8443"},
		Files: map[string]string{"cert": "CERT PEM\n", "key": "KEY PEM\n"}}
)

// A controlled edge enrolls with its one-time token, then runs exactly what
// its controller signed: files arrive as content and land in the edge's own
// state directory, never at a path the bundle names; a file option sent as a
// path is refused and the refusal reported; a version the edge can't confirm
// is rolled back by itself; a bundle signed by any other key is never
// applied; and after a restart the edge knows what it runs. If this fails, a
// push can strand a remote edge, or make it read or write where it was told.
func TestAControlledEdgeRunsOnlyWhatItsControllerSignsAndConfirms(t *testing.T) {
	l := newControllerLab(t)
	tok := l.admin("POST", "/api/v1/edges/branch-1/enrollment", nil)["token"].(string)
	dir := t.TempDir()
	c := l.controller(dir, tok)
	ctx := context.Background()

	if err := c.step(ctx); err != nil {
		t.Fatalf("enroll and first fetch: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "credential")); err != nil || len(b) < 20 {
		t.Fatalf("no credential saved: %v", err)
	}
	if l.applies.Load() != 0 {
		t.Fatal("applied something before any configuration was written")
	}

	// Version 1: two listeners, one carrying files.
	l.admin("PUT", "/api/v1/edges/branch-1/config", map[string]any{"listeners": []edgeconf.Listener{wgListener, sslListener}})
	if err := c.step(ctx); err != nil {
		t.Fatalf("applying version 1: %v", err)
	}
	got, _ := supervisor.LoadDir(c.ListenerDir())
	if len(got) != 2 || got["office"].Options["private-key"] != "k" || !got["office"].Enabled || !got["ssl"].Enabled {
		t.Fatalf("listeners after version 1: %+v", got)
	}
	cert := got["ssl"].Options["cert"]
	if !strings.HasPrefix(cert, filepath.Join(dir, "files", "v1", "ssl")+string(filepath.Separator)) {
		t.Fatalf("the certificate option points at %q, outside the edge's own files", cert)
	}
	if b, err := os.ReadFile(cert); err != nil || string(b) != "CERT PEM\n" {
		t.Fatalf("the certificate file: %q, %v", b, err)
	}
	if fi, _ := os.Stat(got["ssl"].Options["key"]); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key file's mode: %v", fi)
	}
	if l.confirmed() != 1 {
		t.Fatalf("the controller shows version %d confirmed, want 1", l.confirmed())
	}

	// Version 2 names a file option as a path: refused before anything moves.
	bad := sslListener
	bad.Files = nil
	bad.Options = map[string]string{"port": "8443", "cert": "/etc/shadow", "key": "/etc/shadow"}
	l.admin("PUT", "/api/v1/edges/branch-1/config", map[string]any{"listeners": []edgeconf.Listener{wgListener, bad}})
	applies := l.applies.Load()
	if err := c.step(ctx); err == nil || !strings.Contains(err.Error(), "names a file") {
		t.Fatalf("a path for a file option: %v", err)
	}
	if l.applies.Load() != applies {
		t.Fatal("a refused version was applied")
	}
	if edges, _ := l.st.Edges(ctx); !strings.Contains(edges[0].Report, "refused") {
		t.Errorf("the refusal never reached the controller: %q", edges[0].Report)
	}

	// Version 3 can't be confirmed: the edge puts version 1 back by itself.
	l.admin("PUT", "/api/v1/edges/branch-1/config", map[string]any{"listeners": []edgeconf.Listener{wgListener}})
	l.failConf.Store(true)
	if err := c.step(ctx); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("an unconfirmable version: %v", err)
	}
	l.failConf.Store(false)
	if got, _ := supervisor.LoadDir(c.ListenerDir()); len(got) != 2 {
		t.Fatalf("after the rollback the edge runs %d listeners, want version 1's two", len(got))
	}
	if c.applied != 1 {
		t.Fatalf("after the rollback the edge thinks it runs version %d", c.applied)
	}
	// Back in touch, it says what happened, and doesn't try version 3 again.
	applies = l.applies.Load()
	if err := c.step(ctx); err != nil {
		t.Fatalf("the poll after a rollback: %v", err)
	}
	if l.applies.Load() != applies {
		t.Error("a rolled-back version was tried again")
	}
	if edges, _ := l.st.Edges(ctx); !strings.Contains(edges[0].Report, "rolled back") || edges[0].ConfirmedVersion != 1 {
		t.Errorf("after the rollback the controller shows %d confirmed, report %q", edges[0].ConfirmedVersion, edges[0].Report)
	}

	// A bundle signed by another key never applies, however new.
	otherText, _, _ := edgeconf.GenerateKey()
	other, _ := edgeconf.ParsePrivateKey(otherText)
	forged, _ := edgeconf.Sign(other, edgeconf.Bundle{Edge: "branch-1", Version: 99, Listeners: []edgeconf.Listener{}})
	l.forge.Store(&forged)
	if err := c.step(ctx); !errors.Is(err, edgeconf.ErrSignature) {
		t.Fatalf("a forged bundle: %v", err)
	}
	l.forge.Store(nil)
	if got, _ := supervisor.LoadDir(c.ListenerDir()); len(got) != 2 {
		t.Fatal("a forged bundle changed the listeners")
	}

	// Restarted, the edge knows it runs version 1. It forgot the rollback,
	// so it takes version 3 again, and this time can confirm it.
	c2 := l.controller(dir, "")
	if c2.applied != 1 {
		t.Fatalf("after a restart the edge thinks it runs version %d", c2.applied)
	}
	if err := c2.step(ctx); err != nil {
		t.Fatalf("version 3 after the restart: %v", err)
	}
	if got, _ := supervisor.LoadDir(c2.ListenerDir()); len(got) != 1 || l.confirmed() != 3 {
		t.Fatalf("after version 3: %d listeners, confirmed %d", len(got), l.confirmed())
	}
}
