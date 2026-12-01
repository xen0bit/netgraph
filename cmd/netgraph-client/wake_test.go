package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/api"
	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/store"
)

// A person's change reaches a client in about a second, not at its next poll
// minutes away: the server's doorbell answers the client's wait, and the
// client asks for its manifest at once. If this fails, a role or a VPN a
// person just gave a machine waits up to five minutes.
func TestAChangeReachesTheClientAtOnce(t *testing.T) {
	saved := wakeSettle
	wakeSettle = 50 * time.Millisecond
	t.Cleanup(func() { wakeSettle = saved })
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var manifests atomic.Int32
	h := api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == clientproto.ManifestPath {
			manifests.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	if err := st.IssueClientEnrollment(context.Background(), "box", []string{"agent"}, sha256Sum("t")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := runEnroll([]string{"-server", srv.URL, "-name", "box", "-token", "t", "-state-dir", stateDir}); err != nil {
		t.Fatal(err)
	}
	s, _ := loadState(stateDir)
	c, _ := newConn(s.Server, "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// No testPoll: the server's own interval, minutes.
	sup := &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: c, state: s, allowed: []string{"agent"}, noSelfUpdate: true}
	done := make(chan error, 1)
	go func() { done <- sup.run(ctx) }()
	for manifests.Load() == 0 || !sup.genKnown.Load() {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // the wait is open
	before := manifests.Load()
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/clients/box", strings.NewReader(`{"roles": []}`))
	req.Header.Set("Authorization", "Bearer admin")
	req.Header.Set("Content-Type", "application/json")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode/100 != 2 {
		t.Fatalf("set roles: %v %v", resp, err)
	}
	changed := time.Now()
	for manifests.Load() == before {
		if time.Since(changed) > 3*time.Second {
			t.Fatal("the client didn't ask after its roles changed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
}

// A server without the doorbell answers 404: the client keeps to its poll, and
// doesn't ask again and again.
func TestAnOlderServerHasNoDoorbell(t *testing.T) {
	var waits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		waits.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c, _ := newConn(srv.URL, "", false)
	sup := &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: c, wake: make(chan struct{}, 1)}
	sup.genKnown.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	finished := make(chan struct{})
	go func() { sup.waitLoop(ctx); close(finished) }()
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("the client kept waiting on a server without the doorbell")
	}
	if n := waits.Load(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	select {
	case <-sup.wake:
		t.Error("a 404 rang the client")
	default:
	}
}
