//go:build linux

package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/api"
	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/dist"
	"github.com/xen0bit/netgraph/internal/release"
	"github.com/xen0bit/netgraph/internal/store"
)

// selfUpdateRig is a server offering one signed release, whose client is a
// script that says it's netgraph-client <says>, and a client enrolled with it
// whose own binary is a file holding "old".
type selfUpdateRig struct {
	sup     *supervisor
	exe     string
	reexecs []string
}

func newSelfUpdateRig(t *testing.T, version, says string) *selfUpdateRig {
	t.Helper()
	return newSelfUpdateRigWith(t, version, []byte("#!/bin/sh\necho 'netgraph-client "+says+" (commit test, built now, linux/"+runtime.GOARCH+")'\n"))
}

func newSelfUpdateRigWith(t *testing.T, version string, script []byte) *selfUpdateRig {
	t.Helper()
	work := t.TempDir()
	privText, pubText, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	savedKeys, savedVersion, savedReexec := release.Keys, buildinfo.Version, reexec
	release.Keys = []string{pubText}
	buildinfo.Version = "1.0.0"
	rig := &selfUpdateRig{}
	reexec = func(path string) error { rig.reexecs = append(rig.reexecs, path); return nil }
	t.Cleanup(func() { release.Keys, buildinfo.Version, reexec = savedKeys, savedVersion, savedReexec })

	files := map[string][]byte{"netgraph-client_" + version + "_linux_" + runtime.GOARCH + ".tar.gz": tarGz(t, "netgraph-client", script)}
	m, err := release.Build(version, files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	files[dist.ManifestFile], files[dist.SignatureFile] = raw, release.Sign(priv, raw)
	ds := &dist.Store{Dir: filepath.Join(work, "dist"), Keys: []string{pubText}}
	if _, err := ds.Add(func(n string) ([]byte, error) { return files[n], nil }, true, nil); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(work, "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := httptest.NewServer(api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Dist: ds}))
	t.Cleanup(srv.Close)
	if err := st.IssueClientEnrollment(context.Background(), "box", []string{"agent"}, sha256Sum("t")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(work, "state")
	if err := runEnroll([]string{"-server", srv.URL, "-name", "box", "-token", "t", "-state-dir", stateDir}); err != nil {
		t.Fatal(err)
	}
	s, _ := loadState(stateDir)
	c, _ := newConn(s.Server, "", false)
	rig.exe = filepath.Join(work, "bin", "netgraph-client")
	if err := os.MkdirAll(filepath.Dir(rig.exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rig.exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	rig.sup = &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: c, state: s, allowed: []string{"agent"}, exe: rig.exe}
	return rig
}

func (r *selfUpdateRig) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.sup.run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		cancel()
		<-done
	}
}

func (r *selfUpdateRig) binary(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(r.exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) == "old" {
		return "old"
	}
	return "new"
}

// The client updates itself to a newer signed release the server offers, and
// restarts as it, keeping the one it replaced until the new one settles. If
// this fails, a fleet's clients stay on the version they were installed with.
func TestTheClientUpdatesItself(t *testing.T) {
	r := newSelfUpdateRig(t, "1.1.0", "1.1.0")
	r.run(t)
	if got := r.binary(t); got != "new" {
		t.Fatalf("the client's binary is %s", got)
	}
	if len(r.reexecs) != 1 || r.reexecs[0] != r.exe {
		t.Fatalf("restarted as %v", r.reexecs)
	}
	if b, _ := os.ReadFile(r.exe + ".prev"); string(b) != "old" {
		t.Fatalf("the previous client wasn't kept: %q", b)
	}
	rec := loadSelfUpdate(r.sup.state.Dir)
	if rec.From != "1.0.0" || rec.To != "1.1.0" {
		t.Fatalf("record: %+v", rec)
	}

	// Started as the new one, it settles: the previous one goes.
	buildinfo.Version = "1.1.0"
	if r.sup.selfStart() {
		t.Fatal("put back on its first start")
	}
	r.sup.selfSettled()
	if _, err := os.Stat(r.exe + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("the previous client is still kept: %v", err)
	}
	if rec := loadSelfUpdate(r.sup.state.Dir); rec.To != "" {
		t.Fatalf("still settling: %+v", rec)
	}
}

// A new client that keeps stopping is put back by the next start, and that
// version isn't tried again. If this fails, a bad build strands a router.
func TestAnUnsettledClientIsPutBack(t *testing.T) {
	r := newSelfUpdateRig(t, "1.1.0", "1.1.0")
	r.run(t)
	buildinfo.Version = "1.1.0"
	for i := range settleBoots {
		if r.sup.selfStart() {
			t.Fatalf("put back after %d starts", i+1)
		}
	}
	if !r.sup.selfStart() {
		t.Fatal("not put back")
	}
	if got := r.binary(t); got != "old" {
		t.Fatalf("the client's binary is %s", got)
	}
	if rec := loadSelfUpdate(r.sup.state.Dir); !slices.Contains(rec.Bad, "1.1.0") || rec.To != "" {
		t.Fatalf("record: %+v", rec)
	}

	// Back on the old one, the same release isn't tried again.
	buildinfo.Version, r.reexecs = "1.0.0", nil
	r.run(t)
	if got := r.binary(t); got != "old" || len(r.reexecs) != 0 {
		t.Fatalf("tried the bad release again: %s, %v", got, r.reexecs)
	}
}

// One that's updated itself but can't reach the server, as the one before it
// could, is put back while it runs.
func TestAClientThatCantReachTheServerIsPutBack(t *testing.T) {
	r := newSelfUpdateRig(t, "1.1.0", "1.1.0")
	r.run(t)
	buildinfo.Version = "1.1.0"
	if !r.sup.selfUnsettled() {
		t.Fatal("not put back")
	}
	if got := r.binary(t); got != "old" {
		t.Fatalf("the client's binary is %s", got)
	}
}

// Nothing is replaced by an older release, by the one that runs, by a build
// that isn't a dev's own, or by a binary that doesn't say it's the version
// the manifest names: a server can't wind a client back, and a wrong build
// never replaces a working one.
func TestTheClientRefusesWhatItShouldnt(t *testing.T) {
	for _, tc := range []struct{ name, runs, offered, says string }{
		{"older", "1.2.0", "1.1.0", "1.1.0"},
		{"same", "1.1.0", "1.1.0", "1.1.0"},
		{"a dev build", "dev", "1.1.0", "1.1.0"},
		{"says another version", "1.0.0", "1.1.0", "9.9.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSelfUpdateRig(t, tc.offered, tc.says)
			buildinfo.Version = tc.runs
			r.run(t)
			if got := r.binary(t); got != "old" || len(r.reexecs) != 0 {
				t.Fatalf("replaced: %s, %v", got, r.reexecs)
			}
			if _, err := os.Stat(r.exe + ".next"); !os.IsNotExist(err) {
				t.Fatalf("left a candidate: %v", err)
			}
		})
	}
}

// With -self-update=false (a package's or an image's install), nothing is
// replaced.
func TestSelfUpdateOff(t *testing.T) {
	r := newSelfUpdateRig(t, "1.1.0", "1.1.0")
	r.sup.noSelfUpdate = true
	r.run(t)
	if got := r.binary(t); got != "old" || len(r.reexecs) != 0 {
		t.Fatalf("replaced: %s, %v", got, r.reexecs)
	}
}

// The same with a real build of the client, as a release has it.
func TestTheClientUpdatesToARealBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds netgraph-client")
	}
	bin := filepath.Join(t.TempDir(), "netgraph-client")
	build := exec.Command("go", "build", "-ldflags", "-X github.com/xen0bit/netgraph/internal/buildinfo.Version=v1.1.0", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, _ := os.ReadFile(bin)
	r := newSelfUpdateRigWith(t, "1.1.0", b)
	r.run(t)
	if got := r.binary(t); got != "new" || len(r.reexecs) != 1 {
		t.Fatalf("not updated: %s, %v", got, r.reexecs)
	}
	out, err := exec.Command(r.exe, "version").Output()
	if err != nil || !strings.Contains(string(out), "netgraph-client v1.1.0") {
		t.Fatalf("the client in place says %q (%v)", out, err)
	}
}
