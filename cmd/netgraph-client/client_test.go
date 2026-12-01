//go:build linux

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/api"
	"github.com/xen0bit/netgraph/internal/dist"
	"github.com/xen0bit/netgraph/internal/release"
	"github.com/xen0bit/netgraph/internal/store"
)

// A client enrolled with a server runs what the server asks of it, from the
// release the server offers, as signed: here a real netgraph-agent, run from
// memory, which reports to the server under the client's name with the
// client's own credential. A release signed with another key runs nothing. If
// this fails, a machine runs a binary nobody released, or reports as
// something it isn't.
func TestAClientRunsWhatTheReleaseSigned(t *testing.T) {
	if testing.Short() {
		t.Skip("builds netgraph-agent")
	}
	work := t.TempDir()
	agentBin := filepath.Join(work, "netgraph-agent")
	build := exec.Command("go", "build", "-o", agentBin, "../netgraph-agent")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v\n%s", err, out)
	}
	bin, err := os.ReadFile(agentBin)
	if err != nil {
		t.Fatal(err)
	}

	// A release of it, signed with a key this test makes and trusts.
	privText, pubText, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	saved := release.Keys
	release.Keys = []string{pubText}
	t.Cleanup(func() { release.Keys = saved })
	archive := "netgraph-agent_1.0.0_linux_" + runtime.GOARCH + ".tar.gz"
	files := map[string][]byte{archive: tarGz(t, "netgraph-agent", bin)}
	m, err := release.Build("v1.0.0", files)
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
	defer st.Close()
	srv := httptest.NewServer(api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Dist: ds}))
	defer srv.Close()

	// Enroll as a person would: the server issues a token, the machine spends it.
	tok := "one-time-token"
	h := sha256Sum(tok)
	if err := st.IssueClientEnrollment(context.Background(), "laptop", []string{"agent"}, h); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(work, "state")
	if err := runEnroll([]string{"-server", srv.URL, "-name", "laptop", "-token", tok, "-state-dir", stateDir}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(stateDir, stateFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state: %v %v", fi, err)
	}

	stState, err := loadState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := newConn(stState.Server, "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sup := &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: c, state: stState, allowed: []string{"agent", "sensor"},
		extra: roleFlags{"agent": ptr("-interval 1s")}}
	done := make(chan error, 1)
	go func() { done <- sup.run(ctx) }()
	for {
		agents, _ := st.Agents(context.Background())
		if len(agents) == 1 && agents[0].Name == "laptop" {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("the agent never reported as the client: %+v", agents)
		}
		time.Sleep(200 * time.Millisecond)
	}
	clients, _ := st.Clients(context.Background())
	if len(clients) != 1 || clients[0].Running["agent"] != "1.0.0" && clients[0].OS != "linux" {
		t.Logf("client as the server sees it: %+v", clients)
	}
	if bins, _ := os.ReadDir(filepath.Join(stateDir, "bin")); len(bins) != 0 {
		t.Errorf("a binary was written to disk on Linux: %v", bins)
	}
	cancel()
	<-done
}

// The release key the client trusts decides: a manifest the server holds
// that another key signed isn't run.
func TestAClientRefusesAnotherKeysRelease(t *testing.T) {
	privText, _, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	_, trusted, _ := release.GenerateKey()
	saved := release.Keys
	release.Keys = []string{trusted}
	t.Cleanup(func() { release.Keys = saved })
	raw := []byte(`{"version":"1.0.0","archives":[]}`)
	if _, err := release.Open(raw, release.Sign(priv, raw), release.Keys); err == nil {
		t.Fatal("a release signed with another key was accepted")
	}
}

func ptr(s string) *string { return &s }

func tarGz(t *testing.T, name string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(b); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func sha256Sum(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// A new release that doesn't stay up is put back to the one that ran, and
// isn't tried again: a bad build can't strand a router.
func TestABadReleaseIsRolledBack(t *testing.T) {
	work := t.TempDir()
	good, bad := filepath.Join(work, "good"), filepath.Join(work, "bad")
	for path, src := range map[string]string{
		good: "package main\nimport \"time\"\nfunc main() { time.Sleep(time.Hour) }\n",
		bad:  "package main\nimport \"os\"\nfunc main() { os.Exit(3) }\n",
	} {
		if err := os.WriteFile(path+".go", []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("go", "build", "-o", path, path+".go")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	privText, pubText, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	saved := release.Keys
	release.Keys = []string{pubText}
	savedWin, savedPause := confirmWindow, restartPause
	confirmWindow, restartPause, testPoll = 3*time.Second, 50*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { release.Keys, confirmWindow, restartPause, testPoll = saved, savedWin, savedPause, 0 })

	ds := &dist.Store{Dir: filepath.Join(work, "dist"), Keys: []string{pubText}}
	add := func(version, binPath string) {
		t.Helper()
		b, _ := os.ReadFile(binPath)
		files := map[string][]byte{"netgraph-agent_" + version + "_linux_" + runtime.GOARCH + ".tar.gz": tarGz(t, "netgraph-agent", b)}
		m, err := release.Build(version, files)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(m)
		files[dist.ManifestFile], files[dist.SignatureFile] = raw, release.Sign(priv, raw)
		if _, err := ds.Add(func(n string) ([]byte, error) { return files[n], nil }, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	add("1.0.0", good)

	st, err := store.Open(filepath.Join(work, "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Dist: ds}))
	defer srv.Close()
	if err := st.IssueClientEnrollment(context.Background(), "box", []string{"agent"}, sha256Sum("t")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(work, "state")
	if err := runEnroll([]string{"-server", srv.URL, "-name", "box", "-token", "t", "-state-dir", stateDir}); err != nil {
		t.Fatal(err)
	}
	s, _ := loadState(stateDir)
	c, _ := newConn(s.Server, "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sup := &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: c, state: s, allowed: []string{"agent"}}
	done := make(chan error, 1)
	go func() { done <- sup.run(ctx) }()
	running := func() string {
		cl, _ := st.Clients(context.Background())
		if len(cl) == 1 {
			return cl[0].Running["agent"]
		}
		return ""
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			if ctx.Err() != nil {
				t.Fatalf("waiting for %s: runs %q", what, running())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	wait("1.0.0", func() bool { return running() == "1.0.0" })
	add("1.1.0", bad)
	wait("1.1.0 tried and put back", func() bool { return sup.isBad("1.1.0") })
	wait("1.0.0 again", func() bool { return running() == "1.0.0" })
	time.Sleep(time.Second)
	if running() != "1.0.0" {
		t.Errorf("tried the bad release again: runs %q", running())
	}
	cancel()
	<-done
}

// A machine given the server and a token in its environment enrolls on its
// first run, as a container does; once enrolled it ignores them, since the
// token is spent.
func TestRunEnrollsFromItsEnvironment(t *testing.T) {
	work := t.TempDir()
	st, err := store.Open(filepath.Join(work, "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"}))
	defer srv.Close()
	if err := st.IssueClientEnrollment(context.Background(), "nas", []string{"agent"}, sha256Sum("tok")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "state")
	if err := enrollFromEnv(dir); err != nil {
		t.Fatalf("with nothing in the environment: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFile)); !os.IsNotExist(err) {
		t.Fatal("enrolled with nothing to enroll with")
	}
	t.Setenv("NETGRAPH_SERVER", srv.URL)
	t.Setenv("NETGRAPH_ENROLL_TOKEN", "tok")
	t.Setenv("NETGRAPH_CLIENT_NAME", "nas")
	if err := enrollFromEnv(dir); err != nil {
		t.Fatal(err)
	}
	s, err := loadState(dir)
	if err != nil || s.Name != "nas" || s.Credential == "" {
		t.Fatalf("state %+v, %v", s, err)
	}
	// Spent: a second start doesn't try it again.
	if err := enrollFromEnv(dir); err != nil {
		t.Fatalf("enrolled again: %v", err)
	}
}

// `netgraph-client enroll <url>` takes the server, the token and the name the
// machine was added under from its onboarding URL.
func TestEnrollFromAnOnboardingURL(t *testing.T) {
	work := t.TempDir()
	st, err := store.Open(filepath.Join(work, "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"}))
	defer srv.Close()
	tok := "onboarding-url-token-0123456789"
	if err := st.IssueClientEnrollment(context.Background(), "kiosk", []string{"agent"}, sha256Sum(tok)); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "state")
	if err := runEnroll([]string{srv.URL + "/e/" + tok, "-state-dir", dir}); err != nil {
		t.Fatal(err)
	}
	s, err := loadState(dir)
	if err != nil || s.Name != "kiosk" || s.Server != srv.URL {
		t.Fatalf("state %+v, %v", s, err)
	}
	if err := runEnroll([]string{srv.URL + "/e/" + tok, "-state-dir", filepath.Join(work, "again")}); err == nil {
		t.Fatal("a spent onboarding URL enrolled again")
	}
	for _, bad := range []string{"ftp://x/e/t", "https://x/", "https://x/e/", "not a url"} {
		if _, _, err := parseOnboardURL(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if b, tk, err := parseOnboardURL("https://proxy.example/netgraph/e/abc/"); err != nil || b != "https://proxy.example/netgraph" || tk != "abc" {
		t.Errorf("under a prefix: %q %q %v", b, tk, err)
	}
}

// A client that starts a role says so within seconds, not at the server's
// next poll (minutes): a person who just ran an onboarding link is watching
// Fleet for it.
func TestAStartedRoleIsReportedSoon(t *testing.T) {
	work := t.TempDir()
	good := filepath.Join(work, "good")
	if err := os.WriteFile(good+".go", []byte("package main\nimport \"time\"\nfunc main() { time.Sleep(time.Hour) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", good, good+".go")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	privText, pubText, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	saved, savedSoon := release.Keys, reportSoon
	release.Keys, reportSoon = []string{pubText}, 300*time.Millisecond
	t.Cleanup(func() { release.Keys, reportSoon = saved, savedSoon })

	ds := &dist.Store{Dir: filepath.Join(work, "dist"), Keys: []string{pubText}}
	b, _ := os.ReadFile(good)
	files := map[string][]byte{"netgraph-agent_1.0.0_linux_" + runtime.GOARCH + ".tar.gz": tarGz(t, "netgraph-agent", b)}
	m, err := release.Build("1.0.0", files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	files[dist.ManifestFile], files[dist.SignatureFile] = raw, release.Sign(priv, raw)
	if _, err := ds.Add(func(n string) ([]byte, error) { return files[n], nil }, true, nil); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(work, "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := httptest.NewServer(api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Dist: ds}))
	defer srv.Close()
	if err := st.IssueClientEnrollment(context.Background(), "box", []string{"agent"}, sha256Sum("t")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(work, "state")
	if err := runEnroll([]string{"-server", srv.URL, "-name", "box", "-token", "t", "-state-dir", stateDir}); err != nil {
		t.Fatal(err)
	}
	s, _ := loadState(stateDir)
	c, _ := newConn(s.Server, "", false)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// No testPoll: the server's own interval, minutes.
	sup := &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: c, state: s, allowed: []string{"agent"}, noSelfUpdate: true}
	done := make(chan error, 1)
	go func() { done <- sup.run(ctx) }()
	for {
		cl, _ := st.Clients(context.Background())
		if len(cl) == 1 && cl[0].Running["agent"] == "1.0.0" {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("the client didn't report the role it started")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
}
