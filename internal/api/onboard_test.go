package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xen0bit/netgraph/internal/dist"
	"github.com/xen0bit/netgraph/internal/release"
)

func onboardDist(t *testing.T) (*dist.Store, map[string][]byte) {
	t.Helper()
	privText, pubText, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	targz := func(name string, b []byte) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(b)
		_ = tw.Close()
		_ = gz.Close()
		return buf.Bytes()
	}
	files := map[string][]byte{
		"netgraph-client_2.0.0_linux_mipsle.tar.gz": targz("netgraph-client", []byte("client")),
		"netgraph-sensor_2.0.0_linux_mipsle.tar.gz": targz("netgraph-sensor", []byte("sensor")),
	}
	m, err := release.Build("2.0.0", files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	files[dist.ManifestFile], files[dist.SignatureFile] = raw, release.Sign(priv, raw)
	ds := &dist.Store{Dir: filepath.Join(t.TempDir(), "dist"), Keys: []string{pubText}}
	if _, err := ds.Add(func(n string) ([]byte, error) { return files[n], nil }, true, nil); err != nil {
		t.Fatal(err)
	}
	return ds, files
}

// An enrollment's token is also a one-time URL. It answers curl with the
// shell installer and a browser with a page, both carrying this server's URL
// and the client's name and roles. It serves the client archive and its
// SHA-256 from the signed manifest, and no other archive. An unknown token, and
// the token once it's spent, get 404. If this fails, an onboarding link
// installs something other than the signed client, or outlives its token.
func TestAnOnboardingURL(t *testing.T) {
	ds, files := onboardDist(t)
	srv, _, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Dist: ds})
	resp, body := do(t, srv, call{method: "POST", path: "/api/v1/clients/router/enrollment", body: `{"roles": ["sensor"]}`, token: "admin"})
	if resp.StatusCode != 200 {
		t.Fatalf("issue: %d %s", resp.StatusCode, body)
	}
	var issued struct{ Token, URL string }
	_ = json.Unmarshal([]byte(body), &issued)
	if issued.URL != srv.URL+"/e/"+issued.Token {
		t.Fatalf("the onboarding URL is %q", issued.URL)
	}
	get := func(path, ua string) (int, string) {
		t.Helper()
		resp, body := do(t, srv, call{method: "GET", path: path, headers: map[string]string{"User-Agent": ua}})
		if resp.Header.Get("Cache-Control") != "no-store" && resp.StatusCode == 200 {
			t.Errorf("%s may be cached", path)
		}
		return resp.StatusCode, body
	}
	e := "/e/" + issued.Token

	code, script := get(e, "curl/8.5.0")
	if code != 200 || !strings.HasPrefix(script, "#!/bin/sh") {
		t.Fatalf("curl got %d %.60q", code, script)
	}
	for _, want := range []string{"SERVER=${NETGRAPH_SERVER:-'" + srv.URL + "'}", "TOKEN='" + issued.Token + "'", "NAME='router'", "ROLES=${NETGRAPH_CLIENT_ROLES:-'sensor'}"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	if code, ps := get(e, "Mozilla/5.0 (Windows NT 10.0) WindowsPowerShell/5.1"); code != 200 || !strings.Contains(ps, "$Name = 'router'") {
		t.Errorf("PowerShell got %d", code)
	}
	if code, page := get(e, "Mozilla/5.0"); code != 200 || !strings.Contains(page, "curl -fsSL "+srv.URL+e+" | sudo sh") {
		t.Errorf("a browser got %d: %.200s", code, page)
	}
	if code, b := get(e+"/enrollment", ""); code != 200 || !strings.Contains(b, `"client":"router"`) {
		t.Errorf("enrollment: %d %s", code, b)
	}

	archive := "netgraph-client_2.0.0_linux_mipsle.tar.gz"
	sum := sha256.Sum256(files[archive])
	if code, b := get(e+"/client?os=linux&arch=mipsle", ""); code != 200 || b != archive+" "+hex.EncodeToString(sum[:])+"\n" {
		t.Errorf("client lookup: %d %q", code, b)
	}
	if code, _ := get(e+"/client?os=linux&arch=riscv64", ""); code != 404 {
		t.Errorf("a platform the release lacks: %d", code)
	}
	if code, b := get(e+"/dist/"+archive, ""); code != 200 || b != string(files[archive]) {
		t.Errorf("the client archive: %d", code)
	}
	if code, _ := get(e+"/dist/netgraph-sensor_2.0.0_linux_mipsle.tar.gz", ""); code != 404 {
		t.Errorf("another binary's archive through an onboarding URL: %d", code)
	}
	if code, _ := get(e+"/dist/..%2Frelease.json", ""); code != 404 {
		t.Errorf("a path out: %d", code)
	}
	if code, _ := get("/e/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "curl/8"); code != 404 {
		t.Errorf("an unknown token: %d", code)
	}

	// Spent, it's gone.
	if resp, b := do(t, srv, call{method: "POST", path: "/api/v1/client/enroll", body: `{"client": "router", "token": "` + issued.Token + `"}`}); resp.StatusCode != 200 {
		t.Fatalf("enroll: %d %s", resp.StatusCode, b)
	}
	if code, _ := get(e, "curl/8"); code != 404 {
		t.Errorf("a spent token's URL: %d", code)
	}
}

// Behind a TLS-terminating proxy, the scripts name the server as https only
// when a -trusted-proxy says so, or -public-url does: a stranger's
// X-Forwarded-Proto changes nothing.
func TestAnOnboardingURLsServer(t *testing.T) {
	srv, _, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", PublicURL: "https://netgraph.example:8443/"})
	_, body := do(t, srv, call{method: "POST", path: "/api/v1/clients/nas/enrollment", body: `{"roles": ["agent"]}`, token: "admin"})
	var issued struct{ Token, URL string }
	_ = json.Unmarshal([]byte(body), &issued)
	if issued.URL != "https://netgraph.example:8443/e/"+issued.Token {
		t.Fatalf("with -public-url: %q", issued.URL)
	}

	srv2, _, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"})
	resp, body := do(t, srv2, call{method: "POST", path: "/api/v1/clients/nas/enrollment", body: `{"roles": ["agent"]}`, token: "admin",
		headers: map[string]string{"X-Forwarded-Proto": "https"}})
	_ = json.Unmarshal([]byte(body), &issued)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(issued.URL, "http://") {
		t.Fatalf("an untrusted X-Forwarded-Proto was believed: %q", issued.URL)
	}
}
