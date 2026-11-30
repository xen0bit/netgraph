//go:build onboardlab

// Package onboard runs the one-time onboarding URL's shell installer for real,
// piped to sh as a person would, on the systems it supports: Debian with curl,
// Alpine with busybox wget, and OpenWrt with uclient-fetch. A server in this
// test offers a release, signed with a key the test makes, holding a real
// build of netgraph-client. Each machine must download it, check it against
// the manifest's SHA-256, enroll under the name it was added as, and then
// run, reporting to the server.
//
//	make onboard.lab
package onboard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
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

func TestOnboardingInstallers(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the images here are amd64")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "netgraph-client")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-X github.com/xen0bit/netgraph/internal/buildinfo.Version=v2.0.0", "-o", bin, "../../cmd/netgraph-client")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, _ := os.ReadFile(bin)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "netgraph-client", Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(b)
	_ = tw.Close()
	_ = gz.Close()

	privText, pubText, _ := release.GenerateKey()
	priv, _ := release.ParsePrivateKey(privText)
	files := map[string][]byte{"netgraph-client_2.0.0_linux_amd64.tar.gz": buf.Bytes()}
	m, err := release.Build("2.0.0", files)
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
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: api.New(api.Config{Store: st, IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", Dist: ds}), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	base := "http://" + ln.Addr().String()

	for _, tc := range []struct{ name, image, fetch, bindir string }{
		{"debian", "debian:stable-slim", "apt-get -qq update >/dev/null && apt-get -qq install -y curl >/dev/null && curl -fsSL", "/var/lib/netgraph-client/bin"},
		{"alpine", "alpine:3", "wget -qO-", "/var/lib/netgraph-client/bin"},
		{"openwrt", "openwrt/rootfs:x86_64-openwrt-24.10", "mkdir -p /var/lock && wget -qO-", "/usr/lib/netgraph-client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "box-" + tc.name
			tok := fmt.Sprintf("onboard-%s-token-0123456789", tc.name)
			h := sha256.Sum256([]byte(tok))
			if err := st.IssueClientEnrollment(context.Background(), name, []string{"agent"}, h[:]); err != nil {
				t.Fatal(err)
			}
			script := fmt.Sprintf("set -e; %s %s/e/%s | sh; test -x %s/netgraph-client; %s/run.sh & sleep 5; kill $! || true",
				tc.fetch, base, tok, tc.bindir, tc.bindir)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "host", tc.image, "sh", "-c", script).CombinedOutput()
			t.Logf("%s", out)
			if err != nil {
				t.Fatalf("the installer failed: %v", err)
			}
			c, err := st.Client(context.Background(), name)
			if err != nil {
				t.Fatal(err)
			}
			if c.Enrolled == nil || c.LastSeen == nil || c.Version != "v2.0.0" {
				t.Fatalf("the server sees %s as %+v", name, c)
			}
			if !bytes.Contains(out, []byte("netgraph-client running")) {
				t.Error("netgraph-client didn't run")
			}
		})
	}
}
