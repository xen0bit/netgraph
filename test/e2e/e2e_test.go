//go:build e2elab

// Package e2e is netgraph as a person uses it, end to end, through the web UI:
//
//  1. Fleet → Clients: add an edge machine, and run its onboarding link with
//     curl | sh. It installs netgraph-client from a signed release, enrolls,
//     and runs netgraph-edge from that release.
//  2. Fleet → Edges → Listeners: write a managed AnyConnect listener, sharing
//     port 443 by name, with the listener form.
//  3. Fleet → Clients: add a laptop the same way, and connect its vpn role
//     from its panel, picking the listener and the endpoint it suggests. The
//     client runs veepin from the release and reaches the network behind the
//     edge.
//  4. VPN: the session is the laptop's; Disconnect ends it, and it comes back
//     (its credential still stands).
//  5. Forget the laptop: its session ends and doesn't come back.
//
// The release is this tree's builds, signed with a key the test makes, which
// the server and client are built to trust; everything else is as shipped.
//
//	make e2e.lab
package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/xen0bit/netgraph/internal/dist"
	"github.com/xen0bit/netgraph/internal/release"
)

const version = "9.0.0"

var work string

func compose(t *testing.T, args ...string) string {
	t.Helper()
	out, err := composeErr(args...)
	if err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func composeErr(args ...string) (string, error) {
	cmd := exec.Command("docker", append([]string{"compose", "-p", "netgraph-e2e", "-f", filepath.Join(work, "compose.yml")}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", d, what)
		}
		time.Sleep(time.Second)
	}
}

// build compiles one of this tree's commands for the containers, trusting the
// lab's release key.
func build(t *testing.T, pkg, out, pub string) {
	t.Helper()
	ld := fmt.Sprintf("-X github.com/xen0bit/netgraph/internal/buildinfo.Version=v%s -X github.com/xen0bit/netgraph/internal/release.currentKey=%s", version, pub)
	// embed_web, as a release build: the server serves the UI the test drives.
	cmd := exec.Command("go", "build", "-trimpath", "-tags", "embed_web", "-ldflags", ld, "-o", out, pkg)
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", pkg, err, b)
	}
}

func archive(t *testing.T, name, bin string) []byte {
	t.Helper()
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(b)
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// tlsPair is the edge listener's own certificate, for the names the laptop
// reaches it by.
func tlsPair(t *testing.T) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.e2e.example"},
		DNSNames: []string{"vpn.e2e.example"}, IPAddresses: []net.IP{net.ParseIP("198.19.1.10")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

const composeYML = `
networks:
  public:
    internal: true
    ipam: { config: [{ subnet: 198.19.1.0/24 }] }
  inside:
    internal: true
    ipam: { config: [{ subnet: 10.79.0.0/24 }] }
  host: {}
services:
  server:
    image: netgraph-e2e-box
    command: ["/e2e/netgraph", "serve", "-listen", "0.0.0.0:8443", "-db", "/data/ng.db", "-no-auth",
      "-token-file", "/e2e/ingest.token", "-edge-key-file", "/e2e/edge.key", "-dist-dir", "/e2e/dist",
      "-public-url", "http://198.19.1.5:8443"]
    volumes: ["./:/e2e:ro"]
    tmpfs: ["/data"]
    ports: ["127.0.0.1:%d:8443"]
    networks:
      public: { ipv4_address: 198.19.1.5 }
      host: {}
  edge-box:
    image: netgraph-e2e-box
    command: ["sleep", "infinity"]
    cap_add: [NET_ADMIN, NET_RAW]
    devices: ["/dev/net/tun:/dev/net/tun"]
    sysctls: { net.ipv4.ip_forward: "1" }
    networks:
      public: { ipv4_address: 198.19.1.10 }
      inside: { ipv4_address: 10.79.0.10 }
  laptop:
    image: netgraph-e2e-box
    command: ["sh", "-c", "ip route add default via 198.19.1.1; exec sleep infinity"]
    cap_add: [NET_ADMIN]
    devices: ["/dev/net/tun:/dev/net/tun"]
    sysctls: { net.ipv4.conf.all.rp_filter: "0" }
    extra_hosts: ["vpn.e2e.example:198.19.1.10"]
    networks:
      public: { ipv4_address: 198.19.1.60 }
  web:
    image: netgraph-e2e-box
    command: ["sleep", "infinity"]
    networks:
      inside: { ipv4_address: 10.79.0.30 }
`

const boxDockerfile = `FROM debian:stable-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates iproute2 iptables nftables iputils-ping procps >/dev/null && rm -rf /var/lib/apt/lists/*
`

func TestEndToEnd(t *testing.T) {
	if goruntime.GOARCH != "amd64" {
		t.Skip("the release here is linux/amd64")
	}
	// Not t.TempDir: with E2E_KEEP the containers outlive the test, and
	// they mount this.
	var err0 error
	if work, err0 = os.MkdirTemp("", "netgraph-e2e-"); err0 != nil {
		t.Fatal(err0)
	}
	if os.Getenv("E2E_KEEP") == "" {
		t.Cleanup(func() { _ = os.RemoveAll(work) })
	} else {
		t.Logf("the lab's files: %s", work)
	}
	privText, pubText, err := release.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := release.ParsePrivateKey(privText)

	// The release: this tree's builds, signed with the lab's key.
	files := map[string][]byte{}
	for _, c := range []struct{ pkg, bin string }{
		{"./cmd/netgraph-client", "netgraph-client"},
		{"./cmd/netgraph-edge", "netgraph-edge"},
		{"./vpn/cmd/veepin", "veepin"},
	} {
		out := filepath.Join(work, "build", c.bin)
		build(t, c.pkg, out, pubText)
		files[fmt.Sprintf("%s_%s_linux_amd64.tar.gz", c.bin, version)] = archive(t, c.bin, out)
	}
	build(t, "./cmd/netgraph", filepath.Join(work, "netgraph"), pubText)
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
	if out, err := exec.Command(filepath.Join(work, "netgraph"), "edge", "keygen", "-out", filepath.Join(work, "edge.key")).CombinedOutput(); err != nil {
		// The server is a linux/amd64 build; this test runs there too.
		t.Fatalf("edge keygen: %v\n%s", err, out)
	}
	_ = os.WriteFile(filepath.Join(work, "ingest.token"), []byte("e2e-ingest-token"), 0o644)
	_ = os.Chmod(filepath.Join(work, "edge.key"), 0o644)
	_ = os.WriteFile(filepath.Join(work, "Dockerfile"), []byte(boxDockerfile), 0o644)
	if out, err := exec.Command("docker", "build", "-q", "-t", "netgraph-e2e-box", work).CombinedOutput(); err != nil {
		t.Fatalf("the box image: %v\n%s", err, out)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	_ = os.WriteFile(filepath.Join(work, "compose.yml"), []byte(fmt.Sprintf(composeYML, port)), 0o644)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := composeErr("logs", "--no-color", "--tail", "80")
			t.Logf("compose logs:\n%s", out)
			for _, box := range []string{"edge-box", "laptop"} {
				out, _ = composeErr("exec", "-T", box, "sh", "-c", "tail -60 /tmp/client.log")
				t.Logf("%s's netgraph-client:\n%s", box, out)
			}
		}
		if os.Getenv("E2E_KEEP") == "" {
			_, _ = composeErr("down", "-v", "--remove-orphans")
		}
	})
	compose(t, "up", "-d")
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	waitFor(t, "the server", time.Minute, func() bool {
		r, err := http.Get(base + "/healthz")
		if err == nil {
			r.Body.Close()
		}
		return err == nil && r.StatusCode == 200
	})

	ctx, cancel := chromedp.NewExecAllocator(context.Background(), append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox, chromedp.WindowSize(1500, 950))...)
	defer cancel()
	ctx, cancel = chromedp.NewContext(ctx)
	defer cancel()
	// The first Run starts the browser, bound to its context: give it the
	// test's, not a call's timeout, or the tab closes with that call.
	if err := chromedp.Run(ctx); err != nil {
		t.Fatal(err)
	}
	ui := &browser{t: t, ctx: ctx}
	ui.run(chromedp.Navigate(base + "/#/fleet"))

	// 1. The edge machine, onboarded with one link.
	link := ui.addClient("edge-1", "edge")
	onboard(t, "edge-box", link)
	ui.waitAPI("edge-1 running its edge role", `(await get("clients")).some((c) => c.name === "edge-1" && c.running?.edge)`)

	// 2. Its listener, written with the form.
	wan := strings.TrimSpace(compose(t, "exec", "-T", "edge-box", "sh", "-c", `ip -o -4 addr | awk '$4 ~ /^10\.79\.0\./ {print $2; exit}'`))
	cert, key := tlsPair(t)
	ui.run(chromedp.Navigate(base + "/#/fleet/edges/edge-1"))
	ui.wait("edge-1's page", `!!document.querySelector('[data-edge-listeners="edge-1"]')`)
	ui.eval(`document.querySelector('[data-edge-listeners="edge-1"]').click()`)
	ui.wait("the listener editor", `!!document.querySelector('[data-edge-save="edge-1"] [data-listener-add]')`)
	ui.eval(`document.querySelector('[data-edge-save="edge-1"] [data-listener-add]').click()`)
	ui.wait("a listener's form", `!!document.querySelector('[data-listener="0"] [name=name]')`)
	args, _ := json.Marshal(map[string]string{"wan": wan, "cert": cert, "key": key})
	// Each step as a person takes it: what one shows (the share, the
	// managed-clients box) comes with the protocol.
	ui.set(`[data-listener="0"] [name=name]`, "ssl")
	ui.set(`[data-listener="0"] [name=protocol]`, "anyconnect")
	ui.wait("what AnyConnect can do", `!!document.querySelector('[data-listener="0"] [name=managed_clients]') && !!document.querySelector('[data-listener="0"] [name=share_port]')`)
	ui.eval(`document.querySelector('[data-listener="0"] [name=managed_clients]').click()`)
	ui.eval(`document.querySelector('[data-listener="0"] [name=setup_nat]').click()`)
	ui.set(`[data-listener="0"] [name=wan]`, wan)
	ui.set(`[data-listener="0"] [name=share_port]`, "443")
	ui.set(`[data-listener="0"] [name=share_names]`, "vpn.e2e.example")
	ui.set(`[data-listener="0"] [name=options]`, "port = 8443\npool = 10.30.30.0/24\ntun = ac-ssl\nuser = carol\npassword = static-password")
	for _, k := range []string{"cert", "key"} {
		ui.set(`[data-listener="0"] [name=file_key]`, k)
		ui.eval(`document.querySelector('[data-listener="0"] [data-listener-add-file]').click()`)
		ui.wait("the "+k+" field", `!!document.querySelector('[data-listener="0"] [data-file="`+k+`"] textarea')`)
		ui.eval(`(() => { const a = ` + string(args) + `; const t = document.querySelector('[data-listener="0"] [data-file="` + k + `"] textarea');
			t.value = a["` + k + `"]; t.dispatchEvent(new Event("input", {bubbles: true})); return true; })()`)
	}
	ui.eval(`document.querySelector('[data-edge-save="edge-1"]').requestSubmit()`)
	ui.wait("version 1 signed", `document.querySelector("#edge-said")?.textContent.includes("Signed version 1")`)
	ui.waitAPI("edge-1 running it", `(await get("edges")).some((e) => e.name === "edge-1" && e.confirmed_version === 1 && !JSON.parse(e.report || "{}").errors?.ssl)`)

	// 3. The laptop, onboarded, and its VPN connected from its page.
	link = ui.addClient("laptop", "vpn")
	onboard(t, "laptop", link)
	ui.waitAPI("the laptop's key", `(await get("clients")).some((c) => c.name === "laptop" && c.vpn_key)`)
	ui.run(chromedp.Navigate(base + "/#/fleet/machines/laptop"))
	ui.wait("the listener that takes it, and where to reach it", `(() => { const f = document.querySelector("[data-client-vpn]");
		return !!f && f.listener.value === "ssl" && f.endpoint.value === "vpn.e2e.example:443"; })()`)
	ui.set(`[data-client-vpn] [name=routes]`, "10.79.0.0/24")
	ui.eval(`document.querySelector("[data-client-vpn]").requestSubmit()`)
	ui.wait("connected", `document.querySelector("[data-client-vpn-state]")?.textContent.includes("as laptop@client")`)
	// The server rings the client's doorbell, so it hears of it in seconds,
	// not at its next poll; the edge takes the new version within 30 s.
	waitFor(t, "the laptop to reach the network behind the edge", 90*time.Second, func() bool {
		_, err := composeErr("exec", "-T", "laptop", "ping", "-c1", "-W1", "10.79.0.30")
		return err == nil
	})

	// 4. Its session, by the UI; disconnected, it comes back.
	ui.run(chromedp.Navigate(base + "/#/vpn"))
	var first float64
	ui.waitAPI("the laptop's session", `(await get("vpn/sessions?from=-1h")).some((s) => s.user === "laptop@client" && !s.end && s.protocol === "anyconnect")`)
	ui.evalAwait(`(async () => (await get("vpn/sessions?from=-1h")).find((s) => s.user === "laptop@client" && !s.end).id)()`, &first)
	ui.wait("the session in the list", `[...document.querySelectorAll("#t-sessions tr[data-i]")].some((r) => r.textContent.includes("laptop@client"))`)
	ui.eval(`[...document.querySelectorAll("#t-sessions tr[data-i]")].find((r) => r.textContent.includes("laptop@client")).click()`)
	ui.wait("its panel", `!!document.querySelector("#panel-body [data-vpn-disconnect]")`)
	ui.eval(`document.querySelector("#panel-body [data-vpn-disconnect]").click()`)
	ui.waitAPI("it ended as kicked", fmt.Sprintf(`(await get("vpn/sessions?from=-1h")).some((s) => s.id === %d && s.end && s.reason === "kicked")`, int64(first)))
	ui.waitAPI("it back, as a new session", fmt.Sprintf(`(await get("vpn/sessions?from=-1h")).some((s) => s.user === "laptop@client" && !s.end && s.id !== %d)`, int64(first)))

	// 5. Forgotten, it's out.
	ui.run(chromedp.Navigate(base + "/#/fleet"))
	ui.wait("the laptop in the list", `[...document.querySelectorAll("table.clients tr[data-client]")].some((r) => r.textContent.includes("laptop"))`)
	ui.eval(`[...document.querySelectorAll("table.clients tr[data-client]")].find((r) => r.textContent.includes("laptop")).click()`)
	ui.wait("the forget button", `!!document.querySelector("[data-client-forget]")`)
	ui.eval(`document.querySelector("[data-client-forget]").click()`)
	ui.wait("the confirmation", `document.querySelector("#input-dialog")?.open`)
	ui.eval(`document.querySelector("#input-dialog-ok").click()`)
	ui.waitAPI("no session of the laptop's open", `!(await get("vpn/sessions?from=-1h")).some((s) => s.user === "laptop@client" && !s.end)`)
	time.Sleep(20 * time.Second)
	ui.waitAPI("still none, a while later", `!(await get("vpn/sessions?from=-1h")).some((s) => s.user === "laptop@client" && !s.end)`)
	if _, err := composeErr("exec", "-T", "laptop", "ping", "-c1", "-W1", "10.79.0.30"); err == nil {
		t.Error("the forgotten laptop still reaches the network behind the edge")
	}
}

// onboard runs an onboarding link on a box as a person would, then runs the
// client: the boxes have no init system for the installer's service.
func onboard(t *testing.T, box, link string) {
	t.Helper()
	// To a file first: piped, a failed download is an empty script that succeeds.
	compose(t, "exec", "-T", box, "sh", "-c", "curl -fsSL -o /tmp/install.sh "+link+" && sh /tmp/install.sh")
	compose(t, "exec", "-d", box, "sh", "-c", "/var/lib/netgraph-client/bin/run.sh >/tmp/client.log 2>&1")
}

type browser struct {
	t   *testing.T
	ctx context.Context
}

func (b *browser) run(actions ...chromedp.Action) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(b.ctx, 2*time.Minute)
	defer cancel()
	if err := chromedp.Run(ctx, actions...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *browser) eval(js string) {
	b.t.Helper()
	var ignored any
	b.run(chromedp.Evaluate(js, &ignored))
}

func (b *browser) evalAwait(js string, out any) {
	b.t.Helper()
	b.run(chromedp.Evaluate(`(() => { window.get = async (p) => (await fetch("/api/v1/" + p)).json(); return true; })()`, nil),
		chromedp.Evaluate(js, out, func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
}

func (b *browser) wait(what, js string) {
	b.t.Helper()
	defer func() {
		if b.t.Failed() {
			var page string
			ctx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
			defer cancel()
			if err := chromedp.Run(ctx, chromedp.Evaluate(`location.href + "\n" + document.body.innerText.slice(0, 1500)`, &page)); err != nil {
				page = "(couldn't read it: " + err.Error() + ")"
			}
			b.t.Logf("the page:\n%s", page)
		}
	}()
	waitFor(b.t, what, 2*time.Minute, func() bool {
		var ok bool
		ctx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
		defer cancel()
		return chromedp.Run(ctx, chromedp.Evaluate(js, &ok)) == nil && ok
	})
}

// waitAPI waits for an expression over the API (get(path) is a GET) to hold.
func (b *browser) waitAPI(what, expr string) {
	b.t.Helper()
	waitFor(b.t, what, 3*time.Minute, func() bool {
		var ok bool
		ctx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
		defer cancel()
		return chromedp.Run(ctx,
			chromedp.Evaluate(`(() => { window.get = async (p) => (await fetch("/api/v1/" + p)).json(); return true; })()`, nil),
			chromedp.Evaluate(`(async () => { try { return !!(`+expr+`); } catch { return false; } })()`, &ok,
				func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) })) == nil && ok
	})
}

// addClient adds a machine under Fleet with one role, through the wizard,
// and returns the onboarding link the page shows once.
func (b *browser) addClient(name, role string) string {
	b.t.Helper()
	// A fresh wizard: leave it, then open it again.
	b.run(chromedp.Navigate(b.base() + "/#/fleet"))
	b.wait("the machines", `!!document.querySelector("[data-client-add-open]")`)
	b.eval(`document.querySelector("[data-client-add-open]").click()`)
	b.wait("the add form", `!!document.querySelector("[data-client-add] input[name=name]")`)
	b.set(`[data-client-add] input[name=name]`, name)
	b.eval(fmt.Sprintf(`[...document.querySelectorAll("[data-client-add] input[type=checkbox]")].forEach((c) => { if (c.checked !== (c.value === %q)) c.click(); })`, role))
	b.eval(`document.querySelector("[data-client-add]").requestSubmit()`)
	b.wait("the onboarding link", fmt.Sprintf(`document.querySelector("#client-issued h3")?.textContent === %q && !!document.querySelector("#client-issued [data-onboard-url]")?.textContent`, "Add "+name))
	var link string
	b.run(chromedp.Evaluate(`document.querySelector("#client-issued [data-onboard-url]").textContent`, &link))
	return link
}

// set types a value into a field as a person would, so the page sees it.
func (b *browser) set(sel, value string) {
	b.t.Helper()
	q, _ := json.Marshal(sel)
	v, _ := json.Marshal(value)
	b.wait(sel, `(() => { const e = document.querySelector(`+string(q)+`); if (!e) return false;
		e.value = `+string(v)+`; e.dispatchEvent(new Event("input", {bubbles: true})); e.dispatchEvent(new Event("change", {bubbles: true})); return true; })()`)
}

// base is the page's origin.
func (b *browser) base() string {
	var o string
	b.run(chromedp.Evaluate(`location.origin`, &o))
	return o
}
