//go:build browser

// Package browser drives the web UI in a real headless Chrome against a real
// server holding the generated home network: the journeys a person takes,
// without the Docker lab. Run with `make browser` (it needs web/dist and a
// local Chrome, or $NETGRAPH_CHROME).
package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/wire"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const (
	readToken  = "journey-read-token"
	agentToken = "journey-agent-token"
)

var (
	baseURL string
	server  string // a built netgraph
	webDir  string // the web UI it serves
	sensor  string // a built netgraph-sensor
	replay  string // the capture the server was loaded from
	dataEnd int64  // unix ms: the end of the generated scenario, comfortably past it
)

func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "browser tests:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// run builds the server, imports a capture dated ten minutes ago, serves it
// and runs the tests against it.
func run(m *testing.M) (int, error) {
	root, err := filepath.Abs("../..")
	if err != nil {
		return 0, err
	}
	if _, err := os.Stat(filepath.Join(root, "web/dist/index.html")); err != nil {
		return 0, fmt.Errorf("web/dist is missing: run make web.build (%w)", err)
	}
	dir, err := os.MkdirTemp("", "netgraph-browser")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	bin := filepath.Join(dir, "netgraph")
	server = bin
	webDir = filepath.Join(root, "web/dist")
	pcap := filepath.Join(dir, "home.pcap")
	db := filepath.Join(dir, "netgraph.db")
	tok := filepath.Join(dir, "read.token")
	if err := os.WriteFile(tok, []byte(readToken), 0o600); err != nil {
		return 0, err
	}
	agentTok := filepath.Join(dir, "agent.token")
	if err := os.WriteFile(agentTok, []byte(agentToken), 0o600); err != nil {
		return 0, err
	}
	sensor = filepath.Join(dir, "netgraph-sensor")
	replay = pcap
	for _, args := range [][]string{
		{"go", "build", "-o", bin, "./cmd/netgraph"},
		{"go", "build", "-o", sensor, "./cmd/netgraph-sensor"},
		{"go", "run", "./internal/testutil/genpcap", pcap},
		{bin, "import", "-db", db, pcap},
	} {
		c := exec.Command(args[0], args[1:]...)
		c.Dir = root
		if out, err := c.CombinedOutput(); err != nil {
			return 0, fmt.Errorf("%v: %w\n%s", args, err, out)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	addr := l.Addr().String()
	l.Close()
	srv := exec.Command(bin, "serve", "-db", db, "-listen", addr, "-no-auth", "-read-token-file", tok, "-agent-token-file", agentTok, "-web-dir", filepath.Join(root, "web/dist"))
	srv.Stdout, srv.Stderr = os.Stderr, os.Stderr
	if err := srv.Start(); err != nil {
		return 0, err
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	baseURL = "http://" + addr
	dataEnd = time.Now().UnixMilli() + 60_000
	for i := 0; ; i++ {
		resp, err := http.Get(baseURL + "/healthz")
		if err == nil {
			resp.Body.Close()
			break
		}
		if i > 100 {
			return 0, fmt.Errorf("server did not start: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return m.Run(), nil
}

// session is one browser tab, with the token already stored.
type session struct {
	t        *testing.T
	ctx      context.Context
	requests atomic.Pointer[[]string]
	dialogs  atomic.Int64
}

// open starts a browser at the app with the given hash. initJS runs before
// the app's own scripts on every load.
func open(t *testing.T, hash, initJS string) *session {
	t.Helper()
	return openAt(t, baseURL, hash, initJS)
}

// startBrowser starts Chrome, trying again with a fresh one when a start
// stalls: on a cold CI runner Chrome sometimes prints its DevTools URL and
// then never answers the WebSocket, and one stuck start shouldn't spend a
// whole journey's timeout. The first Run allocates the browser and ties it
// to its context, so the attempt is timed by a timer, not a timeout context.
func startBrowser(t *testing.T, opts []chromedp.ExecAllocatorOption) context.Context {
	t.Helper()
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		actx, cancelA := chromedp.NewExecAllocator(context.Background(), opts...)
		ctx, cancelC := chromedp.NewContext(actx)
		done := make(chan error, 1)
		go func() { done <- chromedp.Run(ctx) }()
		select {
		case err = <-done:
		case <-time.After(60 * time.Second):
			err = fmt.Errorf("no answer from Chrome in 60s")
		}
		if err == nil {
			t.Cleanup(cancelA)
			t.Cleanup(cancelC)
			return ctx
		}
		cancelC()
		cancelA()
		t.Logf("starting Chrome, attempt %d: %v", attempt, err)
	}
	t.Fatalf("browser: %v", err)
	return nil
}

// openAt is open against another server than the shared one.
func openAt(t *testing.T, url, hash, initJS string) *session {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.NoSandbox, chromedp.WindowSize(1500, 950),
		// A fresh CI runner can take longer than the default 20s to start Chrome at all.
		chromedp.WSURLReadTimeout(55*time.Second))
	if p := os.Getenv("NETGRAPH_CHROME"); p != "" {
		opts = append(opts, chromedp.ExecPath(p))
	}
	ctx := startBrowser(t, opts)
	ctx, cancelT := context.WithTimeout(ctx, 2*time.Minute)
	t.Cleanup(cancelT)
	s := &session{t: t, ctx: ctx}
	empty := []string{}
	s.requests.Store(&empty)
	chromedp.ListenTarget(ctx, func(ev any) {
		switch e := ev.(type) {
		case *network.EventRequestWillBeSent:
			for {
				old := s.requests.Load()
				next := append(append([]string{}, *old...), e.Request.URL)
				if s.requests.CompareAndSwap(old, &next) {
					break
				}
			}
		case *page.EventJavascriptDialogOpening:
			s.dialogs.Add(1)
			go func() { _ = chromedp.Run(ctx, page.HandleJavaScriptDialog(false)) }()
		}
	})
	s.run(network.Enable(), chromedp.Navigate(url+"/healthz"),
		chromedp.Evaluate(fmt.Sprintf(`localStorage.setItem("netgraph.token", %q)`, readToken), nil))
	if initJS != "" {
		s.run(chromedp.ActionFunc(func(ctx context.Context) error {
			_, err := page.AddScriptToEvaluateOnNewDocument(initJS).Do(ctx)
			return err
		}))
	}
	if hash == "" {
		s.run(chromedp.Navigate(url + "/"))
	} else {
		s.run(chromedp.Navigate(url + "/#" + strings.TrimPrefix(hash, "#")))
	}
	return s
}

func (s *session) run(a ...chromedp.Action) {
	s.t.Helper()
	if err := chromedp.Run(s.ctx, a...); err != nil {
		var status string
		_ = chromedp.Run(s.ctx, chromedp.Text(`#status`, &status, chromedp.ByQuery))
		s.t.Fatalf("browser: %v (status: %q)", err, status)
	}
}

// waitFor polls a JavaScript condition until it is true.
func (s *session) waitFor(what, js string) {
	s.t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		var ok bool
		await := func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }
		if err := chromedp.Run(s.ctx, chromedp.Evaluate(js, &ok, await)); err == nil && ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	var status string
	_ = chromedp.Run(s.ctx, chromedp.Text(`#status`, &status, chromedp.ByQuery))
	s.t.Fatalf("timed out waiting for %s (status: %q)", what, status)
}

var awaitPromise = func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }

func (s *session) eval(js string, out any) {
	s.t.Helper()
	s.run(chromedp.Evaluate(js, out))
}

// clickNow clicks in one step in the page. These lists redraw when a refresh lands, and
// chromedp.Click finds a node and then acts on it, so a redraw in between fails the click. A
// person's click has no such gap. It waits until there's something to click.
func (s *session) clickNow(sel string) {
	s.t.Helper()
	q := strconv.Quote(sel)
	s.waitFor(sel, `(() => { const e = document.querySelector(`+q+`); if (e) e.click(); return !!e; })()`)
}

func (s *session) settle() {
	s.t.Helper()
	s.waitFor("the UI to settle", `document.querySelector("#status")?.textContent.startsWith("updated") && !document.querySelector("#diagram")?.hasAttribute("aria-busy")`)
}

// seen returns the requests so far whose URL contains the fragment.
func (s *session) seen(frag string) []string {
	var out []string
	for _, u := range *s.requests.Load() {
		if strings.Contains(u, frag) {
			out = append(out, u)
		}
	}
	return out
}

// waitForRequest waits for a request, since a change was made. It's how to know a change
// has begun: the status only says "loading" for as long as the answer takes, which a
// poll can miss on a fast machine.
func (s *session) waitForRequest(what, frag string) {
	s.t.Helper()
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if len(s.seen(frag)) > 0 {
			return
		}
	}
	s.t.Fatalf("timed out waiting for %s: no request for %s", what, frag)
}

func (s *session) clearRequests() {
	empty := []string{}
	s.requests.Store(&empty)
}

func window() string {
	return fmt.Sprintf("from=%d&to=%d", dataEnd-2*3600_000, dataEnd)
}

// firstDevice asks the API for a device the scenario holds.
func firstDevice(t *testing.T) string {
	t.Helper()
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/devices?from=%d&to=%d", baseURL, dataEnd-2*3600_000, dataEnd), nil)
	req.Header.Set("Authorization", "Bearer "+readToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var devs []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &devs); err != nil || len(devs) == 0 {
		t.Fatalf("no devices: %v %s", err, body)
	}
	return devs[0].ID
}

const nodesDrawn = `Number(document.querySelector("#diagram canvas").dataset.nodes) > 0`

// point returns where a JavaScript expression says to click on the page.
func (s *session) point(js string) (x, y float64) {
	s.t.Helper()
	var p struct{ X, Y float64 }
	s.eval(js, &p)
	if p.X == 0 && p.Y == 0 {
		s.t.Fatalf("no point from %s", js)
	}
	return p.X, p.Y
}

// mapStill is true once every node is where it's going and the view has
// stopped moving: a node's place read while it eases in, or while the map
// refits to a box that's still changing (a drawer just closed), would miss
// it. (Traffic keeps the map drawing, so it samples the view twice, 200 ms
// apart, rather than waiting for the drawing to stop.)
const mapStill = `(async () => { const m = document.querySelector("#diagram").__map;
	const at = () => { const r = m.canvas.getBoundingClientRect(); return [r.left, r.top, r.width, r.height, m.x, m.y, m.scale].join(); };
	const placed = () => [...m.nodes.values()].every((d) => d.dying || (Math.abs(d.x - d.tx) < 0.5 && Math.abs(d.y - d.ty) < 0.5));
	if (!placed()) return false;
	const before = at();
	await new Promise((r) => setTimeout(r, 200));
	return placed() && at() === before; })()`

func nodePoint(pick string) string {
	return `(() => { const m = document.querySelector("#diagram").__map;
		const d = [...m.nodes.values()].find((n) => ` + pick + `);
		if (!d) return {X: 0, Y: 0};
		const p = m.screenOf(d.id); return {X: p.x, Y: p.y}; })()`
}

// edgePoint is a spot on an edge that no node covers.
const edgePoint = `(() => { const m = document.querySelector("#diagram").__map; const r = m.canvas.getBoundingClientRect();
	for (const d of m.edges.values()) {
		if (d.dying || !d.c || d.data.rel !== "connects") continue;
		const q = {x: .25*d.c.ax + .5*d.c.cx + .25*d.c.bx, y: .25*d.c.ay + .5*d.c.cy + .25*d.c.by};
		if (m.nodeAt(q.x, q.y)) continue;
		return {X: r.left + q.x*m.scale + m.x, Y: r.top + q.y*m.scale + m.y};
	}
	return {X: 0, Y: 0}; })()`

func TestClickNodeOpensDetails(t *testing.T) {
	s := open(t, window(), "")
	s.waitFor("the map", nodesDrawn)
	s.settle()
	s.waitFor("the map still", mapStill)
	x, y := s.point(nodePoint(`n.data.kind === "device"`))
	s.run(chromedp.MouseClickXY(x, y))
	s.waitFor("the details", `!document.querySelector("#panel").hidden && document.querySelector("#panel h2")?.textContent.length > 0`)
	var id string
	s.eval(`document.querySelector("#panel-body .mono").textContent`, &id)
	if !strings.HasPrefix(id, "device:") {
		t.Errorf("details of %q", id)
	}
}

// startServer runs a server of the test's own, empty unless given a -db.
func startServer(t *testing.T, args ...string) string {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	all := append([]string{"serve", "-db", filepath.Join(dir, "ng.db"), "-listen", addr, "-no-auth", "-web-dir", webDir}, args...)
	srv := exec.CommandContext(ctx, server, all...)
	srv.Stderr = os.Stderr
	if err := srv.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = srv.Wait() })
	url := "http://" + addr
	for i := 0; ; i++ {
		resp, err := http.Get(url + "/healthz")
		if err == nil {
			resp.Body.Close()
			return url
		}
		if i > 100 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ingestAs delivers events as the named sensor would.
func ingestAs(t *testing.T, sensor string, evs []wire.Event) {
	t.Helper()
	var body bytes.Buffer
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		body.Write(append(b, '\n'))
	}
	req, _ := http.NewRequest("POST", baseURL+"/api/v1/ingest", &body)
	req.Header.Set("Content-Type", wire.ContentType)
	req.Header.Set(wire.HeaderSensor, sensor)
	req.Header.Set(wire.HeaderBoot, "b1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("ingest: %s", resp.Status)
	}
}

func postJSON(t *testing.T, path string, body any, out any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", baseURL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+readToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s: %s", path, resp.Status)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

// watchPage records what the page shouldn't do: a CSP violation (an inline
// style or script the policy refused) or an uncaught error.
const watchPage = `window.__bad = [];
addEventListener("securitypolicyviolation", (e) => window.__bad.push("csp: " + e.violatedDirective + " " + e.blockedURI));
addEventListener("error", (e) => window.__bad.push("error: " + e.message));
addEventListener("unhandledrejection", (e) => window.__bad.push("rejection: " + (e.reason && e.reason.message || e.reason)));`

func (s *session) noneBad() {
	s.t.Helper()
	var bad []string
	s.eval(`window.__bad || []`, &bad)
	for _, b := range bad {
		s.t.Error(b)
	}
}

// fill types a value into a field as a person would: the change is drawn
// before anything else happens.
func (s *session) fill(sel, value string) {
	s.t.Helper()
	q := strconv.Quote(sel)
	v := strconv.Quote(value)
	s.waitFor(sel, `(() => { const e = document.querySelector(`+q+`); if (!e) return false;
		e.value = `+v+`; e.dispatchEvent(new Event("input", {bubbles: true})); e.dispatchEvent(new Event("change", {bubbles: true})); return true; })()`)
}

// submit submits a form, in a step of its own.
func (s *session) submit(sel string) {
	s.t.Helper()
	q := strconv.Quote(sel)
	s.waitFor(sel, `(() => { const f = document.querySelector(`+q+`); if (!f) return false; f.requestSubmit(); return true; })()`)
}
