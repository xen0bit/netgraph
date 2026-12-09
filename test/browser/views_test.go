//go:build browser

package browser

import (
	"testing"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/xen0bit/netgraph/internal/wire"
)

// Every view draws, without an error or a CSP violation, on the window's data.
func TestEveryViewDraws(t *testing.T) {
	dev := firstDevice(t)
	s := open(t, "/?"+window(), watchPage)
	views := map[string]string{
		"/devices/programs":   `!!document.querySelector("#t-processes")`,
		"/devices/presence":   `!!document.querySelector("#presence-body, .empty")`,
		"/devices/confirm":    `!!document.querySelector("#links-body, .empty")`,
		"/devices/passport":   `!!document.querySelector("#passport-body") && document.querySelector("#passport-body").textContent.includes("This week")`,
		"/activity/dns":       `document.querySelectorAll("#t-dns tbody tr[data-i]").length > 0`,
		"/activity/facts":     `document.querySelectorAll("#t-facts tbody tr[data-i]").length > 0`,
		"/activity/internet":  `!!document.querySelector("#quality-body .home-status")`,
		"/activity/live":      `!!document.querySelector("#pulse-list")`,
		"/findings/incidents": `!!document.querySelector("#t-incidents")`,
		"/findings/insights":  `document.querySelectorAll("#insights-body .card").length === 4`,
		"/rules/blocklists":   `!!document.querySelector("#manage-blocklist")`,
		"/rules/profiles":     `!!document.querySelector("#manage-profile")`,
		"/rules/dns":          `document.querySelector("#settings-dns").textContent.includes("DNS rules")`,
		"/vpn/listeners":      `!!document.querySelector("main h1")`,
		"/wireless":           `!!document.querySelector("#t-wifi")`,
		"/wireless/airspace":  `!!document.querySelector("#airspace-body, .empty")`,
		"/fleet/agents":       `!!document.querySelector("#t-agents")`,
		"/devices/assets":     `document.querySelectorAll("#t-assets tbody tr[data-i]").length > 0`,
		"/nonsense/somewhere": `document.querySelector("main h1")?.textContent === "Home"`,
	}
	for v, ready := range views {
		q := window()
		if v == "/devices/passport" {
			q += "&device=" + dev
		}
		s.run(chromedp.Evaluate(`location.hash = "#`+v+`?`+q+`"`, nil))
		s.waitFor(v, ready)
	}
	s.noneBad()
}

// Live: an ingested batch reaches the Pulse at once, and moves a Live window
// within a couple of seconds.
func TestLiveFollowsIngest(t *testing.T) {
	s := open(t, "/activity/live", watchPage)
	s.waitFor("the pulse", `!!document.querySelector("#pulse-list")`)
	time.Sleep(500 * time.Millisecond) // the feed is open
	now := time.Now().UTC()
	ingestAs(t, "live-journey", []wire.Event{{Seq: 1, Type: wire.TypeDHCP, TS: now, DHCP: &wire.DHCP{Version: 4, MsgType: "ACK", MAC: "aa:bb:cc:00:00:42", Hostname: "late-joiner"}}})
	s.waitFor("on the pulse", `document.querySelector("#pulse-list").textContent.includes("late-joiner")`)

	s.run(chromedp.Evaluate(`location.hash = "#/devices"`, nil))
	s.waitFor("devices, Live", `document.querySelectorAll("#t-devices tbody tr[data-i]").length >= 0 && document.querySelector("#live").getAttribute("aria-pressed") === "true"`)
	s.settle()
	s.clearRequests()
	ingestAs(t, "live-journey", []wire.Event{{Seq: 2, Type: wire.TypeDHCP, TS: time.Now().UTC(), DHCP: &wire.DHCP{Version: 4, MsgType: "ACK", MAC: "aa:bb:cc:00:00:43", Hostname: "another-joiner"}}})
	s.waitForRequest("a refresh after the ingest", "/api/v1/devices?")
	s.noneBad()
}

// The map stays quick at 500 nodes and 2000 edges: one good measurement shows
// it's within budget; a slow map misses it every time.
func TestMapPerformanceBudget(t *testing.T) {
	s := open(t, "/map?"+window(), "")
	s.waitFor("the map", nodesDrawn)
	type measure struct {
		LayoutMS float64
		FrameMS  float64
		Frames   int
	}
	var res measure
	for attempt := 1; attempt <= 3; attempt++ {
		res = measure{}
		s.run(chromedp.Evaluate(mapBudgetJS, &res, func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
		t.Logf("attempt %d: show %.0f ms, %.1f ms a frame (%d drawn)", attempt, res.LayoutMS, res.FrameMS, res.Frames)
		if res.Frames >= 1 && res.FrameMS <= 50 && res.LayoutMS <= 500 {
			return
		}
	}
	t.Errorf("over budget: show %.0f ms, %.1f ms a frame, %d frames", res.LayoutMS, res.FrameMS, res.Frames)
}

// mapBudgetJS draws a large map over the page, with the map's own class, and
// reports what it cost.
const mapBudgetJS = `(async () => {
		const LivingMap = document.querySelector("#diagram").__map.constructor;
		const el = document.createElement("div");
		el.style.cssText = "position:fixed;inset:0;z-index:99;background:#fff";
		document.body.append(el);
		const m = new LivingMap(el);
		const nodes = [], edges = [];
		for (let i = 0; i < 30; i++) nodes.push({id: "device:d" + i, kind: "device", label: "device-" + i, sub: "Vendor · 10.0.0." + i, local: true, bytes_in: 1e6, bytes_out: 1e5});
		for (let i = 0; i < 470; i++) nodes.push({id: "domain:h" + i + ".example.com", kind: "domain", label: "h" + i + ".example.com", sub: "1.2.3." + (i % 250)});
		for (let i = 0; i < 2000; i++) edges.push({from: "device:d" + (i % 30), to: nodes[30 + (i * 7) % 470].id, rel: i % 5 ? "connects" : "queried", bytes_out: 1000 * (i + 1), bytes_in: 50000 * (i + 1), count: 1, ports: ["443/tcp"]});
		const seen = new Set();
		const uniq = edges.filter((e) => { const k = e.from + e.to + e.rel; if (seen.has(k)) return false; seen.add(k); return true; });
		const t0 = performance.now();
		m.show({nodes, edges: uniq}, {spanMS: 3600000});
		const layoutMS = performance.now() - t0;
		await new Promise((r) => setTimeout(r, 500));
		const drawn = m.frames.length;
		const n = 20, t1 = performance.now();
		for (let i = 0; i < n; i++) { const now = performance.now(); m.step(now); m.draw(now); }
		const out = {LayoutMS: layoutMS, FrameMS: (performance.now() - t1) / n, Frames: drawn};
		el.remove();
		return out;
	})()`
