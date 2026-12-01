//go:build browser

package browser

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// The map: the window's graph drawn, a node opened from its list for screen
// readers and by keyboard, a device renamed from its details, a node's menu
// filtering to it, and an edge's connections.
func TestMap(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.waitFor("the map", nodesDrawn)
	s.waitFor("a node list for screen readers", `document.querySelectorAll(".map-list button[data-id^='device:']").length > 0`)
	s.settle()
	var note string
	s.eval(`document.querySelector("#graph-note").textContent`, &note)
	if !strings.Contains(note, "nodes") {
		t.Errorf("note: %q", note)
	}

	// A device, from the list: its details, and a new name for it.
	s.clickNow(`.map-list button[data-id^="device:"]`)
	s.waitFor("its details", `!!document.querySelector("#panel h2") && !!document.querySelector("#panel form.rename")`)
	s.eval(`(() => { const f = document.querySelector("#panel form.rename"); const i = f.querySelector("input"); i.value = "the-test-device"; i.dispatchEvent(new Event("input", {bubbles: true})); f.requestSubmit(); return true; })()`, nil)
	s.waitFor("renamed", `document.querySelector("#panel h2").textContent === "the-test-device"`)
	s.waitFor("on the map too", `[...document.querySelectorAll(".map-list button")].some((b) => b.textContent.includes("the-test-device"))`)
	s.clickNow(`#panel form.rename [data-clear]`)
	s.waitFor("the name it had", `document.querySelector("#panel h2").textContent !== "the-test-device"`)
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("closed", `!document.querySelector("#panel")`)

	// A node's menu: filter to it.
	s.waitFor("the map still", mapStill)
	x, y := s.point(nodePoint(`n.data.kind === "device"`))
	s.run(chromedp.ActionFunc(func(ctx context.Context) error {
		return input.DispatchMouseEvent(input.MousePressed, x, y).WithButton(input.Right).WithClickCount(1).Do(ctx)
	}), chromedp.ActionFunc(func(ctx context.Context) error {
		return input.DispatchMouseEvent(input.MouseReleased, x, y).WithButton(input.Right).WithClickCount(1).Do(ctx)
	}))
	s.waitFor("its menu", `!!document.querySelector("#map-menu") && [...document.querySelectorAll("#map-menu button")].some((b) => b.textContent.startsWith("Filter to"))`)
	s.eval(`[...document.querySelectorAll("#map-menu button")].find((b) => b.textContent.startsWith("Filter to")).click()`, nil)
	s.waitFor("filtered to it", `location.hash.includes("q=device%3A") && !document.querySelector("#map-menu")`)
	s.clickNow(`#filter-chips .chip button`)
	s.waitFor("everything again", `!location.hash.includes("q=")`)
	s.waitFor("the map again", nodesDrawn)

	// An edge: its connections.
	s.settle()
	s.waitFor("the map still", mapStill)
	ex, ey := s.point(edgePoint)
	s.run(chromedp.MouseClickXY(ex, ey))
	s.waitFor("its connections", `!!document.querySelector("#panel") && /→/.test(document.querySelector("#panel h2").textContent) && !!document.querySelector("#edge-rows li, #edge-rows p")`)

	// Map options are in the link.
	s.run(chromedp.Click(`#g-dns`, chromedp.ByQuery))
	s.waitFor("no lookups", `location.hash.includes("dns=0")`)
	s.noneBad()
}

// A node keeps its place: one dragged is pinned there, on the server, and a
// redraw of the same view keeps the person's pan and zoom.
func TestMapKeepsPlaces(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.waitFor("the map", nodesDrawn)
	s.settle()
	s.waitFor("the map still", mapStill)
	x, y := s.point(nodePoint(`n.data.kind === "device"`))
	s.clearRequests()
	s.run(chromedp.ActionFunc(func(ctx context.Context) error {
		if err := input.DispatchMouseEvent(input.MousePressed, x, y).WithButton(input.Left).WithClickCount(1).Do(ctx); err != nil {
			return err
		}
		for i := 1; i <= 5; i++ {
			if err := input.DispatchMouseEvent(input.MouseMoved, x+float64(i*12), y+float64(i*8)).WithButton(input.Left).Do(ctx); err != nil {
				return err
			}
		}
		return input.DispatchMouseEvent(input.MouseReleased, x+60, y+40).WithButton(input.Left).WithClickCount(1).Do(ctx)
	}))
	s.waitForRequest("the pin", "/api/v1/map/pins")
	var view1, view2 string
	s.eval(`document.querySelector("#diagram canvas").dataset.view`, &view1)
	s.clickNow(`#refresh`)
	s.settle()
	s.eval(`document.querySelector("#diagram canvas").dataset.view`, &view2)
	if view1 == "" || view1 != view2 {
		t.Errorf("the view moved: %q then %q", view1, view2)
	}
	s.noneBad()
}

// The map by keyboard: arrows move between nodes, Enter opens one.
func TestMapByKeyboard(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.waitFor("the map", nodesDrawn)
	s.run(chromedp.Focus(`#diagram canvas`, chromedp.ByQuery), chromedp.KeyEvent(kb.ArrowRight), chromedp.KeyEvent(kb.Enter))
	s.waitFor("a node's details", `location.hash.includes("open=") && !!document.querySelector("#panel h2")`)
	s.noneBad()
}

// The Recorder: the head scrubs the map from the reel with no requests at
// all; it settles into the link; a note lands on the rail; leaving it ends
// what it was following.
func TestRecorder(t *testing.T) {
	dev := firstDevice(t)
	s := open(t, "/map?"+window(), watchPage)
	s.waitFor("the map", nodesDrawn)
	s.settle()
	s.clickNow(`#recorder`)
	s.waitFor("the recorder", `!!document.querySelector("#recorder-bar") && location.hash.includes("rec=1") && !!document.querySelector("#event-rail")`)
	s.waitFor("the reel drawn", nodesDrawn)
	s.settle()
	s.clearRequests()
	s.eval(`(() => { const h = document.querySelector("#rec-head"); for (let i = 1; i <= 10; i++) { h.value = String(Number(h.max) - i * 20000); h.dispatchEvent(new Event("input", {bubbles: true})); } return true; })()`, nil)
	if got := s.seen("/api/"); len(got) > 0 {
		t.Errorf("scrubbing asked the server: %v", got)
	}
	s.waitFor("settled into the link", `/rec_at=\d+/.test(location.hash)`)

	var t0, t1 string
	s.eval(`document.querySelector("#rec-time").textContent`, &t0)
	s.clickNow(`#rec-back`)
	s.waitFor("a step back", `document.querySelector("#rec-time").textContent !== `+fmt.Sprintf("%q", t0))
	s.eval(`document.querySelector("#rec-time").textContent`, &t1)

	s.clickNow(`#rec-note`)
	s.waitFor("the note dialog", `document.querySelector("#note-dialog").open`)
	s.eval(`(() => { const t = document.querySelector("#note-text"); t.value = "the recorder test was here"; t.dispatchEvent(new Event("input", {bubbles: true})); return true; })()`, nil)
	s.clickNow(`#note-save`)
	s.waitFor("on the rail", `document.querySelector("#event-rail").textContent.includes("the recorder test was here")`)

	// Following a device narrows every view to it; leaving ends it.
	s.run(chromedp.Evaluate(`location.hash = location.hash + "&follow=`+dev+`"`, nil))
	s.waitFor("following", `!!document.querySelector("#rec-follow")`)
	s.clickNow(`#recorder`)
	s.waitFor("out of the recorder", `!document.querySelector("#recorder-bar") && !location.hash.includes("follow=") && !location.hash.includes("rec=")`)
	s.noneBad()
}

// A capsule is one file that replays offline, with no server to ask.
func TestCapsuleReplaysOffline(t *testing.T) {
	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/capsule?%s", baseURL, window()), nil)
	req.Header.Set("Authorization", "Bearer "+readToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `id="reel-data"`) {
		t.Fatalf("capsule has no reel: %.300s", body)
	}
	s := open(t, "/", "")
	s.waitFor("the page", `!!document.querySelector(".sidebar")`)
	// A page with no origin and no server: a file someone was sent.
	s.run(chromedp.Navigate("about:blank"))
	s.clearRequests()
	s.run(chromedp.ActionFunc(func(ctx context.Context) error {
		tree, err := page.GetFrameTree().Do(ctx)
		if err != nil {
			return err
		}
		return page.SetDocumentContent(tree.Frame.ID, string(body)).Do(ctx)
	}))
	s.waitFor("the replay", `!document.querySelector("#player").hidden && Number(document.querySelector("#player-map canvas").dataset.nodes) > 0`)
	var at0, at1 string
	s.eval(`document.querySelector("#player-map canvas").dataset.active`, &at1)
	s.eval(`(() => { const h = document.querySelector("#player-head"); h.value = h.min; h.dispatchEvent(new Event("input")); return document.querySelector("#player-map canvas").dataset.active; })()`, &at0)
	if at1 == "0" || at0 != "0" {
		t.Errorf("active nodes: %s at the end, %s at the start", at1, at0)
	}
	if got := s.seen("http"); len(got) > 0 {
		t.Errorf("the capsule reached for %v", got)
	}
}
