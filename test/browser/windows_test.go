//go:build browser

package browser

import (
	"fmt"
	"strconv"
	"testing"
)

// Windows go past a week: 30 and 90 days, and everything held. The overview
// under the traffic shows all of it with the window marked, and a click on it
// moves the window there, keeping its length.
func TestLongWindowsAndTheOverview(t *testing.T) {
	s := open(t, window(), "")
	s.waitFor("the map", nodesDrawn)
	var labels string
	s.eval(`[...document.querySelectorAll(".presets button, #span-more option")].map((b) => b.textContent).join(" ")`, &labels)
	if labels != "15m 1h 6h 24h 7d More 30d 90d All" {
		t.Errorf("presets %q", labels)
	}
	pick := func(v string) {
		s.eval(`(() => { const m = document.querySelector("#span-more"); m.value = "`+v+`"; m.dispatchEvent(new Event("change")); return 1; })()`, nil)
	}
	pick("30d")
	s.waitFor("a 30-day window", `(() => { const p = new URLSearchParams(location.hash.slice(1)); return Number(p.get("span") || (p.get("to") - p.get("from"))) === 30 * 864e5; })()`)
	s.waitFor("More says 30d", `document.querySelector("#span-more").value === "30d"`)
	pick("all")
	s.waitFor("everything held", `(() => { const p = new URLSearchParams(location.hash.slice(1)); return Number(p.get("span") || (p.get("to") - p.get("from"))) >= 36e5; })()`)
	s.waitFor("the overview drawn", `document.querySelector("#overview").width > 0`)

	// From a short window at the end, a click near the overview's start moves it back.
	s = open(t, fmt.Sprintf("from=%d&to=%d", dataEnd-5*60_000, dataEnd), "")
	s.waitFor("the overview drawn", `document.querySelector("#overview").width > 0`)
	var before, after float64
	s.eval(`Number(new URLSearchParams(location.hash.slice(1)).get("to"))`, &before)
	s.eval(`(() => { const c = document.querySelector("#overview"), r = c.getBoundingClientRect();
		const o = {clientX: r.left + 2, clientY: r.top + 4, bubbles: true, pointerId: 1};
		c.dispatchEvent(new PointerEvent("pointerdown", o)); c.dispatchEvent(new PointerEvent("pointerup", o)); return 1; })()`, nil)
	s.waitFor("the window moved", `Number(new URLSearchParams(location.hash.slice(1)).get("to")) < `+strconv.FormatFloat(before, 'f', 0, 64))
	s.eval(`Number(new URLSearchParams(location.hash.slice(1)).get("to"))`, &after)
	if after >= before {
		t.Errorf("window end %v, was %v", after, before)
	}
}
