//go:build browser

package browser

import (
	"strings"
	"testing"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// The findings inbox: what the checks found, one opened and explained, and
// acknowledged; the count on the nav follows.
func TestFindings(t *testing.T) {
	s := open(t, "/findings?fstatus=all", watchPage)
	s.waitFor("findings", `document.querySelectorAll("#findings-body button[data-finding]").length > 0`)
	s.clickNow(`#findings-body button[data-finding]`)
	s.waitFor("one explained", `location.hash.includes("open=finding%3A") && document.querySelector("#panel-body").textContent.includes("Why this fired")`)
	// One closed before (the suite shares its server) opens again first.
	s.eval(`document.querySelector('#panel [data-fstatus="new"]')?.click()`, nil)
	s.waitFor("open", `!!document.querySelector('#panel [data-fstatus="acknowledged"]:not([disabled])') || document.querySelector("#panel-body").textContent.includes("Acknowledged")`)
	s.eval(`document.querySelector('#panel [data-fstatus="acknowledged"]:not([disabled])')?.click()`, nil)
	s.waitFor("acknowledged", `document.querySelector("#panel-body").textContent.includes("Acknowledged")`)
	s.clickNow(`#panel [data-fstatus="new"], #panel [data-fstatus="resolved"]`)
	s.clickNow(`[data-findings-status="resolved"]`)
	s.waitFor("the resolved tab", `location.hash.includes("fstatus=resolved")`)
	s.noneBad()
}

// This window's anomalies open on the map, narrowed to what they're about.
func TestAnomaliesOpenTheMap(t *testing.T) {
	s := open(t, "/findings/anomalies?"+window(), watchPage)
	s.waitFor("anomalies", `document.querySelectorAll("#t-anomalies tbody tr[data-i]").length > 0`)
	s.clickNow(`#t-anomalies tbody tr[data-i]`)
	s.waitFor("the map, with it open", `location.hash.startsWith("#/map") && location.hash.includes("open=") && !!document.querySelector("#panel .anomaly-box")`)
	s.noneBad()
}

// Ask: a question, an answer with its evidence; What-if: a policy simulated
// against the window.
func TestAskAndWhatIf(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.waitFor("the map", nodesDrawn)
	s.run(chromedp.KeyEvent("?"))
	s.waitFor("Ask", `document.querySelector("#ask-dialog").open`)
	s.fill(`#ask-q`, "what is alice-iphone?")
	s.submit(`#ask-form`)
	s.waitFor("an answer", `!!document.querySelector("#ask-answer b") && document.querySelector("#ask-answer b").textContent.length > 0`)
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("closed", `!document.querySelector("#ask-dialog").open`)

	s.run(chromedp.Evaluate(`location.hash = "#/rules?`+window()+`"`, nil))
	s.clickNow(`#whatif-open`)
	s.waitFor("What-if", `document.querySelector("#whatif-dialog").open && document.querySelector("#whatif-policy").value.includes("zones")`)
	s.clickNow(`#whatif-run`)
	s.waitFor("what it would do", `/blocked/.test(document.querySelector("#whatif-result").textContent) && /connections evaluated/.test(document.querySelector("#whatif-status").textContent)`)
	s.noneBad()
}

// The palette: a command, a time in words, and things on the network.
func TestPalette(t *testing.T) {
	s := open(t, "/", watchPage)
	s.waitFor("the page", `!!document.querySelector(".sidebar")`)
	s.run(chromedp.KeyEvent("k", chromedp.KeyModifiers(input.ModifierCtrl)))
	s.waitFor("the palette", `document.querySelector("#palette").open`)
	s.fill(`#palette-q`, "go to devices")
	s.waitFor("the command", `document.querySelector('#palette-list [aria-selected="true"]')?.textContent.startsWith("Go to Devices")`)
	s.run(chromedp.KeyEvent(kb.Enter))
	s.waitFor("devices", `location.hash.startsWith("#/devices") && !document.querySelector("#palette").open`)
	s.run(chromedp.KeyEvent("k", chromedp.KeyModifiers(input.ModifierCtrl)))
	s.fill(`#palette-q`, "yesterday 3pm")
	s.waitFor("a time", `[...document.querySelectorAll("#palette-list li")].some((l) => l.textContent === "Go to a time")`)
	s.run(chromedp.KeyEvent(kb.Enter))
	s.waitFor("that window", `/from=\d+/.test(location.hash) && /to=\d+/.test(location.hash)`)
	s.run(chromedp.KeyEvent("k", chromedp.KeyModifiers(input.ModifierCtrl)))
	s.fill(`#palette-q`, "alice")
	s.waitFor("on the network", `[...document.querySelectorAll("#palette-list li")].some((l) => l.textContent === "On your network")`)
	s.noneBad()
}

// The header's search: a device by name opens its details.
func TestSearch(t *testing.T) {
	s := open(t, "/devices?"+window(), watchPage)
	s.settle()
	s.run(chromedp.KeyEvent("f"))
	s.waitFor("the search box", `document.activeElement?.id === "search"`)
	// The driver sends a key's character apart from its keydown, so the "f"
	// can land in the box; a browser's own key press doesn't.
	s.fill(`#search`, "")
	s.run(chromedp.SendKeys(`#search`, "alice", chromedp.ByQuery))
	s.waitFor("a result", `document.querySelectorAll("#search-results li[data-i]").length > 0`)
	s.run(chromedp.SendKeys(`#search`, kb.Enter, chromedp.ByQuery))
	s.waitFor("its details", `location.hash.includes("open=") && !!document.querySelector("#panel h2")`)
	s.noneBad()
}

// Privacy mode: nothing real on any page, and everything still works.
func TestPrivacyMode(t *testing.T) {
	s := open(t, "/", `localStorage.setItem("netgraph.privacy", "1");`+watchPage)
	s.waitFor("the chip", `!!document.querySelector("#privacy-off")`)
	var real []string
	s.run(chromedp.Evaluate(realIdentifiers, &real, awaitPromise))
	for _, view := range []string{"/devices?" + window(), "/activity?" + window(), "/map?" + window()} {
		s.run(chromedp.Evaluate(`location.hash = "#`+view+`"`, nil))
		s.waitFor(view, `!!document.querySelector("main h1") && (document.querySelectorAll("tbody tr[data-i]").length > 0 || Number(document.querySelector("#diagram canvas")?.dataset.nodes) > 0)`)
		s.settle()
		var text string
		s.eval(`document.querySelector("main").innerText + [...document.querySelectorAll(".map-list button")].map((b) => b.textContent).join(" ")`, &text)
		for _, r := range real {
			if strings.Contains(text, r) {
				t.Errorf("%s shows %q", view, r)
			}
		}
	}
	// Filtering on a stand-in still finds the real thing.
	s.run(chromedp.Evaluate(`location.hash = "#/devices?`+window()+`"`, nil))
	s.waitFor("devices", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 1`)
	s.clickNow(`#t-devices tbody tr[data-i] button[data-term^="device:"]`)
	s.clickNow(`.term-menu button`)
	s.waitFor("one device, through its stand-in", `document.querySelectorAll("#t-devices tbody tr[data-i]").length === 1`)
	s.noneBad()
}

// realIdentifiers asks the API directly for what privacy mode must not show.
const realIdentifiers = `(async () => {
	const t = await fetch("/api/v1/devices?from=" + (Date.now() - 7200000) + "&to=" + (Date.now() + 60000));
	const d = await t.json();
	const out = new Set(["alice-iphone", "www.example.com", "quic.example.org", "BRN001BA9", "desktop-1"]);
	for (const x of d) { out.add(x.mac); out.add(x.label); for (const ip of x.ips || []) out.add(ip); for (const h of x.hostnames || []) out.add(h); }
	return [...out].filter((x) => x && x.length > 3);
})()`
