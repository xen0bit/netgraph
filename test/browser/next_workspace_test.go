//go:build browser

package browser

import (
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// The new UI's windowed areas: the window, the filter and a table's sort are
// all in the link; a view keeps them when another is chosen; a row opens its
// details beside the table, and Escape closes them.
func TestNextWorkspace(t *testing.T) {
	s := openAt(t, baseURL+"/next", "/activity?"+window(), watchPage)
	s.waitFor("connections", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	s.waitFor("the summary", `/\d+ devices/.test(document.querySelector("#summary").textContent)`)
	s.waitFor("the status", `document.querySelector("#status").textContent.startsWith("updated")`)

	// Sorting: largest first, then the other way, then the table's own order.
	s.clickNow(`#t-flows thead button.sort[data-col="8"]`)
	s.waitFor("sorted by bytes sent", `location.hash.includes("sort=flows.8.desc") && document.querySelector("#t-flows th[aria-sort]")?.getAttribute("aria-sort") === "descending"`)
	var sent []string
	s.eval(`[...document.querySelectorAll("#t-flows tbody tr[data-i]")].map((r) => r.children[8].textContent)`, &sent)
	if len(sent) < 2 {
		t.Fatalf("rows: %v", sent)
	}
	s.clickNow(`#t-flows thead button.sort[data-col="8"]`)
	s.waitFor("ascending", `location.hash.includes("sort=flows.8.asc")`)
	s.clickNow(`#t-flows thead button.sort[data-col="8"]`)
	s.waitFor("unsorted", `!location.hash.includes("sort=")`)

	// The filter: suggestions as you type, then the term as a chip.
	s.run(chromedp.Focus(`#filter`, chromedp.ByQuery), chromedp.SendKeys(`#filter`, "di", chromedp.ByQuery))
	s.waitFor("a suggestion", `[...document.querySelectorAll("#filter-suggest li")].some((li) => li.textContent.startsWith("dir:"))`)
	s.eval(`(() => { const i = document.querySelector("#filter"); i.value = ""; i.dispatchEvent(new Event("input", {bubbles: true})); return true; })()`, nil)
	s.run(chromedp.SendKeys(`#filter`, "dir:out", chromedp.ByQuery), chromedp.KeyEvent(kb.Enter))
	s.waitFor("filtered", `location.hash.includes("q=dir%3Aout") && document.querySelectorAll("#filter-chips .chip").length === 1`)
	s.waitFor("only outbound rows", `(() => { const rows = [...document.querySelectorAll("#t-flows tbody tr[data-i]")]; return rows.length > 0 && rows.every((r) => r.children[1].textContent.trim() === "out"); })()`)
	var asked bool
	s.eval(`performance.getEntriesByType("resource").some((e) => e.name.includes("/api/v1/flows?") && e.name.includes("dir=out"))`, &asked)
	if !asked {
		t.Error("the filter didn't reach the server as dir=out")
	}

	// Another view keeps the window and the filter.
	s.clickNow(`#v-activity-tab-destinations`)
	s.waitFor("destinations", `location.hash.startsWith("#/activity/destinations") && location.hash.includes("q=dir%3Aout") && location.hash.includes("from=")`)
	s.waitFor("its table", `!!document.querySelector("#t-destinations tbody")`)
	s.clickNow(`#filter-chips .chip button`)
	s.waitFor("no filter", `!location.hash.includes("q=") && !document.querySelector("#filter-chips")`)

	// A cell's term: only this, from the cell's menu.
	s.clickNow(`#v-activity-tab-_`)
	s.waitFor("connections again", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	s.clickNow(`#t-flows tbody tr[data-i] button[data-term^="dir:"]`)
	s.clickNow(`.term-menu button`)
	s.waitFor("the term in the filter", `/q=dir%3A/.test(location.hash)`)
	s.clickNow(`#filter-chips .chip button`)
	s.waitFor("no filter", `!location.hash.includes("q=")`)

	// A row opens its details beside the table; Escape closes them.
	s.clickNow(`#t-flows tbody tr[data-i]`)
	s.waitFor("details", `location.hash.includes("open=") && !!document.querySelector("#panel h2") && document.querySelector("#panel-body").textContent.length > 0`)
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("closed", `!document.querySelector("#panel") && !location.hash.includes("open=")`)
	s.noneBad()
}

// The window: presets, Live and a fixed window, and half a window back; each a
// change of the link (in place: Back leaves the view, not the window) that
// every view follows.
func TestNextWindow(t *testing.T) {
	s := openAt(t, baseURL+"/next", "/devices", watchPage)
	s.waitFor("devices", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 0`)
	s.waitFor("Live, an hour", `document.querySelector("#live").getAttribute("aria-pressed") === "true" && document.querySelector('.presets button[data-span="1h"]').getAttribute("aria-pressed") === "true"`)
	s.clickNow(`.presets button[data-span="6h"]`)
	s.waitFor("six hours, still Live", `location.hash.includes("span=21600000") && !location.hash.includes("to=")`)
	s.clickNow(`#live`)
	s.waitFor("a fixed window", `/from=\d+/.test(location.hash) && /to=\d+/.test(location.hash) && !!document.querySelector("#refresh")`)
	var to1 string
	s.eval(`new URLSearchParams(location.hash.split("?")[1]).get("to")`, &to1)
	s.clickNow(`#back`)
	s.waitFor("half a window back", `new URLSearchParams(location.hash.split("?")[1]).get("to") === String(`+to1+` - 10800000)`)
	s.clickNow(`#live`)
	s.waitFor("Live again", `!location.hash.includes("to=") && document.querySelector("#live").getAttribute("aria-pressed") === "true"`)

	// The column picker: a column turned off stays off, in this browser.
	s.run(chromedp.Click(`#tt-devices .columns summary`, chromedp.ByQuery))
	s.clickNow(`#tt-devices .columns input[data-col="2"]`)
	s.waitFor("no Vendor column", `![...document.querySelectorAll("#t-devices thead th")].some((th) => th.textContent.startsWith("Vendor"))`)
	s.run(chromedp.Reload())
	s.waitFor("still none", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 0 && ![...document.querySelectorAll("#t-devices thead th")].some((th) => th.textContent.startsWith("Vendor"))`)
	var kept string
	s.eval(`localStorage.getItem("netgraph.cols.devices")`, &kept)
	if !strings.Contains(kept, "2") {
		t.Errorf("columns kept: %q", kept)
	}
	s.noneBad()
}

// Text from the network is text: a hostname that looks like markup is shown
// as written, never run.
func TestNextShowsTextAsText(t *testing.T) {
	s := openAt(t, baseURL+"/next", "/activity/dns?"+window()+"&q="+"<img src=x onerror=window.__pwned=1>", watchPage)
	s.waitFor("the chip, as text", `document.querySelector("#filter-chips .chip span")?.textContent.includes("<img")`)
	var pwned bool
	s.eval(`!!window.__pwned || !!document.querySelector("#filter-chips img, main img")`, &pwned)
	if pwned {
		t.Error("markup from the link ran")
	}
	s.noneBad()
}
