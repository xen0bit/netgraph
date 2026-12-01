//go:build browser

package browser

import (
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// The windowed areas: the window, the filter and a table's sort are all in
// the link; a view keeps them when another is chosen; a row opens its details
// beside the table, and Escape closes them.
func TestWorkspace(t *testing.T) {
	s := open(t, "/activity?"+window(), watchPage)
	s.waitFor("connections", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	s.waitFor("the summary", `/\d+ devices/.test(document.querySelector("#summary").textContent)`)
	s.settle()

	// Sorting: largest first, then the other way, then the table's own order.
	s.clickNow(`#t-flows thead button.sort[data-col="8"]`)
	s.waitFor("sorted by bytes sent", `location.hash.includes("sort=flows.8.desc") && document.querySelector("#t-flows th[aria-sort]")?.getAttribute("aria-sort") === "descending"`)
	s.clickNow(`#t-flows thead button.sort[data-col="8"]`)
	s.waitFor("ascending", `location.hash.includes("sort=flows.8.asc")`)
	s.clickNow(`#t-flows thead button.sort[data-col="8"]`)
	s.waitFor("unsorted", `!location.hash.includes("sort=")`)

	// The filter: suggestions as you type, then the term as a chip.
	s.run(chromedp.Focus(`#filter`, chromedp.ByQuery), chromedp.SendKeys(`#filter`, "di", chromedp.ByQuery))
	s.waitFor("a suggestion", `[...document.querySelectorAll("#filter-suggest li")].some((li) => li.textContent.startsWith("dir:"))`)
	s.run(chromedp.SendKeys(`#filter`, kb.ArrowDown+kb.Enter, chromedp.ByQuery))
	s.waitFor("its values", `document.querySelector("#filter").value === "dir:" && [...document.querySelectorAll("#filter-suggest li")].some((l) => l.textContent.startsWith("dir:out"))`)
	s.run(chromedp.SendKeys(`#filter`, kb.ArrowDown+kb.Enter, chromedp.ByQuery))
	s.waitFor("filtered", `location.hash.includes("q=dir%3Aout") && document.querySelectorAll("#filter-chips .chip").length === 1`)
	s.waitFor("only outbound rows", `(() => { const rows = [...document.querySelectorAll("#t-flows tbody tr[data-i]")]; return rows.length > 0 && rows.every((r) => r.children[1].textContent.trim() === "out"); })()`)
	if len(s.seen("dir=out")) == 0 {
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

// The window: presets, Live and a fixed window, half a window back, and a
// column turned off that stays off.
func TestWindow(t *testing.T) {
	s := open(t, "/devices", watchPage)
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
	s.run(chromedp.KeyEvent("l"))
	s.waitFor("Live again, by its key", `!location.hash.includes("to=") && document.querySelector("#live").getAttribute("aria-pressed") === "true"`)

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

// A device search fills a MAC in and shows the name.
func TestFilterSuggestsDevices(t *testing.T) {
	s := open(t, "/devices?"+window(), watchPage)
	s.settle()
	s.run(chromedp.Focus(`#filter`, chromedp.ByQuery), chromedp.SendKeys(`#filter`, "device:alice", chromedp.ByQuery))
	s.waitFor("the device", `[...document.querySelectorAll("#filter-suggest li")].some((l) => l.textContent.includes("alice-iphone"))`)
	s.run(chromedp.SendKeys(`#filter`, kb.ArrowDown+kb.Enter, chromedp.ByQuery))
	s.waitFor("its MAC in the link, its name on the chip", `/q=device%3A[0-9a-f]{2}%3A/.test(location.hash) && document.querySelector("#filter-chips .chip span").textContent === "alice-iphone"`)
	s.waitFor("only it", `document.querySelectorAll("#t-devices tbody tr[data-i]").length === 1`)
}

// Saved views keep where you are, the filter and the window's length.
func TestSavedViews(t *testing.T) {
	s := open(t, "/activity/dns?"+window()+"&q=port%3A53", watchPage)
	s.waitFor("the dns view", `!!document.querySelector("#t-dns")`)
	s.clickNow(`#view-save`)
	s.waitFor("the prompt", `document.querySelector("#input-dialog").open`)
	s.run(chromedp.SetValue(`#input-dialog-value`, "lookups", chromedp.ByQuery), chromedp.Click(`#input-dialog-ok`, chromedp.ByQuery))
	s.waitFor("saved", `JSON.parse(localStorage.getItem("netgraph.views") || "[]").some((v) => v.name === "lookups")`)
	s.run(chromedp.Evaluate(`location.hash = "#/map"`, nil))
	s.waitFor("the map", `location.hash.startsWith("#/map")`)
	s.run(chromedp.SetValue(`#view-select`, "0", chromedp.ByQuery))
	s.eval(`document.querySelector("#view-select").dispatchEvent(new Event("change", {bubbles: true}))`, nil)
	s.waitFor("back on it", `location.hash.startsWith("#/activity/dns") && location.hash.includes("q=port%3A53")`)
}

// Text from the network is text: a filter that looks like markup is shown
// as written, never run.
func TestTextStaysText(t *testing.T) {
	s := open(t, "/activity/dns?"+window()+"&q="+"%3Cimg%20src%3Dx%20onerror%3Dwindow.__pwned%3D1%3E", watchPage)
	s.waitFor("the chip, as text", `document.querySelector("#filter-chips .chip span")?.textContent.includes("<img")`)
	var pwned bool
	s.eval(`!!window.__pwned || !!document.querySelector("#filter-chips img, main img")`, &pwned)
	if pwned {
		t.Error("markup from the link ran")
	}
	s.noneBad()
}
