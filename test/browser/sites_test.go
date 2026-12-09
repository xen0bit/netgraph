//go:build browser

package browser

import (
	"testing"
)

// A site is added in Fleet; with two, the window bar switches between them by
// the filter's site: term, and back to every site.
func TestSites(t *testing.T) {
	url := startServer(t)
	s := openAt(t, url, "/fleet/sites", watchPage)
	s.waitFor("the default site", `[...document.querySelectorAll("#t-sites tbody tr[data-i]")].some((r) => r.textContent.includes("default"))`)
	s.clickNow(`[data-site-add]`)
	s.fill(`form[data-site-form] input[name=name]`, "branch")
	s.fill(`form[data-site-form] textarea[name=prefixes]`, "10.20.0.0/16")
	s.submit(`form[data-site-form]`)
	s.waitFor("the new site", `[...document.querySelectorAll("#t-sites tbody tr[data-i]")].some((r) => r.textContent.includes("branch") && r.textContent.includes("10.20.0.0/16"))`)

	// The switcher is in the window bar, and reads the sites when the page opens.
	s.eval(`location.hash = "#/activity"; location.reload()`, nil)
	s.waitFor("the switcher", `document.querySelectorAll("select#site option").length === 3`)
	s.eval(`(() => { const e = document.querySelector("select#site"); e.value = "branch"; e.dispatchEvent(new Event("change", { bubbles: true })); })()`, nil)
	s.waitFor("site:branch in the filter", `new URLSearchParams(location.hash.split("?")[1]).get("q") === "site:branch"`)
	s.eval(`(() => { const e = document.querySelector("select#site"); e.value = ""; e.dispatchEvent(new Event("change", { bubbles: true })); })()`, nil)
	s.waitFor("every site again", `!new URLSearchParams(location.hash.split("?")[1]).get("q")`)
	s.noneBad()
}
