//go:build browser

package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// Every area is reachable from the sidebar and draws without breaking the
// page's CSP; Back goes back; a view's tabs are a tablist; links from the
// first UI still lead where they did; the theme and a folded sidebar are kept.
func TestShell(t *testing.T) {
	s := open(t, "/?"+window(), watchPage)
	s.waitFor("the sidebar", `document.querySelectorAll(".sidebar a.nav-link").length >= 9`)
	s.waitFor("who it talks as", `!!document.querySelector(".who .badge")`)
	var areas []string
	s.eval(`[...document.querySelectorAll(".sidebar a.nav-link")].map((a) => a.dataset.area)`, &areas)
	for _, a := range areas {
		s.clickNow(`.sidebar a.nav-link[data-area="` + a + `"]`)
		s.waitFor(a+" open", `location.hash.startsWith("#/`+a+`") && document.querySelector(".sidebar a.nav-link[data-area=\"`+a+`\"]").getAttribute("aria-current") === "page" && !!document.querySelector("main h1")`)
		// The window carries from area to area.
		if a != "home" && a != "settings" && a != "fleet" {
			s.waitFor(a+" keeps the window", `location.hash.includes("from=")`)
		}
	}
	s.eval(`history.back()`, nil)
	s.waitFor("back", `location.hash.startsWith("#/`+areas[len(areas)-2]+`")`)

	s.run(chromedp.Evaluate(`location.hash = "#/fleet"`, nil))
	s.waitFor("fleet's tabs", `document.querySelector("[role=tab][aria-selected=true]")?.dataset.tab === "_"`)
	s.run(chromedp.Focus(`[role=tab][aria-selected=true]`, chromedp.ByQuery), chromedp.KeyEvent(kb.ArrowRight))
	s.waitFor("the next tab", `location.hash.startsWith("#/fleet/edges") && document.activeElement?.dataset.tab === "edges"`)

	// A first-UI link is rewritten to where it lives now, keeping its window.
	s.run(chromedp.Evaluate(`location.hash = "#tab=flows&from=1000&to=2000&q=port:443"`, nil))
	s.waitFor("the old link", `location.hash === "#/activity?from=1000&to=2000&q=port%3A443"`)
	s.run(chromedp.Evaluate(`location.hash = "#tab=sensors"`, nil))
	s.waitFor("an old fleet link", `location.hash === "#/fleet/sensors"`)

	// Theme: system, light, dark, and back; kept across a reload.
	s.run(chromedp.Evaluate(`location.hash = "#/settings"`, nil))
	s.clickNow(`#theme`)
	s.waitFor("light", `document.documentElement.dataset.theme === "light"`)
	s.clickNow(`#theme`)
	s.waitFor("dark", `document.documentElement.dataset.theme === "dark" && getComputedStyle(document.body).colorScheme === "dark"`)
	s.run(chromedp.Reload())
	s.waitFor("dark after a reload", `document.documentElement.dataset.theme === "dark" && !!document.querySelector(".sidebar")`)
	s.clickNow(`[data-theme-set=""]`)
	s.waitFor("the system's", `!("theme" in document.documentElement.dataset)`)

	// The sidebar folds to a rail, and stays folded.
	s.clickNow(`.sidebar-foot button`)
	s.waitFor("the rail", `document.querySelector(".app").classList.contains("nav-rail") && document.querySelector(".sidebar").getBoundingClientRect().width < 80`)
	s.run(chromedp.Reload())
	s.waitFor("still a rail", `document.querySelector(".app")?.classList.contains("nav-rail")`)
	s.clickNow(`.sidebar-foot button`)
	s.noneBad()
}

// The design system's page draws every component, and its dialogs are the
// app's own: no native confirm or prompt.
func TestDesignSystem(t *testing.T) {
	s := open(t, "/dev/ui", watchPage)
	s.waitFor("the components", `document.querySelectorAll("#view-kitchen .card").length >= 8`)
	s.clickNow(`#view-kitchen .card:nth-child(4) button`)
	s.waitFor("a confirmation", `document.querySelector("#input-dialog").open && document.querySelector("#input-dialog-title").textContent === "Forget laptop?"`)
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("closed, as a no", `!document.querySelector("#input-dialog").open && document.querySelector("#view-kitchen .card:nth-child(4) .muted").textContent === "kept"`)
	s.clickNow(`#view-kitchen .card:nth-child(4) button:nth-child(2)`)
	s.waitFor("a prompt", `document.querySelector("#input-dialog").open && document.querySelector("#input-dialog-value").value === "laptop"`)
	s.run(chromedp.SetValue(`#input-dialog-value`, "desk", chromedp.ByQuery), chromedp.Click(`#input-dialog-ok`, chromedp.ByQuery))
	s.waitFor("its answer", `document.querySelector("#view-kitchen .card:nth-child(4) .muted").textContent === "desk"`)
	if n := s.dialogs.Load(); n != 0 {
		t.Errorf("%d native dialogs", n)
	}
	s.noneBad()
}

// On a phone the sidebar is a bottom bar with More, the window's details fold
// away, the map keeps most of the screen, and nothing is wider than it.
func TestOnAPhone(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.run(chromedp.EmulateViewport(390, 844, chromedp.EmulateMobile))
	s.waitFor("the bottom bar", `getComputedStyle(document.querySelector(".bottombar")).display === "flex" && getComputedStyle(document.querySelector(".sidebar")).display === "none"`)
	s.waitFor("the map", nodesDrawn)
	var share float64
	s.eval(`document.querySelector(".map-wrap").getBoundingClientRect().height / innerHeight`, &share)
	if share < 0.4 {
		t.Errorf("the map has %.0f%% of a phone's height", share*100)
	}
	s.clickNow(`.bottombar button[aria-controls=more-sheet]`)
	s.waitFor("more", `!document.querySelector("#more-sheet").hidden`)
	s.clickNow(`#more-sheet a[data-area=fleet]`)
	s.waitFor("fleet, and More closed", `location.hash.startsWith("#/fleet") && document.querySelector("#more-sheet").hidden`)
	for _, view := range []string{"/fleet", "/activity?" + window(), "/devices?" + window(), "/settings"} {
		s.run(chromedp.Evaluate(`location.hash = "#`+view+`"`, nil))
		s.waitFor(view, `!!document.querySelector("main h1")`)
		var fits bool
		s.eval(`document.documentElement.scrollWidth <= innerWidth + 1`, &fits)
		if !fits {
			t.Errorf("%s is wider than the phone", view)
		}
	}
	s.noneBad()
}

// The header stays one row on a laptop's screen, and the map gets most of
// what's under it.
func TestLayoutOnALaptop(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.waitFor("the map", nodesDrawn)
	var head, wrap float64
	s.eval(`document.querySelector(".topbar").getBoundingClientRect().height`, &head)
	s.eval(`document.querySelector(".map-wrap").getBoundingClientRect().height / innerHeight`, &wrap)
	if head > 60 {
		t.Errorf("the header is %.0fpx tall", head)
	}
	if wrap < 0.35 {
		t.Errorf("the map has %.0f%% of the height", wrap*100)
	}
	s.noneBad()
}

// On a large screen the map fills what the workspace head leaves: its full
// width, and down to the bottom of the window less the notes under it.
func TestLayoutOnALargeScreen(t *testing.T) {
	s := open(t, "/map?"+window(), watchPage)
	s.run(chromedp.EmulateViewport(2560, 1440))
	s.waitFor("the map", nodesDrawn)
	var gapRight, gapBelow, scroll float64
	s.eval(`(() => { const m = document.querySelector("main").getBoundingClientRect(), w = document.querySelector(".map-wrap").getBoundingClientRect(); return m.right - w.right })()`, &gapRight)
	s.eval(`(() => { const m = document.querySelector("main").getBoundingClientRect(), w = document.querySelector(".map-wrap").getBoundingClientRect(); return m.bottom - w.bottom })()`, &gapBelow)
	s.eval(`(() => { const m = document.querySelector("main"); return m.scrollHeight - m.clientHeight })()`, &scroll)
	if gapRight > 80 {
		t.Errorf("the map stops %.0fpx short of the right edge", gapRight)
	}
	if gapBelow > 200 {
		t.Errorf("the map stops %.0fpx above the bottom", gapBelow)
	}
	if scroll > 1 {
		t.Errorf("the map page scrolls by %.0fpx", scroll)
	}
	s.noneBad()
}

// Signing in: a server that wants a token asks for one before drawing anything
// a role decides; the token is traded for a session and not kept; the role then
// decides what's shown; a viewer gets no controls it can't use.
func TestSignIn(t *testing.T) {
	dir := t.TempDir()
	read, admin := filepath.Join(dir, "read"), filepath.Join(dir, "admin")
	if err := os.WriteFile(read, []byte(readToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(admin, []byte("the-admin-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := startServer(t, "-read-token-file", read, "-admin-token-file", admin)
	s := openAt(t, url, "/fleet", watchPage+`localStorage.removeItem("netgraph.token");`)
	s.waitFor("the sign-in", `document.querySelector("#token-dialog")?.open`)
	var drawn bool
	s.eval(`!!document.querySelector("main h1")`, &drawn)
	if drawn {
		t.Error("a view was drawn before the server said who this is")
	}
	s.run(chromedp.SetValue(`#token-input`, "the-admin-token", chromedp.ByQuery), chromedp.Click(`#token-dialog button[value=ok]`, chromedp.ByQuery))
	s.waitFor("signed in as an admin", `document.querySelector(".who .badge")?.textContent === "admin" && !!document.querySelector("[data-client-add-open]")`)
	s.waitFor("the token traded and not kept", `localStorage.getItem("netgraph.token") === null && document.cookie === ""`)
	s.run(chromedp.Reload())
	s.waitFor("still signed in, by the session", `document.querySelector(".who .badge")?.textContent === "admin" && !document.querySelector("#token-dialog").open`)
	s.clickNow(`[data-sign-out]`)
	s.waitFor("signed out", `document.querySelector("#token-dialog")?.open`)

	// A viewer: no adding machines, no renaming devices.
	v := openAt(t, url, "/fleet", watchPage)
	v.waitFor("a viewer", `document.querySelector(".who .badge")?.textContent === "viewer" && !!document.querySelector("#clients-body")`)
	var shown bool
	v.eval(`!!document.querySelector("[data-client-add-open]")`, &shown)
	if shown {
		t.Error("a viewer is offered adding a machine")
	}
	s.noneBad()
	v.noneBad()
}

// [hidden] means hidden, whatever display a class gives the element.
func TestHiddenIsHidden(t *testing.T) {
	s := open(t, "/", watchPage)
	s.waitFor("the page", `!!document.querySelector(".sidebar")`)
	var bad []string
	s.eval(`[...document.querySelectorAll("[hidden]")].filter((e) => getComputedStyle(e).display !== "none").map((e) => e.outerHTML.slice(0, 80))`, &bad)
	if len(bad) > 0 {
		t.Errorf("shown though hidden: %s", strings.Join(bad, "\n"))
	}
}
