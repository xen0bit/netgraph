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

// The new UI's shell: every area is reachable from the sidebar, links from the
// first UI still lead where they did, Back goes back, and nothing breaks the
// page's CSP.
func TestNextShell(t *testing.T) {
	s := openAt(t, baseURL+"/next", "", watchPage)
	s.waitFor("the sidebar", `document.querySelectorAll(".sidebar a.nav-link").length >= 10`)
	s.waitFor("who it talks as", `!!document.querySelector(".who .badge")`)
	var areas []string
	s.eval(`[...document.querySelectorAll(".sidebar a.nav-link")].map((a) => a.dataset.area)`, &areas)
	for _, a := range areas {
		s.clickNow(`.sidebar a.nav-link[data-area="` + a + `"]`)
		s.waitFor(a+" open", `location.hash.startsWith("#/`+a+`") && document.querySelector(".sidebar a.nav-link[data-area=\"`+a+`\"]").getAttribute("aria-current") === "page" && !!document.querySelector("main h1")`)
	}
	// Back goes to the area before.
	s.eval(`history.back()`, nil)
	s.waitFor("back", `location.hash.startsWith("#/`+areas[len(areas)-2]+`")`)

	// A view's tabs are a tablist: arrow keys move, and the route follows.
	s.run(chromedp.Evaluate(`location.hash = "#/fleet"`, nil))
	s.waitFor("fleet's tabs", `document.querySelector("[role=tab][aria-selected=true]")?.dataset.tab === "_"`)
	s.run(chromedp.Focus(`[role=tab][aria-selected=true]`, chromedp.ByQuery), chromedp.KeyEvent(kb.ArrowRight))
	s.waitFor("the next tab", `location.hash === "#/fleet/edges" && document.activeElement?.dataset.tab === "edges"`)

	// A first-UI link is rewritten to where it lives now, keeping its window.
	s.run(chromedp.Evaluate(`location.hash = "#tab=pulse&from=1000&to=2000"`, nil))
	s.waitFor("the old link", `location.hash === "#/activity/live?from=1000&to=2000"`)
	// A view not yet built here links to the same one in the first UI.
	var classic string
	s.waitFor("the way to the first UI", `!!document.querySelector(".empty a.btn")`)
	s.eval(`document.querySelector(".empty a.btn").getAttribute("href")`, &classic)
	if !strings.HasPrefix(classic, "../#") || !strings.Contains(classic, "tab=pulse") || !strings.Contains(classic, "from=1000") {
		t.Errorf("the link to the first UI: %q", classic)
	}

	// Theme: system, light, dark, and back; kept across a reload.
	s.clickNow(`#theme`)
	s.waitFor("light", `document.documentElement.dataset.theme === "light"`)
	s.clickNow(`#theme`)
	s.waitFor("dark", `document.documentElement.dataset.theme === "dark" && getComputedStyle(document.body).colorScheme === "dark"`)
	s.run(chromedp.Reload())
	s.waitFor("dark after a reload", `document.documentElement.dataset.theme === "dark" && !!document.querySelector(".sidebar")`)
	s.clickNow(`#theme`)
	s.waitFor("the system's", `!("theme" in document.documentElement.dataset)`)

	// The sidebar folds to a rail, and stays folded.
	s.clickNow(`.sidebar-foot button`)
	s.waitFor("the rail", `document.querySelector(".app").classList.contains("nav-rail") && document.querySelector(".sidebar").getBoundingClientRect().width < 80`)
	s.run(chromedp.Reload())
	s.waitFor("still a rail", `document.querySelector(".app")?.classList.contains("nav-rail")`)
	s.clickNow(`.sidebar-foot button`)

	s.waitFor("the status line", `document.querySelector("#status").textContent.startsWith("updated")`)
	s.noneBad()
}

// The design system's page draws every component, and its dialogs are the
// app's own: no native confirm or prompt.
func TestNextDesignSystem(t *testing.T) {
	s := openAt(t, baseURL+"/next", "/dev/ui", watchPage)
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

// On a phone the sidebar is a bottom bar, and the rest of the areas fold
// under More.
func TestNextOnAPhone(t *testing.T) {
	s := openAt(t, baseURL+"/next", "", watchPage)
	s.run(chromedp.EmulateViewport(390, 844, chromedp.EmulateMobile))
	s.waitFor("the bottom bar", `getComputedStyle(document.querySelector(".bottombar")).display === "flex" && getComputedStyle(document.querySelector(".sidebar")).display === "none"`)
	s.clickNow(`.bottombar button[aria-controls=more-sheet]`)
	s.waitFor("more", `!document.querySelector("#more-sheet").hidden`)
	s.clickNow(`#more-sheet a[data-area=fleet]`)
	s.waitFor("fleet, and More closed", `location.hash.startsWith("#/fleet") && document.querySelector("#more-sheet").hidden`)
	var fits bool
	s.eval(`document.documentElement.scrollWidth <= innerWidth`, &fits)
	if !fits {
		t.Error("the page is wider than the phone")
	}
	s.noneBad()
}

// Signing in: a server that wants a token asks for one before drawing anything a
// role decides; the token is traded for a session and not kept; the role then
// decides what's shown.
func TestNextSignIn(t *testing.T) {
	dir := t.TempDir()
	read, admin := filepath.Join(dir, "read"), filepath.Join(dir, "admin")
	if err := os.WriteFile(read, []byte(readToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(admin, []byte("the-admin-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := startServer(t, "-read-token-file", read, "-admin-token-file", admin)
	s := openAt(t, url+"/next", "/fleet", watchPage+`localStorage.removeItem("netgraph.token");`)
	s.waitFor("the sign-in", `document.querySelector("#token-dialog")?.open`)
	var drawn bool
	s.eval(`!!document.querySelector("main h1")`, &drawn)
	if drawn {
		t.Error("a view was drawn before the server said who this is")
	}
	s.run(chromedp.SetValue(`#token-input`, "the-admin-token", chromedp.ByQuery), chromedp.Click(`#token-dialog button[value=ok]`, chromedp.ByQuery))
	s.waitFor("signed in as an admin", `document.querySelector(".who .badge")?.textContent === "admin" && !!document.querySelector("main h1")`)
	s.waitFor("the token traded and not kept", `localStorage.getItem("netgraph.token") === null && document.cookie === ""`)
	s.run(chromedp.Reload())
	s.waitFor("still signed in, by the session", `document.querySelector(".who .badge")?.textContent === "admin" && !document.querySelector("#token-dialog").open`)
	s.clickNow(`[data-sign-out]`)
	s.waitFor("signed out", `document.querySelector("#token-dialog")?.open`)
	s.noneBad()
}
