//go:build browser

package browser

import (
	"testing"

	"github.com/chromedp/chromedp"
)

const homeDrawn = `!!document.querySelector("#home-body .home-status")`

// Home: how things are, what's new since the last visit (and marking it
// seen), who is here, and a device opened from it.
func TestHome(t *testing.T) {
	s := open(t, "/", watchPage)
	s.waitFor("Home", homeDrawn)
	s.waitFor("who is here", `document.querySelectorAll("#home-body .device-chip").length > 0`)
	s.waitFor("findings", `!!document.querySelector("#home-body .finds li, #home-body .since p.muted")`)
	s.clickNow(`#home-body .device-chip`)
	s.waitFor("its details", `location.hash.includes("open=device") && !!document.querySelector("#panel h2")`)
	// A second visit within half an hour is the same visit.
	s.run(chromedp.Reload())
	s.waitFor("Home again", homeDrawn)
	var visit string
	s.eval(`localStorage.getItem("netgraph.visit")`, &visit)
	if visit == "" {
		t.Error("no visit kept")
	}
	s.noneBad()
}

// A server with nothing yet says how to connect a sensor, and waits.
func TestFirstRun(t *testing.T) {
	url := startServer(t)
	s := openAt(t, url, "/", watchPage)
	s.waitFor("the welcome", `document.querySelector(".first-run")?.textContent.includes("Welcome to netgraph") && !!document.querySelector(".first-run .waiting")`)
	s.noneBad()
}

// Settings: the theme, what the server holds, the version, saved views, and
// privacy mode turned on from here.
func TestSettings(t *testing.T) {
	s := open(t, "/settings", watchPage)
	s.waitFor("settings", `!!document.querySelector("#settings-body") && document.querySelector("#settings-version").textContent.startsWith("netgraph")`)
	s.waitFor("what the server holds", `document.querySelector("#settings-body").textContent.includes("Oldest data")`)
	s.clickNow(`[data-theme-set="dark"]`)
	s.waitFor("dark", `document.documentElement.dataset.theme === "dark"`)
	s.clickNow(`[data-theme-set=""]`)
	s.clickNow(`[data-privacy-toggle]`)
	s.waitFor("privacy mode, from Home", `!!document.querySelector("#privacy-off") && location.hash === "#/"`)
	s.clickNow(`#privacy-off`)
	s.waitFor("off again", `!document.querySelector("#privacy-off") && !!document.querySelector(".sidebar")`)
	s.noneBad()
}

// The service worker keeps the app's own files, and nothing from the API.
func TestServiceWorkerKeepsTheShell(t *testing.T) {
	s := open(t, "/", "")
	s.waitFor("Home", homeDrawn)
	s.waitFor("the shell cached", `caches.keys().then((k) => k.length === 1 && caches.open(k[0])).then((c) => c && c.keys()).then((ks) => !!ks && ks.some((r) => /\/assets\/main-.*\.js$/.test(r.url)) && !ks.some((r) => r.url.includes("/api/")))`)
}
