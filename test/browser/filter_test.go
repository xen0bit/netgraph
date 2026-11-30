//go:build browser

package browser

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
)

// The page reads the filter box as the TUI and the server do: the cases in
// internal/model/testdata/filtertext.json hold both parsers to the same API
// parameters. If this fails, a filter typed here shows different traffic from
// the same filter typed in the TUI.
func TestFilterTextMatchesTheServer(t *testing.T) {
	b, err := os.ReadFile("../../internal/model/testdata/filtertext.json")
	if err != nil {
		t.Fatal(err)
	}
	s := open(t, "tab=home", "")
	var got []map[string]string
	s.run(chromedp.Evaluate(`import("/js/filters.js").then((m) => (`+string(b)+`).map((c) => m.filterParams(c.text)))`, &got, awaitPromise))
	var cases []struct {
		Text   string            `json:"text"`
		Params map[string]string `json:"params"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for i, c := range cases {
		if len(got[i]) != len(c.Params) {
			t.Errorf("%q = %v, want %v", c.Text, got[i], c.Params)
			continue
		}
		for k, v := range c.Params {
			if got[i][k] != v {
				t.Errorf("%q: %s = %q, want %q", c.Text, k, got[i][k], v)
			}
		}
	}
}

// Every node on the map can filter the window, or say why it can't; a cell in
// a table can filter by its value, or leave it out.
func TestFilterToAnythingOnTheMap(t *testing.T) {
	s := open(t, window(), "")
	s.waitFor("the map", nodesDrawn)
	s.settle()
	x, y := s.point(nodePoint(`n.data.kind === "device"`))
	s.run(chromedp.MouseClickXY(x, y, chromedp.ButtonType(input.Right)))
	s.waitFor("the menu", `!!document.querySelector("#map-menu button")`)
	var labels string
	s.eval(`[...document.querySelectorAll("#map-menu button")].map((b) => b.textContent).join("|")`, &labels)
	if !strings.Contains(labels, "Leave this device out") {
		t.Errorf("menu %q can't leave the device out", labels)
	}
	s.eval(`[...document.querySelectorAll("#map-menu button")].find((b) => b.textContent === "Leave this device out").click()`, nil)
	s.waitFor("the filter leaving it out", `/^-device:\S+$/.test(document.querySelector("#filter").value)`)

	// What each kind of node filters by.
	var terms map[string]string
	s.run(chromedp.Evaluate(`import("/js/filters.js").then((m) => Object.fromEntries(["process:device:aa:bb:cc:00:00:01/curl", "fingerprint:ja4:t13d_x",
		"fingerprint:dhcp:1,3,6", "other:clients:device:aa:bb:cc:00:00:01", "other:ip:10.0.0.9", "sensor:router", "site:example.com"].map((id) => [id, m.filterTerm(id)])))`, &terms, awaitPromise))
	for id, want := range map[string]string{
		"process:device:aa:bb:cc:00:00:01/curl":  "process:device:aa:bb:cc:00:00:01/curl",
		"fingerprint:ja4:t13d_x":                 "ja4:t13d_x",
		"fingerprint:dhcp:1,3,6":                 "",
		"other:clients:device:aa:bb:cc:00:00:01": "device:aa:bb:cc:00:00:01 dir:in",
		"other:ip:10.0.0.9":                      "ip:10.0.0.9 dir:out",
		"sensor:router":                          "sensor:router",
		"site:example.com":                       "domain:*example.com",
	} {
		if terms[id] != want {
			t.Errorf("%s filters by %q, want %q", id, terms[id], want)
		}
	}

	s = open(t, window()+"&tab=flows", "")
	s.waitFor("a cell's filter", `!!document.querySelector('#t-flows button[data-term^="app:"]')`)
	s.eval(`document.querySelector('#t-flows button[data-term^="app:"]').click()`, nil)
	s.waitFor("its menu", `[...document.querySelectorAll("#map-menu button")].some((b) => b.textContent.startsWith("Leave app:"))`)
	s.eval(`[...document.querySelectorAll("#map-menu button")].find((b) => b.textContent.startsWith("Add app:")).click()`, nil)
	s.waitFor("it in the filter", `/(^| )app:\S+$/.test(document.querySelector("#filter").value)`)
}
