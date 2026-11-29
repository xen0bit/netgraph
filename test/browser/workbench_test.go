//go:build browser

package browser

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func (s *session) ctrlK() {
	s.t.Helper()
	s.run(chromedp.KeyEvent("k", chromedp.KeyModifiers(ctrlModifier)))
	s.waitFor("the palette", `document.querySelector("#palette").open`)
}

// Commands, by fuzzy match, from anywhere, even while typing elsewhere.
func TestPaletteRunsCommands(t *testing.T) {
	s := open(t, window(), "")
	s.waitFor("the map", nodesDrawn)
	s.run(chromedp.Focus(`#filter`, chromedp.ByQuery))
	s.ctrlK()
	s.run(chromedp.SendKeys(`#palette-q`, "pulse", chromedp.ByQuery))
	s.waitFor("the command", `document.querySelector('#palette-list [aria-selected="true"]')?.textContent.includes("Pulse")`)
	s.run(chromedp.SendKeys(`#palette-q`, kb.Enter, chromedp.ByQuery))
	s.waitFor("Pulse", `!document.querySelector("#palette").open && !document.querySelector("#view-pulse").hidden`)
	s.ctrlK()
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("it to close", `!document.querySelector("#palette").open`)
}

// A time typed in the palette moves the window.
func TestPaletteGoesToATime(t *testing.T) {
	s := open(t, window(), "")
	s.waitFor("the map", nodesDrawn)
	s.ctrlK()
	s.run(chromedp.SendKeys(`#palette-q`, "yesterday 3pm", chromedp.ByQuery))
	s.waitFor("the time", `document.querySelector("#palette-list .palette-head")?.textContent === "Go to a time"`)
	s.run(chromedp.SendKeys(`#palette-q`, kb.Enter, chromedp.ByQuery))
	var hour int
	s.waitFor("the window", `!document.querySelector("#palette").open`)
	time.Sleep(100 * time.Millisecond)
	s.eval(`(() => { const p = new URLSearchParams(location.hash.slice(1)); return new Date(Number(p.get("to")) - 1800000).getHours(); })()`, &hour)
	if hour != 15 {
		t.Errorf("the window is centred on hour %d", hour)
	}
	var live string
	s.eval(`document.querySelector("#live").getAttribute("aria-pressed")`, &live)
	if live != "false" {
		t.Error("a moment in the past is following Live")
	}
}

// A device found in the palette opens its passport, and a link holds it.
func TestPaletteFindsADeviceAndItsPassport(t *testing.T) {
	s := open(t, window(), "")
	s.waitFor("the map", nodesDrawn)
	s.ctrlK()
	s.run(chromedp.SendKeys(`#palette-q`, "alice", chromedp.ByQuery))
	s.waitFor("the device", `[...document.querySelectorAll("#palette-list li[data-i]")].some((l) => l.textContent.includes("alice-iphone"))`)
	s.eval(`[...document.querySelectorAll("#palette-list li[data-i]")].find((l) => l.textContent.includes("alice-iphone")).click()`, nil)
	s.waitFor("the passport", `document.querySelector("#passport-body h2")?.textContent === "alice-iphone"`)
	var text string
	s.eval(`document.querySelector("#passport-body").textContent`, &text)
	for _, want := range []string{"This week", "When it's busy", "What it talked to", "www.example.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("the passport lacks %q: %s", want, text)
		}
	}
	var slots int
	s.eval(`document.querySelectorAll("#passport-body .tchart")[1].children.length`, &slots)
	if slots != 14 {
		t.Errorf("the two-week chart has %d slots", slots)
	}
	s.waitFor("the link", `location.hash.includes("tab=passport") && location.hash.includes("device=device")`)
	s.run(chromedp.Reload())
	s.waitFor("the same passport", `document.querySelector("#passport-body h2")?.textContent === "alice-iphone"`)
}

func TestPassportFromDetailsAndBackToTheMap(t *testing.T) {
	dev := firstDevice(t)
	s := open(t, window()+"&tab=devices&open="+dev, "")
	s.waitFor("the link", `!!document.querySelector("#panel a[data-passport]")`)
	s.run(chromedp.Click(`#panel a[data-passport]`, chromedp.ByQuery))
	s.waitFor("the passport", `!!document.querySelector("#passport-body .passport") && document.querySelector("#panel").hidden`)
	s.run(chromedp.Click(`[data-pp-map]`, chromedp.ByQuery))
	s.waitFor("the filtered map", `!document.querySelector("#view-graph").hidden && document.querySelector("#filter").value.startsWith("device:") && !!document.querySelector("#filter-chips .chip")`)
}

// The palette's time reading, directly, against a fixed clock.
func TestParseWhen(t *testing.T) {
	s := open(t, "", "")
	var out []string
	js := `import("/js/palette.js").then(({parseWhen}) => {
		const now = new Date(2026, 9, 28, 16, 30).getTime(); // a Wednesday
		const f = (ms) => { const d = new Date(ms); return d.getMonth()+1 + "/" + d.getDate() + " " + d.getHours() + ":" + d.getMinutes(); };
		return ["yesterday 3pm", "today 09:00", "3pm", "5pm", "2 hours ago", "last 24h", "90m", "monday", "tuesday at 12am", "2026-10-25 14:00", "2026-10-25", "2026-02-30", "hello", "15", "alice-iphone", "25:00", "13pm"].map((q) => {
			const w = parseWhen(q, now);
			return q + "=" + (w ? f(w.to - (w.span === 3600000 ? 1800000 : 0)) + (w.span === 3600000 ? "" : " span " + w.span/3600000 + "h") + (w.live ? " live" : "") : "none");
		});
	})`
	if err := chromedp.Run(s.ctx, chromedp.Evaluate(js, &out, awaitPromise)); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"yesterday 3pm=10/27 15:0", "today 09:00=10/28 9:0", "3pm=10/28 15:0", "5pm=10/27 17:0", "2 hours ago=10/28 14:30",
		"last 24h=10/28 16:30 span 24h live", "90m=10/28 16:30 span 1.5h live", "monday=10/27 0:0 span 24h", "tuesday at 12am=10/27 0:0",
		"2026-10-25 14:00=10/25 14:0", "2026-10-25=10/26 0:0 span 24h", "2026-02-30=none", "hello=none", "15=none", "alice-iphone=none", "25:00=none", "13pm=none",
	}
	if got, exp := strings.Join(out, "\n"), strings.Join(want, "\n"); got != exp {
		t.Errorf("got:\n%s\nwant:\n%s", got, exp)
	}
}

// Chips are the text filter: suggestions fill it, the × empties it, and hostile
// text stays text.
func TestFilterChips(t *testing.T) {
	s := open(t, window()+"&tab=devices", "")
	s.settle()
	s.run(chromedp.SendKeys(`#filter`, "di", chromedp.ByQuery))
	s.waitFor("the key", `document.querySelector("#filter-suggest li")?.textContent.startsWith("dir:")`)
	s.run(chromedp.SendKeys(`#filter`, kb.ArrowDown+kb.Enter, chromedp.ByQuery))
	s.waitFor("its values", `document.querySelector("#filter").value === "dir:" && [...document.querySelectorAll("#filter-suggest li")].some((l) => l.textContent.startsWith("dir:out"))`)
	s.run(chromedp.SendKeys(`#filter`, kb.ArrowDown+kb.Enter, chromedp.ByQuery))
	s.waitFor("the chip", `document.querySelector("#filter-chips .chip span")?.textContent === "dir:out" && location.hash.includes("q=dir%3Aout")`)
	s.settle()
	s.run(chromedp.Click(`#filter-chips .chip button`, chromedp.ByQuery))
	s.waitFor("no chip", `document.querySelector("#filter-chips").hidden && document.querySelector("#filter").value === "" && !location.hash.includes("q=")`)
	h := open(t, window()+"&tab=devices&q=%3Cimg%20src%3Dx%20onerror%3Dwindow.__pwned%3D1%3E", "")
	h.waitFor("the chip", `!!document.querySelector("#filter-chips .chip")`)
	var pwned bool
	h.eval(`!!window.__pwned || !!document.querySelector("#filter-chips img")`, &pwned)
	if pwned {
		t.Error("filter text became markup")
	}
}

// A device search fills a MAC in and shows the name.
func TestFilterSuggestsDevices(t *testing.T) {
	s := open(t, window()+"&tab=devices", "")
	s.settle()
	s.run(chromedp.SendKeys(`#filter`, "device:alice", chromedp.ByQuery))
	s.waitFor("the device", `document.querySelector("#filter-suggest li b")?.textContent === "alice-iphone"`)
	s.run(chromedp.SendKeys(`#filter`, kb.ArrowDown+kb.Enter, chromedp.ByQuery))
	s.waitFor("a chip with its name", `document.querySelector("#filter-chips .chip span")?.textContent === "alice-iphone" && /^device:[0-9a-f:]+/.test(document.querySelector("#filter").value)`)
	s.waitFor("one row", `document.querySelectorAll("#t-devices tbody tr[data-i]").length === 1`)
}

func TestSavedViews(t *testing.T) {
	s := open(t, window()+"&tab=flows&q=app:tls", "")
	s.settle()
	s.run(chromedp.Click(`#view-save`, chromedp.ByQuery))
	s.waitFor("the dialog", `document.querySelector("#input-dialog").open`)
	s.run(chromedp.SendKeys(`#input-dialog-value`, "<b>TLS</b>"+kb.Enter, chromedp.ByQuery))
	s.waitFor("it saved", `document.querySelector("#view-select").options.length === 2`)
	s.run(chromedp.Evaluate(`document.querySelector('.tabs [data-area="devices"]').click()`, nil))
	s.waitFor("Devices", `!document.querySelector("#view-devices").hidden`)
	s.eval(`(() => { const v = document.querySelector("#view-select"); v.value = "0"; v.dispatchEvent(new Event("change")); })()`, nil)
	s.waitFor("the view", `!document.querySelector("#view-flows").hidden && document.querySelector("#filter").value === "app:tls" && document.querySelector("#live").getAttribute("aria-pressed") === "true"`)
	s.run(chromedp.Evaluate(`document.querySelector('.tabs [data-area="settings"]').click()`, nil))
	s.waitFor("it listed", `document.querySelector("#settings-body .saved-list b")?.textContent === "<b>TLS</b>"`)
	s.run(chromedp.Click(`[data-view-delete]`, chromedp.ByQuery))
	s.waitFor("it gone", `document.querySelector("#view-select").options.length === 1`)
}

// The Pulse streams what arrives, pauses, and needs no Live.
func TestPulseStreams(t *testing.T) {
	s := open(t, window()+"&tab=pulse", "")
	s.waitFor("the feed open", `!document.querySelector("#view-pulse").hidden`)
	time.Sleep(500 * time.Millisecond) // the stream connecting
	if out, err := exec.Command(sensor, "run", "-pcap", replay, "-server", baseURL, "-name", "pulse").CombinedOutput(); err != nil {
		t.Fatalf("sensor: %v\n%s", err, out)
	}
	s.waitFor("lines", `document.querySelectorAll("#pulse-list li").length > 0 && document.querySelector("#pulse-empty").hidden`)
	s.waitFor("a named device", `!!document.querySelector("#pulse-list .pulse-who")`)
	s.run(chromedp.Click(`#pulse-list .pulse-who`, chromedp.ByQuery))
	s.waitFor("its details", `!document.querySelector("#panel").hidden`)
	if got := s.seen("token="); len(got) != 0 {
		t.Errorf("a token in a URL: %v", got)
	}
}

// Pause holds lines back, and network text is only ever text.
func TestPulseLines(t *testing.T) {
	s := open(t, "tab=pulse", "")
	var res string
	js := `import("/js/pulse.js").then(({Pulse}) => {
		const ol = document.createElement("ol"); document.body.append(ol);
		const counts = [];
		const p = new Pulse(ol, {onOpen() {}, onCount: (x) => counts.push(x.lines + "/" + x.held.length)});
		const bad = "<img src=x onerror=window.__pwned=1>";
		p.add([{type: "flow", ts: 1000, entity: "device:x", label: bad, detail: bad}]);
		const markup = !!ol.querySelector("img");
		p.setPaused(true);
		p.add([{type: "dhcp", ts: 2000, detail: "held"}]);
		const during = ol.children.length;
		p.setPaused(false);
		const after = ol.children.length, top = ol.firstElementChild.textContent.includes("held");
		const many = Array.from({length: 2000}, (_, i) => ({type: "flow", ts: i, detail: "x" + i}));
		p.add(many);
		return JSON.stringify({markup, during, after, top, capped: ol.children.length, dropped: p.dropped, newest: ol.firstElementChild.textContent.includes("x1999")});
	})`
	if err := chromedp.Run(s.ctx, chromedp.Evaluate(js, &res, awaitPromise)); err != nil {
		t.Fatal(err)
	}
	if res != `{"markup":false,"during":1,"after":2,"top":true,"capped":500,"dropped":1500,"newest":true}` {
		t.Errorf("got %s", res)
	}
}

// bigFlows answers /flows with n rows, as many as a busy window has.
func bigFlows(n int) string {
	return fmt.Sprintf(`const real = window.fetch; window.__sorts = []; window.fetch = async (u, o) => {
		const url = String(u);
		if (!url.includes("/api/v1/flows")) return real(u, o);
		const q = new URL(url, location.href).searchParams;
		window.__sorts.push(q.get("sort") || "");
		const off = Number(q.get("offset") || 0), lim = Number(q.get("limit") || 1000);
		const rows = [];
		for (let i = off; i < Math.min(off + lim, %d); i++) rows.push({key: "k" + i, proto: "tcp", client_ip: "10.0.0.1", client_port: 1000, server_ip: "93.184.216.34", server_port: 443,
			device: "device:aa", device_name: "row-" + i, device_mac: "aa", remote_ip: "93.184.216.34", remote_port: 443, direction: "out", app: "tls", name: i %% 7 ? "" : "a-long-name-" + i + ".example.com",
			first_seen: 1000 + i, last_seen: 2000 + i, state: "opened", bytes_out: i, bytes_in: i});
		return new Response(JSON.stringify(rows), {headers: {"content-type": "application/json"}}); };`, n)
}

// A long table draws what's near the screen, and every row is still reachable.
func TestLongTableDrawsOnlyWhatIsNear(t *testing.T) {
	s := open(t, window()+"&tab=flows", bigFlows(1000))
	s.waitFor("rows", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	s.settle()
	var drawn int
	s.eval(`document.querySelectorAll("#t-flows tbody tr[data-i]").length`, &drawn)
	if drawn == 0 || drawn >= 800 {
		t.Errorf("%d rows drawn of 1000", drawn)
	}
	// The last row, by scrolling there.
	s.eval(`(() => { const v = document.querySelector("#view-flows"); v.scrollTop = v.scrollHeight; return 1; })()`, nil)
	s.waitFor("the last row", `[...document.querySelectorAll("#t-flows tbody tr[data-i]")].some((r) => r.dataset.i === "999")`)
	// Further scrolling swaps a chunk for a blank of the same height.
	s.waitFor("the top to go blank", `!!document.querySelector('#t-flows tbody[data-chunk="0"] tr.chunk-blank')`)
	var kept bool
	s.eval(`(() => { const v = document.querySelector("#view-flows"); return v.scrollTop > 0; })()`, &kept)
	if !kept {
		t.Error("scrolling was lost")
	}
	s.eval(`[...document.querySelectorAll("#t-flows tbody tr[data-i]")].find((r) => r.dataset.i === "999").click()`, nil)
	s.waitFor("the row to open", `!document.querySelector("#panel").hidden`)
}

// Sorting a capped table asks the server, since it holds only the first rows.
func TestCappedTableSortsOnTheServer(t *testing.T) {
	s := open(t, window()+"&tab=flows", bigFlows(5000))
	s.waitFor("rows", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	s.settle()
	s.eval(`[...document.querySelectorAll("#t-flows thead button.sort")].find((b) => b.textContent.startsWith("Sent")).click()`, nil)
	s.waitFor("the server sort", `window.__sorts.at(-1) === "-bytes_out"`)
	s.waitFor("the count", `document.querySelector("#tt-flows .count").textContent.includes("the first 1000") && !document.querySelector("#tt-flows .count").textContent.includes("sorting covers")`)
	s.eval(`document.querySelector("#tt-flows [data-more]").click()`, nil)
	s.waitFor("paging in that order", `window.__sorts.length >= 3 && window.__sorts.at(-1) === "-bytes_out"`)
}

// Columns can be turned off, and stay off.
func TestColumnChoiceSticks(t *testing.T) {
	s := open(t, window()+"&tab=flows", "")
	s.waitFor("rows", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	count := `document.querySelectorAll("#t-flows thead th").length`
	var before, after int
	s.eval(count, &before)
	s.eval(`(() => { const b = [...document.querySelectorAll("#tt-flows .columns input")].find((i) => i.parentElement.textContent.trim() === "App"); b.click(); return 1; })()`, nil)
	s.waitFor("one fewer", fmt.Sprintf(`%s === %d`, count, before-1))
	s.run(chromedp.Reload())
	s.waitFor("rows", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`)
	s.eval(count, &after)
	if after != before-1 {
		t.Errorf("%d columns after a reload, %d before", after, before-1)
	}
	var cells bool
	s.eval(`document.querySelector("#t-flows tbody tr").children.length === document.querySelectorAll("#t-flows thead th").length`, &cells)
	if !cells {
		t.Error("rows and headers disagree")
	}
}

// A device's type shows in the table, can be explained and overruled, and filters.
func TestDeviceTypes(t *testing.T) {
	s := open(t, window()+"&tab=devices", "")
	row := `[...document.querySelectorAll("#t-devices tbody tr")].find((r) => r.textContent.includes("BRN001BA9"))`
	s.waitFor("the printer", row+`?.textContent.includes("Printer")`)
	s.eval(row+`.click()`, nil)
	s.waitFor("details", `!!document.querySelector("#panel form.profile")`)
	var why string
	s.eval(`document.querySelector("#panel .why-box").textContent`, &why)
	if !strings.Contains(why, "_ipp") {
		t.Errorf("the reasons: %q", why)
	}
	s.run(chromedp.SetValue(`#panel form.profile select`, "camera", chromedp.ByQuery))
	s.run(chromedp.SendKeys(`#panel form.profile input[name="owner"]`, "<b>Pat</b>", chromedp.ByQuery))
	s.run(chromedp.Click(`#panel form.profile button[type="submit"]`, chromedp.ByQuery))
	s.waitFor("the new type", row+`?.textContent.includes("Camera") && `+row+`.textContent.includes("you said") && `+row+`.textContent.includes("<b>Pat</b>")`)
	var markup bool
	s.eval(`!!document.querySelector("#t-devices b b, #panel b b")`, &markup)
	if markup {
		t.Error("an owner became markup")
	}
	s.run(chromedp.Reload())
	s.waitFor("it stuck", row+`?.textContent.includes("Camera")`)
	// The filter words reach every view.
	s.run(chromedp.Navigate(baseURL + "/#" + window() + "&tab=devices&q=type:camera"))
	s.waitFor("one camera", `document.querySelectorAll("#t-devices tbody tr[data-i]").length === 1`)
	// Put it back: the tests share a server.
	s.eval(`(async () => { const r = await fetch("/api/v1/devices/" + document.querySelector("#t-devices tbody .mono").textContent + "/profile", {method: "PUT", headers: {"Content-Type": "application/json", Authorization: "Bearer " + localStorage.getItem("netgraph.token")}, body: JSON.stringify({type: "", owner: "", groups: []})}); return r.status; })()`, nil)
	time.Sleep(300 * time.Millisecond)
}

// The map draws a device's type.
func TestMapDrawsTypes(t *testing.T) {
	s := open(t, window()+"&top=-1", "")
	s.waitFor("the map", nodesDrawn)
	s.settle()
	var classes string
	s.eval(`document.querySelector("#diagram").__map.graph.nodes.map((n) => n.attrs?.class || "").filter(Boolean).join(",")`, &classes)
	if !strings.Contains(classes, "phone") {
		t.Errorf("classes: %q", classes)
	}
}

func TestPresenceView(t *testing.T) {
	s := open(t, window()+"&tab=presence", "")
	s.waitFor("presence", `document.querySelectorAll("#presence-body .presence-track span").length > 0`)
	var ok bool
	s.eval(`[...document.querySelectorAll("#presence-body .presence-track span")].every((b) => { const l = parseFloat(b.style.left), w = parseFloat(b.style.width); return l >= 0 && l + w <= 100.01 && w > 0; })`, &ok)
	if !ok {
		t.Error("a bar outside its track")
	}
	s.run(chromedp.Click(`#presence-body [data-open]`, chromedp.ByQuery))
	s.waitFor("details", `!document.querySelector("#panel").hidden`)
}

// A suggestion asks, and an answer clears it. Stubbed: the scenario has no pair.
func TestLinkSuggestionsAsk(t *testing.T) {
	bad := `<img src=x onerror=window.__pwned=1>`
	stub := fmt.Sprintf(`const real = window.fetch; window.__link = null; window.fetch = async (u, o) => {
		if (String(u).includes("/devices/links") && !window.__link) return new Response(JSON.stringify([{device: {id: "device:da", mac: "da:00:00:00:00:01", label: %q, first_seen: 1}, same: {id: "device:aa", mac: "aa:00:00:00:00:01", label: "bob", last_seen: 1}, confidence: "high", reasons: [{signal: "hostname", value: %q}]}]), {headers: {"content-type": "application/json"}});
		if (String(u).includes("/devices/links")) return new Response("[]", {headers: {"content-type": "application/json"}});
		if (String(u).includes("/link") && o?.method === "POST") { window.__link = {url: String(u), body: o.body}; return new Response(null, {status: 204}); }
		return real(u, o); };`, bad, bad)
	s := open(t, "", stub)
	s.waitFor("Home asks", `(document.querySelector("#h-links")?.textContent || "").includes("A device to confirm")`)
	s.run(chromedp.Click(`[data-tab="links"]`, chromedp.ByQuery))
	s.waitFor("the question", `document.querySelector("#links-body h2")?.textContent.includes("Is ")`)
	var pwned bool
	s.eval(`!!window.__pwned || !!document.querySelector("#links-body img")`, &pwned)
	if pwned {
		t.Error("a name became markup")
	}
	s.run(chromedp.Click(`[data-link="same"]`, chromedp.ByQuery))
	s.waitFor("it answered", `window.__link?.body.includes('"decision":"same"') && window.__link.url.includes("da%3A00") && document.querySelector("#links-body h2")?.textContent === "Nothing to ask"`)
}

// The inbox: a finding is counted, explained, and leaves when it's dealt with.
func TestFindingsInbox(t *testing.T) {
	s := open(t, "tab=findings", "")
	s.waitFor("a finding", `!!document.querySelector("#findings-body [data-finding]")`)
	s.waitFor("the count", `!document.querySelector("#findings-count").hidden || document.querySelectorAll("#findings-body .finding.unread").length === 0`)
	s.clickNow(`#findings-body [data-finding]`)
	s.waitFor("the explanation", `!document.querySelector("#panel").hidden && document.querySelector("#panel-body").textContent.includes("Why this fired") && document.querySelector("#panel-body").textContent.includes("What you could do")`)
	id := `document.querySelector("#findings-body [data-finding]").dataset.finding`
	var first string
	s.eval(id, &first)
	s.clickNow(`#panel-body [data-fstatus="resolved"]`)
	s.waitFor("it to leave Open", fmt.Sprintf(`!document.querySelector('#findings-body [data-finding="%s"]')`, first))
	s.clickNow(`[data-findings-status="resolved"]`)
	s.waitFor("it under Resolved", fmt.Sprintf(`!!document.querySelector('#findings-body [data-finding="%s"]')`, first))
	s.clickNow(fmt.Sprintf(`#findings-body [data-finding="%s"]`, first))
	s.waitFor("its panel", `!!document.querySelector('#panel-body [data-fstatus="new"]')`)
	s.clickNow(`#panel-body [data-fstatus="new"]`)
	s.waitFor("it reopened", fmt.Sprintf(`!document.querySelector('#findings-body [data-finding="%s"]')`, first))
}

// Findings off the network are text.
func TestFindingsAreText(t *testing.T) {
	bad := `<img src=x onerror=window.__pwned=1>`
	stub := fmt.Sprintf(`const real = window.fetch; window.fetch = async (u, o) => {
		const url = String(u);
		const f = {id: 7, kind: %[1]q, severity: "high", summary: %[1]q, device: "device:aa", device_name: %[1]q, first_seen: 1, last_seen: 2, occurrences: 1, status: "new", status_at: 2, why: %[1]q, advice: %[1]q, usual: %[1]q, note: %[1]q, evidence: {x: %[1]q}};
		if (url.includes("/findings/7") && !(o && o.method)) return new Response(JSON.stringify(f), {headers: {"content-type": "application/json"}});
		if (url.includes("/findings/7")) return new Response(null, {status: 204});
		if (url.includes("/api/v1/findings")) return new Response(JSON.stringify({findings: [f, {...f, id: 8}], groups: [{device: "device:aa", device_name: %[1]q, from: 1, to: 2, severity: "high", ids: [7, 8]}], counts: {new: 2}, scanned_at: 1}), {headers: {"content-type": "application/json"}});
		return real(u, o); };`, bad)
	s := open(t, "tab=findings", stub)
	s.waitFor("a finding", `!!document.querySelector("#findings-body [data-finding]")`)
	s.run(chromedp.Click(`#findings-body [data-finding]`, chromedp.ByQuery))
	s.waitFor("details", `document.querySelector("#panel-body").textContent.includes("Why this fired")`)
	var pwned bool
	s.eval(`!!window.__pwned || !!document.querySelector("#findings-body img, #panel-body img")`, &pwned)
	if pwned {
		t.Error("a finding became markup")
	}
}

// With no model configured, Ask offers none.
func TestAskOffersNoModelByDefault(t *testing.T) {
	s := open(t, window()+"&tab=devices", "")
	s.settle()
	s.run(chromedp.Click(`#ask-open`, chromedp.ByQuery))
	s.waitFor("the dialog", `document.querySelector("#ask-dialog").open`)
	time.Sleep(300 * time.Millisecond)
	var hidden bool
	s.eval(`document.querySelector("#ask-model").hidden`, &hidden)
	if !hidden {
		t.Error("a model is offered with none configured")
	}
}

// A model off the network needs a yes before anything can be sent, and refusing
// leaves it off.
func TestAModelElsewhereAsksFirst(t *testing.T) {
	stub := `const real = window.fetch; window.__llm = []; window.fetch = async (u, o) => {
		if (String(u).includes("/ask/config")) return new Response(JSON.stringify({llm: {model: "big", host: "api.example.com", local: false}}), {headers: {"content-type": "application/json"}});
		if (String(u).includes("/api/v1/ask")) { window.__llm.push(JSON.parse(o.body).llm); return new Response(JSON.stringify({answer: "<img src=x onerror=window.__pwned=1>", model: "<b>big</b>", claims: [{text: "a claim", evidence: [{kind: "tool", id: "r1", text: "search"}]}]}), {headers: {"content-type": "application/json"}}); }
		return real(u, o); };`
	s := open(t, window()+"&tab=devices", stub)
	s.settle()
	s.run(chromedp.Click(`#ask-open`, chromedp.ByQuery))
	s.waitFor("the option", `!document.querySelector("#ask-model").hidden && !document.querySelector("#ask-llm").checked`)
	// Off by default: a question is answered without it.
	s.run(chromedp.SendKeys(`#ask-q`, "hello"+kb.Enter, chromedp.ByQuery))
	s.waitFor("the question", `window.__llm.length === 1 && window.__llm[0] === false`)
	// The answer renders above the option and moves it: wait for it, and click
	// the element itself rather than where it was.
	s.waitFor("the answer", `!!document.querySelector("#ask-answer .cite")`)
	s.eval(`document.querySelector("#ask-llm").click()`, nil)
	s.waitFor("the warning", `document.querySelector("#input-dialog").open && document.querySelector("#input-dialog-title").textContent.includes("api.example.com")`)
	s.run(chromedp.Click(`#input-dialog button[value="cancel"]`, chromedp.ByQuery))
	s.waitFor("it off again", `!document.querySelector("#ask-llm").checked && document.querySelector("#ask-llm-warn").hidden`)
	s.eval(`document.querySelector("#ask-llm").click()`, nil)
	s.waitFor("the warning", `document.querySelector("#input-dialog").open`)
	s.run(chromedp.Click(`#input-dialog-ok`, chromedp.ByQuery))
	s.waitFor("it on, and saying so", `document.querySelector("#ask-llm").checked && !document.querySelector("#ask-llm-warn").hidden`)
	s.eval(`document.querySelector("#ask-q").value = ""`, nil)
	s.run(chromedp.SendKeys(`#ask-q`, "again"+kb.Enter, chromedp.ByQuery))
	s.waitFor("the model used", `window.__llm.length === 2 && window.__llm[1] === true && document.querySelector("#ask-answer").textContent.includes("Written by the model")`)
	var pwned bool
	s.eval(`!!window.__pwned || !!document.querySelector("#ask-answer img, #ask-answer b b")`, &pwned)
	if pwned {
		t.Error("a model's words became markup")
	}
	// A model's citation is not a moment to jump to.
	s.run(chromedp.Click(`#ask-answer .cite`, chromedp.ByQuery))
	var open bool
	s.eval(`document.querySelector("#ask-dialog").open`, &open)
	if !open {
		t.Error("a tool citation closed the dialog")
	}
}

// The page trades a stored token for a cookie scripts can't read, and stops holding it.
func TestTokenBecomesASession(t *testing.T) {
	s := open(t, window()+"&tab=devices", "")
	s.settle()
	s.waitFor("the token gone", `localStorage.getItem("netgraph.token") === null`)
	var cookies string
	s.eval(`document.cookie`, &cookies)
	if strings.Contains(cookies, "netgraph_session") {
		t.Errorf("scripts can read the session: %q", cookies)
	}
	s.run(chromedp.Reload())
	s.waitFor("rows with no token", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 0`)
	var dialog bool
	s.eval(`document.querySelector("#token-dialog").open`, &dialog)
	if dialog {
		t.Error("it asked for the token again")
	}
	for _, u := range s.seen("/api/v1/") {
		if strings.Contains(u, journeyTokenInURL) {
			t.Errorf("a token in a URL: %s", u)
		}
	}
	s.eval(`document.querySelector('.tabs [data-area="settings"]').click()`, nil)
	s.waitFor("who it is", `document.querySelector("#settings-body").textContent.includes("signed in with a token")`)
	s.run(chromedp.Click(`[data-sign-out]`, chromedp.ByQuery))
	s.waitFor("the question again", `document.querySelector("#token-dialog").open`)
}

const journeyTokenInURL = "token="

// A viewer sees no controls it can't use, and the server refuses it regardless.
func TestViewerGetsAReadOnlyPage(t *testing.T) {
	dir := t.TempDir()
	read, op := filepath.Join(dir, "read"), filepath.Join(dir, "op")
	if err := os.WriteFile(read, []byte(readToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(op, []byte("the-operator-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := startServer(t, "-read-token-file", read, "-operator-token-file", op)
	if out, err := exec.Command(sensor, "run", "-pcap", replay, "-server", url, "-name", "viewer").CombinedOutput(); err != nil {
		t.Fatalf("sensor: %v\n%s", err, out)
	}
	s := openAt(t, url, window()+"&tab=devices", "")
	s.waitFor("a device", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 0`)
	s.waitFor("its role", `document.body.dataset.role === "viewer"`)
	s.run(chromedp.Click(`#t-devices tbody tr[data-i]`, chromedp.ByQuery))
	s.waitFor("details", `!!document.querySelector("#panel form.profile")`)
	var shown bool
	s.eval(`document.querySelector("#panel form.rename").offsetParent !== null || document.querySelector("#panel form.profile").offsetParent !== null`, &shown)
	if shown {
		t.Error("a viewer is offered renaming")
	}
	var status int
	if err := chromedp.Run(s.ctx, chromedp.Evaluate(`fetch("/api/v1/annotations", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ts: 1000, kind: "note", text: "x"})}).then((r) => r.status)`, &status, awaitPromise)); err != nil {
		t.Fatal(err)
	}
	if status != 403 {
		t.Errorf("a viewer's write: %d", status)
	}
}

// realIdentifiers asks the API directly for what privacy mode must not show.
const realIdentifiers = `(async () => {
	const t = await fetch("/api/v1/devices?from=" + (Date.now() - 7200000) + "&to=" + (Date.now() + 60000));
	const d = await t.json();
	const out = new Set(["alice-iphone", "www.example.com", "quic.example.org", "BRN001BA9", "desktop-1"]);
	for (const x of d) { out.add(x.mac); out.add(x.label); for (const ip of x.ips || []) out.add(ip); for (const h of x.hostnames || []) out.add(h); }
	return [...out].filter((x) => x && x.length > 3);
})()`

// Privacy mode: nothing real on any page, and everything still works.
func TestPrivacyMode(t *testing.T) {
	s := open(t, "", `localStorage.setItem("netgraph.privacy", "1");`)
	s.waitFor("Home", homeDrawn)
	s.waitFor("the session", `localStorage.getItem("netgraph.token") === null`)
	var real []string
	if err := chromedp.Run(s.ctx, chromedp.Evaluate(realIdentifiers, &real, awaitPromise)); err != nil {
		t.Fatal(err)
	}
	if len(real) < 5 {
		t.Fatalf("real: %v", real)
	}
	var chip bool
	s.eval(`document.querySelector("#privacy-off").offsetParent !== null`, &chip)
	if !chip {
		t.Error("nothing says privacy mode is on")
	}
	check := func(where string) {
		t.Helper()
		var text string
		s.eval(`document.body.innerText + " " + (document.querySelector(".map-list")?.textContent || "") + " " + location.hash`, &text)
		low := strings.ToLower(text)
		for _, r := range real {
			if strings.Contains(low, strings.ToLower(r)) {
				t.Errorf("%s shows %q", where, r)
			}
		}
	}
	check("Home")
	for _, v := range []struct{ tab, ready string }{
		{"devices", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 0`},
		{"flows", `document.querySelectorAll("#t-flows tbody tr[data-i]").length > 0`},
		{"dns", `document.querySelectorAll("#t-dns tbody tr[data-i]").length > 0`},
		{"destinations", `document.querySelectorAll("#t-destinations tbody tr[data-i]").length > 0`},
		{"facts", `document.querySelectorAll("#t-facts tbody tr[data-i]").length > 0`},
		{"findings", `!!document.querySelector("#findings-body [data-finding]")`},
		{"graph", nodesDrawn},
	} {
		s.run(chromedp.Navigate(baseURL + "/#" + window() + "&tab=" + v.tab))
		s.run(chromedp.Reload())
		s.waitFor(v.tab, v.ready)
		s.settle()
		check(v.tab)
	}
	// A stand-in still reaches the real thing, through details and a filter.
	s.run(chromedp.Navigate(baseURL + "/#" + window() + "&tab=devices"))
	s.run(chromedp.Reload())
	s.waitFor("devices", `document.querySelectorAll("#t-devices tbody tr[data-i]").length > 0`)
	s.run(chromedp.Click(`#t-devices tbody tr[data-i]`, chromedp.ByQuery))
	s.waitFor("details", `!!document.querySelector("#panel form.profile")`)
	check("details")
	var status string
	s.eval(`document.querySelector("#status").textContent`, &status)
	if strings.Contains(status, "not found") {
		t.Errorf("details: %q", status)
	}
	s.eval(`document.querySelector("#panel-close").click()`, nil)
	var mac string
	s.eval(`document.querySelector("#t-devices tbody .mono").textContent`, &mac)
	if !strings.HasPrefix(mac, "02:00:00:00:") {
		t.Errorf("a MAC on screen: %q", mac)
	}
	s.run(chromedp.Navigate(baseURL + "/#" + window() + "&tab=devices&q=device:" + mac))
	s.run(chromedp.Reload())
	s.waitFor("one device", `document.querySelectorAll("#t-devices tbody tr[data-i]").length === 1`)
	// Exports straight from the server are off.
	var export bool
	s.eval(`document.querySelector("#tt-devices [data-export]").offsetParent !== null`, &export)
	if export {
		t.Error("All CSV is on offer")
	}
}

// The translation itself, directly.
func TestPrivacyRoundTrips(t *testing.T) {
	s := open(t, "", "")
	var res string
	js := `import("/js/privacy.js").then(({Privacy}) => {
		const mem = {}; const store = {get: (k) => mem[k] || null, set: (k, v) => { mem[k] = v; }, remove: (k) => { delete mem[k]; }};
		const p = new Privacy(store); p.set(true);
		const d = p.walk({id: "device:3c:22:fb:01:02:03", label: "alice-iphone", kind: "device", ips: ["192.168.1.23", "fd00::50"],
			summary: "alice-iphone at 192.168.1.23 reached www.example.com at 09:15:35 2026-11-04T09:15:35Z", text: "a secret note", bytes_out: 5, severity: "high", sub: "3 more"});
		const again = p.walk({label: "alice-iphone", remote_ip: "192.168.1.23"});
		return JSON.stringify({
			id: d.id, label: d.label, kind: d.kind, ips: d.ips, text: d.text, bytes: d.bytes_out, sev: d.severity, sub: d.sub,
			summaryClean: !/alice|192\.168|www\.example\.com/.test(d.summary), keepsTimes: d.summary.includes("09:15:35"),
			stable: again.label === d.label && again.remote_ip === d.ips[0],
			back: p.restore(d.id), path: p.restorePath("devices/" + encodeURIComponent(d.id.slice(7)) + "/profile?x=" + encodeURIComponent(d.label)),
			bodyBack: p.restore(JSON.stringify({entity: d.id})),
		});
	})`
	if err := chromedp.Run(s.ctx, chromedp.Evaluate(js, &res, awaitPromise)); err != nil {
		t.Fatal(err)
	}
	var got struct {
		ID, Label, Kind, Text, Sev, Sub, Back, Path, BodyBack string
		Ips                                                   []string
		Bytes                                                 int
		SummaryClean, KeepsTimes, Stable                      bool
	}
	if err := json.Unmarshal([]byte(res), &got); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.ID, "3c:22") || !strings.HasPrefix(got.ID, "device:02:00") || got.Label == "alice-iphone" || got.Kind != "device" || got.Text != "(hidden)" || got.Bytes != 5 || got.Sev != "high" || got.Sub != "3 more" {
		t.Errorf("%s", res)
	}
	if strings.Contains(strings.Join(got.Ips, ","), "192.168") || strings.Contains(strings.Join(got.Ips, ","), "fd00") {
		t.Errorf("ips %v", got.Ips)
	}
	if !got.SummaryClean || !got.KeepsTimes || !got.Stable {
		t.Errorf("%s", res)
	}
	if got.Back != "device:3c:22:fb:01:02:03" || !strings.Contains(got.BodyBack, "3c:22:fb") {
		t.Errorf("back %q, body %q", got.Back, got.BodyBack)
	}
	if !strings.Contains(got.Path, "3c%3A22") || !strings.Contains(got.Path, "alice-iphone") {
		t.Errorf("path %q", got.Path)
	}
}

// The verdict, in the browser, from the capture's real handshakes.
func TestInternetView(t *testing.T) {
	s := open(t, window()+"&tab=quality", "")
	s.waitFor("the verdict", `!!document.querySelector("#quality-body .home-status b")`)
	var text string
	s.eval(`document.querySelector("#quality-body").textContent`, &text)
	for _, want := range []string{"upstream", "sent again", "delay and loss, not speed"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %q", want, text)
		}
	}
	var samples float64
	if err := chromedp.Run(s.ctx, chromedp.Evaluate(`fetch("/api/v1/quality?from=`+fmt.Sprint(dataEnd-2*3600_000)+`&to=`+fmt.Sprint(dataEnd)+`").then((r) => r.json()).then((q) => q.wan.samples)`, &samples, awaitPromise)); err != nil {
		t.Fatal(err)
	}
	if samples == 0 {
		t.Error("a capture with real handshakes measured none")
	}
}
