//go:build browser

package browser

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// Fleet → Clients: an admin adds a machine with its roles, and sees its token
// and the commands to use it, once. The machine spends the token; the list
// shows it; its panel changes its roles, and forgets it. Names are whatever
// a person or a machine chose, so they're text.
func TestClientsTab(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "ingest.token")
	if err := os.WriteFile(tok, []byte("clients-ingest-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := startServer(t, "-token-file", tok)
	s := openAt(t, url, "tab=clients", "")
	s.waitFor("Clients under Fleet", `!document.querySelector("#view-clients").hidden && document.querySelector('.tabs [data-area="fleet"]').getAttribute("aria-selected") === "true"`)
	s.waitFor("the add form", `!!document.querySelector("[data-client-add] input[name=name]")`)
	s.eval(`(() => { const f = document.querySelector("[data-client-add]"); f.name.value = "router-1";
		f.querySelector('input[value="agent"]').checked = true; f.requestSubmit(); return true; })()`, nil)
	s.waitFor("the token and commands, once", `(() => { const b = document.querySelector("#client-issued"); return !!b && !b.hidden &&
		b.querySelector("[data-onboard-url]").textContent.startsWith("`+url+`/e/") &&
		b.querySelector("[data-onboard-sh]").textContent === "curl -fsSL " + b.querySelector("[data-onboard-url]").textContent + " | sudo sh" &&
		b.querySelector("[data-enroll-cmd]").textContent === "netgraph-client enroll " + b.querySelector("[data-onboard-url]").textContent &&
		b.querySelector("[data-run-cmd]").textContent === "netgraph-client run -roles sensor,agent" &&
		b.querySelector("[data-onboard-qr] svg.qr path").getAttribute("d").length > 100; })()`)
	s.waitFor("router-1 awaiting enrollment", `[...document.querySelectorAll("table.clients tr")].some((r) => r.textContent.includes("router-1") && r.textContent.includes("Awaiting enrollment"))`)

	// The machine spends the token.
	var cmd string
	s.eval(`document.querySelector("[data-onboard-url]").textContent`, &cmd)
	token := cmd[strings.LastIndex(cmd, "/")+1:]
	// The link itself, before it's spent: an installer for curl.
	if req, _ := http.NewRequest("GET", cmd, nil); req != nil {
		req.Header.Set("User-Agent", "curl/8")
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("the onboarding link: %v %v", r, err)
		}
		r.Body.Close()
	}
	body, _ := json.Marshal(map[string]string{"client": "router-1", "token": token})
	resp, err := http.Post(url+"/api/v1/client/enroll", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("enroll: %v %v", resp, err)
	}
	resp.Body.Close()
	s.eval(`document.querySelector("#refresh").click()`, nil)
	s.waitFor("enrolled", `[...document.querySelectorAll("table.clients tr")].some((r) => r.textContent.includes("router-1") && r.textContent.includes("Enrolled, not yet run"))`)

	s.eval(`[...document.querySelectorAll("table.clients tr[data-client]")].find((r) => r.textContent.includes("router-1")).click()`, nil)
	s.waitFor("its panel", `!!document.querySelector('#panel-body [data-client-roles="router-1"]')`)
	s.eval(`(() => { const f = document.querySelector('#panel-body [data-client-roles="router-1"]');
		f.querySelector('input[value="agent"]').checked = false; f.requestSubmit(); return true; })()`, nil)
	s.waitFor("saved", `document.querySelector("#panel-body [data-client-panel-said]")?.textContent.startsWith("Saved")`)
	s.waitFor("one role left", `[...document.querySelectorAll("table.clients tr")].some((r) => r.textContent.includes("router-1") && !r.textContent.includes("Host agent"))`)

	s.eval(`document.querySelector("[data-client-forget]").click()`, nil)
	s.waitFor("the confirmation", `document.querySelector("#input-dialog").open`)
	s.eval(`document.querySelector("#input-dialog-ok").click()`, nil)
	s.waitFor("it gone", `![...document.querySelectorAll("table.clients tr")].some((r) => r.textContent.includes("router-1"))`)

	var injected bool
	s.run(chromedp.Evaluate(`(async () => { const m = await import("/js/clients.js"); const bad = "<img src=x onerror=window.pwned=1>";
		const box = document.createElement("div");
		box.innerHTML = m.clientsHTML([{name: bad, roles: [bad], os: bad, arch: bad, version: bad, allowed: [bad], running: {[bad]: bad}, last_seen: new Date().toISOString(), vpn: {edge: bad, listener: bad, address: bad}}], {enabled: true, offer: bad, server: bad}, true)
			+ m.clientDetail({name: bad, roles: ["vpn"], vpn_key: bad, allowed: [], running: {}}, {offer: bad}, [{name: bad}], true)
			+ m.clientDetail({name: bad, roles: ["vpn"], vpn_key: bad, allowed: [], running: {}, last_seen: new Date().toISOString(),
				vpn: {edge: bad, listener: bad, protocol: bad, endpoint: bad},
				health: {[bad]: {version: bad, since: new Date().toISOString(), restarts: 5, last_exit: bad, last_exit_at: new Date().toISOString()}}}, {offer: bad}, [], true);
		return !!box.querySelector("img"); })()`, &injected, awaitPromise))
	if injected {
		t.Error("a client's own words became markup")
	}
}

// The onboarding link's QR code is the one another encoder makes: every
// version it offers, each mask pattern, against python-qrcode's output in
// testdata. Too long a link gets none.
func TestQRCodeMatchesAnotherEncoder(t *testing.T) {
	raw, err := os.ReadFile("testdata/qr_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Codes []struct {
			Text    string   `json:"text"`
			Mask    int      `json:"mask"`
			Version int      `json:"version"`
			Rows    []string `json:"rows"`
		} `json:"codes"`
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	s := open(t, window(), "")
	for _, c := range golden.Codes {
		arg, _ := json.Marshal(c.Text)
		var rows []string
		s.run(chromedp.Evaluate(`(async () => { const { qrMatrix } = await import("/js/qr.js");
			return qrMatrix(`+string(arg)+`, `+strconv.Itoa(c.Mask)+`).map((r) => r.map((d) => d ? "1" : "0").join("")); })()`, &rows,
			func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
		if strings.Join(rows, "\n") != strings.Join(c.Rows, "\n") {
			t.Errorf("%q, mask %d (version %d): got a %d-module code that differs from python-qrcode's", c.Text, c.Mask, c.Version, len(rows))
		}
	}
	// Versions 11 to 40, for a WireGuard profile: rows in hex.
	raw, err = os.ReadFile("testdata/qr_golden_large.json")
	if err != nil {
		t.Fatal(err)
	}
	var large struct {
		Codes []struct {
			Text       string   `json:"text"`
			Mask       int      `json:"mask"`
			Version    int      `json:"version"`
			MinVersion int      `json:"min_version"`
			Rows       []string `json:"rows"`
		} `json:"codes"`
	}
	if err := json.Unmarshal(raw, &large); err != nil {
		t.Fatal(err)
	}
	for _, c := range large.Codes {
		arg, _ := json.Marshal(c.Text)
		var rows []string
		s.run(chromedp.Evaluate(`(async () => { const { qrMatrix } = await import("/js/qr.js");
			return qrMatrix(`+string(arg)+`, `+strconv.Itoa(c.Mask)+`, `+strconv.Itoa(c.MinVersion)+`).map((r) => {
				const bits = r.map((d) => d ? "1" : "0").join("") + "000".slice(0, (4 - r.length % 4) % 4);
				let h = ""; for (let i = 0; i < bits.length; i += 4) h += parseInt(bits.slice(i, i + 4), 2).toString(16);
				return h; }); })()`, &rows,
			func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
		if strings.Join(rows, "\n") != strings.Join(c.Rows, "\n") {
			t.Errorf("%d bytes, mask %d (version %d): got a %d-module code that differs from python-qrcode's", len(c.Text), c.Mask, c.Version, len(rows))
		}
	}

	var none bool
	s.run(chromedp.Evaluate(`(async () => { const { qrMatrix } = await import("/js/qr.js"); return qrMatrix("x".repeat(2332)) === null && qrMatrix("x".repeat(2331)) !== null; })()`, &none,
		func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
	if !none {
		t.Error("2332 bytes made a code, or 2331 didn't")
	}
}

// A machine's VPN, from its panel: picking an edge lists only the listeners
// that take it (WireGuard always, others with managed_clients), says what it
// would get, and fills in a shared port's name as where to reach it.
// Connected, the panel says how it connects.
func TestClientVPNFromItsPanel(t *testing.T) {
	dir := t.TempDir()
	key, tok := filepath.Join(dir, "edge.key"), filepath.Join(dir, "ingest.token")
	if out, err := exec.Command(server, "edge", "keygen", "-out", key).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	if err := os.WriteFile(tok, []byte("vpn-ingest-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := startServer(t, "-token-file", tok, "-edge-key-file", key)
	s := openAt(t, url, "tab=clients", "")
	s.waitFor("the clients view", `!!document.querySelector("[data-client-add]")`)
	var setup string
	s.run(chromedp.Evaluate(`(async () => {
		const call = async (method, path, body, auth) => {
			const h = {"Content-Type": "application/json"};
			if (auth) h.Authorization = "Bearer " + auth;
			const r = await fetch("/api/v1/" + path, {method, headers: h, body: body && JSON.stringify(body)});
			if (!r.ok) throw new Error(method + " " + path + ": " + r.status + " " + await r.text());
			return r.status === 204 ? null : r.json();
		};
		await call("POST", "edges/branch/enrollment", {});
		await call("PUT", "edges/branch/config", {listeners: [
			{name: "office", protocol: "wireguard", options: {"private-key": "+IRmjL6NRpthikeXn+jGUJNLe1ZJKQaqeWubiG9+GHs=", address: "10.10.10.1/24", "listen-port": "51820"}},
			{name: "sstp", protocol: "sstp", managed_clients: true, options: {port: "4443", user: "grace", password: "hopper"}, share: {port: 443, names: ["sstp.example.com"]}, files: {cert: "CERT", key: "KEY"}},
			{name: "ssl", protocol: "anyconnect", options: {port: "8443", user: "carol", password: "x"}, files: {cert: "CERT", key: "KEY"}}]});
		const iss = await call("POST", "clients/box/enrollment", {roles: ["vpn"]});
		const c = await call("POST", "client/enroll", {client: "box", token: iss.token});
		await call("POST", "client/manifest", {allowed: ["vpn"], vpn_key: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="}, c.credential);
		return "ok"; })()`, &setup, func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
	if setup != "ok" {
		t.Fatalf("setup: %s", setup)
	}
	s.eval(`document.querySelector("#refresh").click()`, nil)
	s.waitFor("box in the list", `[...document.querySelectorAll("table.clients tr[data-client]")].some((r) => r.textContent.includes("box"))`)
	s.eval(`[...document.querySelectorAll("table.clients tr[data-client]")].find((r) => r.textContent.includes("box")).click()`, nil)
	s.waitFor("the listeners that take it", `(() => { const sel = document.querySelector("#panel-body [data-vpn-listener]");
		if (!sel) return false;
		const names = [...sel.options].map((o) => o.value);
		return names.length === 2 && names.includes("office") && names.includes("sstp"); })()`)
	s.eval(`(() => { const sel = document.querySelector("#panel-body [data-vpn-listener]"); sel.value = "sstp"; sel.dispatchEvent(new Event("change")); return true; })()`, nil)
	s.waitFor("the shared port's name as the endpoint", `(() => { const f = document.querySelector("#panel-body [data-client-vpn]");
		return f.endpoint.value === "sstp.example.com:443" && document.querySelector("#panel-body [data-vpn-listener-hint]").textContent.includes("secret the edge holds"); })()`)
	s.eval(`document.querySelector("#panel-body [data-client-vpn]").requestSubmit()`, nil)
	s.waitFor("connected, as the machine", `document.querySelector("#panel-body")?.textContent.includes("over SSTP, as box@client, with a secret the edge holds made for this machine")`)
}
