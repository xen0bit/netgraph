//go:build browser

package browser

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Fleet → Edges: an admin enrolls an edge and sees its token once, then
// writes its listeners, which the server signs; the list shows what each edge
// was given. A listener is whatever a person typed, so it's only ever a
// textarea's value: the test saves one holding markup. Invalid JSON is
// refused in the page, before anything is signed.
func TestEdgesTab(t *testing.T) {
	dir := t.TempDir()
	key, tok := filepath.Join(dir, "edge.key"), filepath.Join(dir, "ingest.token")
	if out, err := exec.Command(server, "edge", "keygen", "-out", key).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	if err := os.WriteFile(tok, []byte("edges-ingest-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Edges need an ingest token and a signing key: never managed under a
	// server that authenticates nothing.
	url := startServer(t, "-token-file", tok, "-edge-key-file", key)
	s := openAt(t, url, "tab=edges", "")
	s.waitFor("the enroll form", `!!document.querySelector("[data-edge-enroll-form] input[name=name]")`)
	s.eval(`(() => { const i = document.querySelector("[data-edge-enroll-form] input[name=name]"); i.value = "branch-1"; i.form.requestSubmit(); return true; })()`, nil)
	s.waitFor("the token, once", `(() => { const b = document.querySelector("#edge-issued"); return !!b && !b.hidden && b.textContent.includes("enroll.token") && b.textContent.includes("netgraph-edge-controller-key:"); })()`)
	s.waitFor("the edge in the list", `[...document.querySelectorAll("table.edges tr")].some((r) => r.textContent.includes("branch-1") && r.textContent.includes("Awaiting enrollment"))`)

	s.eval(`document.querySelector('[data-edge-listeners="branch-1"]').click()`, nil)
	s.waitFor("the listener editor", `!!document.querySelector('[data-edge-save="branch-1"] textarea')`)
	s.eval(`(() => {
		const f = document.querySelector('[data-edge-save="branch-1"]');
		f.listeners.value = JSON.stringify([{name: "office", protocol: "wireguard", options: {"listen-port": "51820", "private-key": "k<img src=x onerror=window.pwned=1>"}}]);
		f.requestSubmit(); return true; })()`, nil)
	s.waitFor("the signed version", `document.querySelector("#edge-said").textContent.includes("Signed version 1")`)
	s.waitFor("the list updated", `[...document.querySelectorAll("table.edges tr")].some((r) => r.textContent.includes("branch-1") && r.querySelector("td.num")?.textContent.trim() === "1")`)

	s.eval(`(() => { const f = document.querySelector('[data-edge-save="branch-1"]') || (document.querySelector('[data-edge-listeners="branch-1"]').click(), null); return true; })()`, nil)
	s.waitFor("invalid JSON refused in the page", `(() => {
		const f = document.querySelector('[data-edge-save="branch-1"]'); if (!f) return false;
		f.listeners.value = "{not json"; f.requestSubmit();
		return document.querySelector("#edge-said").textContent.includes("Not JSON"); })()`)
	// A WireGuard peer: the listener first, then a profile shown once.
	s.eval(`(() => {
		const f = document.querySelector('[data-edge-save="branch-1"]') || (document.querySelector('[data-edge-listeners="branch-1"]').click(), null);
		return true; })()`, nil)
	s.waitFor("the editor again", `!!document.querySelector('[data-edge-save="branch-1"] textarea')`)
	s.eval(`(() => {
		const f = document.querySelector('[data-edge-save="branch-1"]');
		f.listeners.value = JSON.stringify([{name: "office", protocol: "wireguard", options: {"private-key": "+IRmjL6NRpthikeXn+jGUJNLe1ZJKQaqeWubiG9+GHs=", "address": "10.10.10.1/24", "listen-port": "51820"}}]);
		f.requestSubmit(); return true; })()`, nil)
	s.waitFor("version 2 signed", `document.querySelector("#edge-said").textContent.includes("Signed version 2")`)
	s.eval(`document.querySelector('[data-edge-peers="branch-1"]').click()`, nil)
	s.waitFor("the peers panel", `!!document.querySelector('[data-peer-form="branch-1"]')`)
	s.eval(`(() => {
		const f = document.querySelector('[data-peer-form="branch-1"]');
		f.listener.value = "office"; f.name.value = "carol-laptop"; f.endpoint.value = "vpn.example.com";
		f.requestSubmit(); return true; })()`, nil)
	s.waitFor("the profile, once", `(() => { const c = document.querySelector("[data-peer-config]"); return !!c && c.textContent.includes("[Interface]") && c.textContent.includes("Address = 10.10.10.2/32") && c.textContent.includes("Endpoint = vpn.example.com:51820") &&
		(document.querySelector("[data-peer-qr] svg.qr path")?.getAttribute("d") || "").length > 1000; })()`)
	s.waitFor("the peer in the list", `[...document.querySelectorAll("table.peers tr")].some((r) => r.textContent.includes("carol-laptop") && r.textContent.includes("10.10.10.2/32"))`)

	// A VPN user, under VPN → Users: saved with a password, in a group, then disabled.
	s.eval(`document.querySelector('.tabs [data-area="vpn"]').click()`, nil)
	s.waitFor("VPN's views", `!!document.querySelector('#subtabs [data-tab="vpnusers"]')`)
	s.eval(`document.querySelector('#subtabs [data-tab="vpnusers"]').click()`, nil)
	s.waitFor("the users form", `!!document.querySelector("#vpnusers-body [data-vpnuser-form]")`)
	s.eval(`(() => {
		const f = document.querySelector("[data-vpnuser-form]");
		f.name.value = "carol"; f.password.value = "correct horse"; f.groups.value = "remote, eng";
		f.requestSubmit(); return true; })()`, nil)
	s.waitFor("carol in the list with her groups", `[...document.querySelectorAll("table.vpn-users tr")].some((r) => r.textContent.includes("carol") && r.textContent.includes("remote") && r.textContent.includes("eng"))`)
	s.eval(`document.querySelector('[data-vpnuser-toggle="carol"]').click()`, nil)
	s.waitFor("carol disabled", `[...document.querySelectorAll("table.vpn-users tr")].some((r) => r.textContent.includes("carol") && r.textContent.includes("Disabled"))`)
	var leaked bool
	s.eval(`document.body.textContent.includes("correct horse") || document.body.textContent.includes("$2a$")`, &leaked)
	if leaked {
		t.Error("a password or verifier is on the page")
	}
	var bad bool
	s.eval(`!!document.querySelector("#edges-body img") || !!window.pwned`, &bad)
	if bad {
		t.Fatal("a listener value was rendered as HTML")
	}
}
