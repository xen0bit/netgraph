//go:build browser

package browser

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/xen0bit/netgraph/internal/wire"
)

// tokenServer is a server that authenticates, with an ingest token, so
// machines and edges can enroll; edgeKey also gives it a signing key.
func tokenServer(t *testing.T, edgeKey bool) string {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "ingest.token")
	if err := os.WriteFile(tok, []byte("fleet-ingest-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-token-file", tok}
	if edgeKey {
		key := filepath.Join(dir, "edge.key")
		if out, err := exec.Command(server, "edge", "keygen", "-out", key).CombinedOutput(); err != nil {
			t.Fatalf("keygen: %v\n%s", err, out)
		}
		args = append(args, "-edge-key-file", key)
	}
	return startServer(t, args...)
}

func postAs(t *testing.T, url, cred string, body any) []byte {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s: %s %s", url, resp.Status, out)
	}
	return out
}

// Adding a machine: a name and roles, then its link (with the commands and a
// code to scan), shown once; the page sees the machine check in by itself;
// its page changes its roles and forgets it.
func TestAddAMachine(t *testing.T) {
	url := tokenServer(t, false)
	s := openAt(t, url, "/fleet", watchPage)
	s.clickNow(`[data-client-add-open]`)
	s.fill(`form[data-client-add] input[name=name]`, "router-1")
	s.clickNow(`form[data-client-add] input[value="agent"]`)
	s.submit(`form[data-client-add]`)
	s.waitFor("its link, the commands and a code", `(() => { const b = document.querySelector("#client-issued"); if (!b) return false;
		const u = b.querySelector("[data-onboard-url]").textContent;
		return b.querySelector("h3").textContent === "Add router-1" && u.startsWith("`+url+`/e/") &&
			b.textContent.includes("curl -fsSL " + u + " | sudo sh") && b.textContent.includes("netgraph-client run -roles sensor,agent") &&
			b.querySelector("[data-onboard-qr] svg.qr path").getAttribute("d").length > 100; })()`)
	s.waitFor("waiting for it", `document.querySelector(".waiting")?.textContent.includes("Waiting for router-1")`)

	// The machine spends the link, and checks in.
	var link string
	s.eval(`document.querySelector("[data-onboard-url]").textContent`, &link)
	token := link[strings.LastIndex(link, "/")+1:]
	var cred struct{ Credential string }
	_ = json.Unmarshal(postAs(t, url+"/api/v1/client/enroll", "", map[string]string{"client": "router-1", "token": token}), &cred)
	postAs(t, url+"/api/v1/client/manifest", cred.Credential, map[string]any{"version": "v1.0.0", "os": "linux", "arch": "amd64", "allowed": []string{"sensor", "agent"}})
	s.waitFor("it checked in, seen without a reload", `document.querySelector("#clients-body").textContent.includes("router-1 checked in")`)
	s.waitFor("in the list", `[...document.querySelectorAll("table.clients tr[data-client]")].some((r) => r.dataset.client === "router-1" && r.textContent.includes("linux/amd64"))`)

	// Its page: fewer roles, then forget it.
	s.clickNow(`table.clients tr[data-client="router-1"]`)
	s.waitFor("its page", `location.hash === "#/fleet/machines/router-1" && !!document.querySelector("[data-client-roles]")`)
	s.clickNow(`[data-client-roles] input[value="sensor"]`)
	s.submit(`[data-client-roles]`)
	s.waitFor("saved", `document.querySelector("[data-client-roles]").textContent.includes("Saved")`)
	s.clickNow(`[data-client-forget]`)
	s.waitFor("asked first", `document.querySelector("#input-dialog").open`)
	s.clickNow(`#input-dialog-ok`)
	s.waitFor("forgotten", `location.hash.startsWith("#/fleet") && !location.hash.includes("machines") && ![...document.querySelectorAll("table.clients tr[data-client]")].some((r) => r.dataset.client === "router-1")`)
	if n := s.dialogs.Load(); n != 0 {
		t.Errorf("%d native dialogs", n)
	}
	s.noneBad()
}

// The server's own machine heads the list; its page offers the roles it can
// run itself, each with what it needs from the machine, and the interfaces its
// sensor would capture. It can't be re-enrolled or forgotten.
func TestTheServersOwnMachine(t *testing.T) {
	url := tokenServer(t, false)
	s := openAt(t, url, "/fleet", watchPage)
	s.waitFor("this server, first", `document.querySelector("table.clients tr[data-client]")?.textContent.includes("this server")`)
	s.clickNow(`table.clients tr[data-client]`)
	s.waitFor("its roles", `!!document.querySelector("[data-local-roles] [data-local-role=sensor]") && !!document.querySelector("[data-local-roles] [data-local-role=edge]")`)
	s.waitFor("what each needs", `[...document.querySelectorAll("[data-local-role=sensor] .requirements li")].some((li) => li.textContent.includes("CAP_NET_RAW"))`)
	s.waitFor("its interfaces", `!!document.querySelector("[data-local-sensor]")`)
	var either bool
	s.eval(`!!document.querySelector("[data-client-forget], [data-client-reenroll]")`, &either)
	if either {
		t.Error("the server's own machine can be forgotten or re-enrolled")
	}
	s.noneBad()
}

// An edge: enrolled with its token shown once; its listeners written as
// forms (a certificate is a file's content, held as a value, never markup)
// and signed; the JSON view; invalid JSON refused before anything's signed.
func TestEdgeAndListeners(t *testing.T) {
	url := tokenServer(t, true)
	s := openAt(t, url, "/fleet/edges", watchPage)
	s.fill(`[data-edge-enroll-form] input[name=name]`, "branch-1")
	s.submit(`[data-edge-enroll-form]`)
	s.waitFor("its token, once", `(() => { const b = document.querySelector("#edge-issued"); return !!b && b.textContent.includes("enroll.token") && b.textContent.includes("netgraph-edge-controller-key:"); })()`)
	s.waitFor("in the list", `!!document.querySelector('table.edges tr[data-edge="branch-1"]')`)
	s.clickNow(`table.edges tr[data-edge="branch-1"]`)
	s.waitFor("its page", `location.hash === "#/fleet/edges/branch-1" && !!document.querySelector("[data-edge-listeners]")`)
	s.clickNow(`[data-edge-listeners]`)
	s.waitFor("the editor", `location.hash === "#/vpn/listeners/branch-1" && !!document.querySelector("[data-listener-add]")`)
	s.clickNow(`[data-listener-add]`)
	card := `[data-listener="0"]`
	s.fill(card+` input[name=name]`, "ssl")
	s.fill(card+` select[name=protocol]`, "anyconnect")
	s.waitFor("what it can do", `document.querySelector('`+card+` [data-listener-hint]').textContent.includes("AnyConnect")`)
	s.clickNow(card + ` input[name=managed_clients]`)
	s.fill(card+` input[name=share_port]`, "443")
	s.fill(card+` input[name=share_names]`, "vpn.example")
	s.fill(card+` textarea[name=options]`, "port = 8443\npool = 10.11.0.0/24\ntun = ac-ssl")
	s.fill(card+` input[name=file_key]`, "cert")
	s.clickNow(card + ` [data-listener-add-file]`)
	s.fill(card+` [data-file="cert"] textarea`, `<img src=x onerror="window.pwned=1">`)
	s.submit(`[data-edge-save="branch-1"]`)
	s.waitFor("signed", `document.querySelector("#edge-said").textContent.startsWith("Signed version")`)
	s.run(chromedp.Reload())
	s.waitFor("kept", `document.querySelector('[data-listener="0"] input[name=name]')?.value === "ssl" && document.querySelector('[data-listener="0"] [data-file="cert"] textarea')?.value.includes("<img")`)
	var bad bool
	s.eval(`!!document.querySelector("main img") || !!window.pwned`, &bad)
	if bad {
		t.Fatal("a listener's file became markup")
	}
	s.clickNow(`[data-listener-view]`)
	s.waitFor("as JSON", `document.querySelector("[data-listener-json]")?.value.includes('"managed_clients": true')`)
	s.fill(`[data-listener-json]`, "[{not json")
	s.submit(`[data-edge-save="branch-1"]`)
	s.waitFor("refused", `document.querySelector("#edge-said").textContent.length > 0 && !document.querySelector("#edge-said").textContent.startsWith("Signed")`)
	s.noneBad()
}

// VPN users: added with a password typed once, disabled, deleted after asking.
func TestVPNUsers(t *testing.T) {
	url := tokenServer(t, true)
	s := openAt(t, url, "/vpn/users", watchPage)
	s.fill(`[data-vpnuser-form] input[name=name]`, "carol")
	s.fill(`[data-vpnuser-form] input[name=password]`, "a-long-password")
	s.fill(`[data-vpnuser-form] input[name=groups]`, "remote, engineering")
	s.submit(`[data-vpnuser-form]`)
	s.waitFor("carol", `[...document.querySelectorAll("table.vpn-users tr")].some((r) => r.textContent.includes("carol") && r.textContent.includes("remote"))`)
	s.clickNow(`[data-vpnuser-toggle="carol"]`)
	s.waitFor("disabled", `[...document.querySelectorAll("table.vpn-users tr")].some((r) => r.textContent.includes("carol") && r.textContent.includes("Disabled"))`)
	s.clickNow(`[data-vpnuser-delete="carol"]`)
	s.clickNow(`#input-dialog-ok`)
	s.waitFor("gone", `![...document.querySelectorAll("table.vpn-users tr")].some((r) => r.textContent.includes("carol"))`)
	s.noneBad()
}

// The VPN sessions an edge reported, as text: a username is whatever a
// client sent. Its details offer its address's connections.
func TestVPNSessions(t *testing.T) {
	at := time.UnixMilli(dataEnd - 20*60_000).UTC()
	user := `alice<img src=x onerror="window.pwned=1">`
	ingestAs(t, "edge-journey", []wire.Event{
		{Seq: 1, Type: wire.TypeVPNSession, TS: at, VPNSession: &wire.VPNSession{
			Listener: "remote", Protocol: "ikev2", ID: 1, Open: true, Auth: "eap-mschapv2", User: user,
			Addrs: []netip.Prefix{netip.MustParsePrefix("10.11.11.7/32")}, Outer: netip.MustParseAddrPort("198.51.100.9:4500"),
		}},
		{Seq: 2, Type: wire.TypeVPNSession, TS: at.Add(time.Minute), VPNSession: &wire.VPNSession{
			Listener: "remote", Protocol: "ikev2", ID: 1, Open: false, Reason: "unreachable", User: user,
			Addrs: []netip.Prefix{netip.MustParsePrefix("10.11.11.7/32")},
		}},
	})
	s := open(t, "/vpn?"+window(), watchPage)
	row := `[...document.querySelectorAll("#t-sessions tbody tr[data-i]")].find((r) => r.textContent.includes("alice<img"))`
	s.waitFor("the session as text", `(() => { const r = `+row+`; return !!r && r.textContent.includes("eap-mschapv2") && r.textContent.includes("Unreachable"); })()`)
	s.waitFor("opened", `(() => { const r = `+row+`; if (r) r.click(); return !!r; })()`)
	s.waitFor("its details", `(() => { const p = document.querySelector("#panel-body"); return !!p && p.textContent.includes("proved their password through EAP") && !!p.querySelector('[data-vpn-filter="ip:10.11.11.7"]'); })()`)
	var bad bool
	s.eval(`!!document.querySelector("main img, #panel img") || !!window.pwned`, &bad)
	if bad {
		t.Fatal("a username became markup")
	}
	s.noneBad()
}

// Sensors and agents: the capture's sensor is listed and opens; the fleet's
// settings for every sensor are a form.
func TestSensors(t *testing.T) {
	s := open(t, "/fleet/sensors?"+window(), watchPage)
	s.waitFor("a sensor", `document.querySelectorAll("#t-sensors tbody tr[data-i]").length > 0`)
	s.clickNow(`#t-sensors tbody tr[data-i]`)
	s.waitFor("its details", `location.hash.includes("open=sensor%3A") && !!document.querySelector("#panel h2")`)
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("closed", `!document.querySelector("#panel")`)
	s.clickNow(`[data-fleet-all]`)
	s.waitFor("settings for all", `!!document.querySelector("#panel [data-fleet-form]")`)
	s.fill(`#panel [data-fleet-form] select[name=log_level]`, "debug")
	s.submit(`#panel [data-fleet-form]`)
	s.waitFor("saved", `document.querySelector("#fleet-said").textContent.startsWith("Saved")`)
	s.run(chromedp.Evaluate(`location.hash = "#/fleet/agents?`+window()+`"`, nil))
	s.waitFor("agents", `!!document.querySelector("#t-agents")`)
	s.noneBad()
}

// The DNS server turned on from Rules → DNS: a preset upstream, a port of its
// own; its status follows, and turning it off stops it.
func TestDNSServerFromTheUI(t *testing.T) {
	url := tokenServer(t, false)
	s := openAt(t, url, "/rules/dns", watchPage)
	s.waitFor("its settings", `!!document.querySelector("form[data-dns-settings]")`)
	s.clickNow(`form[data-dns-settings] input[name=enabled]`)
	s.fill(`form[data-dns-settings] input[name=listen]`, "127.0.0.1:0")
	s.submit(`form[data-dns-settings]`)
	s.waitFor("saved", `document.querySelector("form[data-dns-settings]").textContent.includes("Saved")`)
	s.waitFor("it runs", `document.querySelector("#settings-dns").textContent.includes("Listening on udp 127.0.0.1:")`)
	s.clickNow(`form[data-dns-settings] input[name=enabled]`)
	s.submit(`form[data-dns-settings]`)
	s.waitFor("it stops", `document.querySelector("#settings-dns").textContent.includes("Off. Turned on")`)
	s.noneBad()
}
