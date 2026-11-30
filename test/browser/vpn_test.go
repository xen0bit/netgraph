//go:build browser

package browser

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/wire"
)

// The VPN tab lists the sessions an edge reported, with how each user was
// proved and the connections attributed to them, as text: a username is
// whatever a VPN client sent. Opening one offers its address's connections.
func TestVPNSessionsTab(t *testing.T) {
	at := time.UnixMilli(dataEnd - 20*60_000).UTC()
	evs := []wire.Event{
		{Seq: 1, Type: wire.TypeVPNSession, TS: at, VPNSession: &wire.VPNSession{
			Listener: "remote", Protocol: "ikev2", ID: 1, Open: true, Auth: "eap-mschapv2",
			User:  `alice<img src=x onerror="window.pwned=1">`,
			Addrs: []netip.Prefix{netip.MustParsePrefix("10.11.11.7/32")},
			Outer: netip.MustParseAddrPort("198.51.100.9:4500"),
		}},
		{Seq: 2, Type: wire.TypeFlow, TS: at.Add(20 * time.Second), Flow: &wire.Flow{
			ID: 1, Proto: 6, Src: netip.MustParseAddr("10.11.11.7"), SrcPort: 41000, Dst: netip.MustParseAddr("10.78.0.30"), DstPort: 443,
			FirstSeen: at.Add(time.Second), Start: at.Add(time.Second), End: at.Add(20 * time.Second),
			BytesOut: 3000, BytesIn: 70000, PktsOut: 20, PktsIn: 60, Final: true, EndReason: "fin",
		}},
		{Seq: 3, Type: wire.TypeVPNSession, TS: at.Add(time.Minute), VPNSession: &wire.VPNSession{
			Listener: "remote", Protocol: "ikev2", ID: 1, Open: false, Reason: "unreachable",
			User: `alice<img src=x onerror="window.pwned=1">`, Addrs: []netip.Prefix{netip.MustParsePrefix("10.11.11.7/32")},
		}},
	}
	ingestAs(t, "edge-journey", evs)

	s := open(t, window()+"&tab=sessions", "")
	row := `[...document.querySelectorAll("#t-sessions tbody tr[data-i]")].find((r) => r.textContent.includes("alice<img"))`
	s.waitFor("the session as text, with its traffic", `(() => { const r = `+row+`; return !!r && r.textContent.includes("eap-mschapv2") && r.textContent.includes("10.11.11.7/32") && r.textContent.includes("Unreachable") && r.textContent.includes("70"); })()`)
	var bad bool
	s.eval(`!!document.querySelector("#t-sessions img") || !!window.pwned`, &bad)
	if bad {
		t.Fatal("a username was rendered as HTML")
	}
	s.waitFor("a click on it", `(() => { const r = `+row+`; if (r) r.click(); return !!r; })()`)
	s.waitFor("its details, with its address's connections", `(() => { const p = document.querySelector("#panel-body"); return !!p && p.textContent.includes("proved their password through EAP") && !!p.querySelector('[data-vpn-filter="ip:10.11.11.7"]'); })()`)
	s.eval(`!!document.querySelector("#panel-body img") || !!window.pwned`, &bad)
	if bad {
		t.Fatal("a username was rendered as HTML in the details")
	}
}

// ingestAs delivers events as the named sensor would.
func ingestAs(t *testing.T, sensor string, evs []wire.Event) {
	t.Helper()
	var body bytes.Buffer
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		body.Write(append(b, '\n'))
	}
	req, _ := http.NewRequest("POST", baseURL+"/api/v1/ingest", &body)
	req.Header.Set("Content-Type", wire.ContentType)
	req.Header.Set(wire.HeaderSensor, sensor)
	req.Header.Set(wire.HeaderBoot, "b1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("ingest: %s", resp.Status)
	}
}
