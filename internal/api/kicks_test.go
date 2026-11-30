package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/wire"
)

// An admin disconnects an edge's open session: the edge fetches the request
// signed for it, naming the session by the edge's own run and number for it
// and when it opened, and answers it. A viewer can't ask; another edge
// isn't told; a session that has ended can't be.
func TestDisconnectingASession(t *testing.T) {
	srv, pubText := edgeServer(t, true)
	pub, _ := edgeconf.ParsePublicKey(pubText)
	u := srv.URL
	ok := func(c edgeCall) []byte {
		t.Helper()
		code, body := c.do(t, u)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
		return body
	}
	cred := map[string]string{}
	for _, name := range []string{"branch", "other"} {
		var issued struct{ Token string }
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/" + name + "/enrollment", "adm-tok", "", nil}), &issued)
		var c struct{ Credential string }
		_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": name, "token": issued.Token}}), &c)
		cred[name] = c.Credential
	}
	opened := time.Now().Add(-time.Minute).UTC().Truncate(time.Millisecond)
	send := func(ev wire.Event) {
		t.Helper()
		b, _ := json.Marshal(ev)
		req, _ := http.NewRequest("POST", u+"/api/v1/ingest", bytes.NewReader(append(b, '\n')))
		req.Header.Set("Content-Type", wire.ContentType)
		req.Header.Set(wire.HeaderSensor, "branch")
		req.Header.Set(wire.HeaderBoot, "boot-1")
		req.Header.Set("Authorization", "Bearer "+cred["branch"])
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode/100 != 2 {
			t.Fatalf("ingest: %v %v", err, resp)
		}
		resp.Body.Close()
	}
	send(wire.Event{Seq: 1, Type: wire.TypeVPNSession, TS: opened, VPNSession: &wire.VPNSession{
		Listener: "ssl", Protocol: "anyconnect", ID: 42, Open: true, User: "carol", Auth: "password",
		Addrs: []netip.Prefix{netip.MustParsePrefix("10.12.12.2/32")}}})
	var sessions []struct{ ID int64 }
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/vpn/sessions?from=-1h", "rd-tok", "", nil}), &sessions)
	if len(sessions) != 1 {
		t.Fatalf("sessions %+v", sessions)
	}
	path := "/api/v1/vpn/sessions/" + strconv.FormatInt(sessions[0].ID, 10) + "/disconnect"
	if code, _ := (edgeCall{"POST", path, "rd-tok", "", nil}).do(t, u); code != http.StatusForbidden {
		t.Errorf("a viewer disconnected someone: %d", code)
	}
	if code, _ := (edgeCall{"POST", "/api/v1/vpn/sessions/999/disconnect", "adm-tok", "", nil}).do(t, u); code != http.StatusNotFound {
		t.Errorf("an unknown session: %d", code)
	}
	if code, body := (edgeCall{"POST", path, "adm-tok", "", nil}).do(t, u); code != http.StatusAccepted {
		t.Fatalf("disconnect: %d %s", code, body)
	}

	var signed []edgeconf.Signed
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/kicks", cred["other"], "other", nil}), &signed)
	if len(signed) != 0 {
		t.Errorf("another edge was told: %d", len(signed))
	}
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/kicks", cred["branch"], "branch", nil}), &signed)
	if len(signed) != 1 {
		t.Fatalf("kicks %d", len(signed))
	}
	k, err := edgeconf.OpenKick(pub, signed[0], "branch", time.Now())
	if err != nil || k.Boot != "boot-1" || k.Session != 42 || !k.Opened.Equal(opened) {
		t.Fatalf("kick %+v %v", k, err)
	}
	if code, _ := (edgeCall{"GET", "/api/v1/edge/kicks", "", "branch", nil}).do(t, u); code != http.StatusUnauthorized {
		t.Errorf("kicks without the edge's credential: %d", code)
	}
	// Another edge can't spend it.
	ok(edgeCall{"POST", "/api/v1/edge/kicks/done", cred["other"], "other", map[string]any{"id": k.ID}})
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/kicks", cred["branch"], "branch", nil}), &signed)
	if len(signed) != 1 {
		t.Fatalf("another edge spent the kick: %d left", len(signed))
	}
	ok(edgeCall{"POST", "/api/v1/edge/kicks/done", cred["branch"], "branch", map[string]any{"id": k.ID}})
	_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/kicks", cred["branch"], "branch", nil}), &signed)
	if len(signed) != 0 {
		t.Errorf("a spent kick is still pending")
	}

	// The edge reports the close; then there's nothing to disconnect.
	send(wire.Event{Seq: 2, Type: wire.TypeVPNSession, TS: time.Now(), VPNSession: &wire.VPNSession{
		Listener: "ssl", Protocol: "anyconnect", ID: 42, Open: false, Reason: "kicked"}})
	if code, _ := (edgeCall{"POST", path, "adm-tok", "", nil}).do(t, u); code != http.StatusConflict {
		t.Errorf("an ended session: %d", code)
	}
}
