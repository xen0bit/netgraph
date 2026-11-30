package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/store"
)

// A person hears once when a client goes quiet and once when it's back, and
// once when a role keeps stopping and once when it settles, with the role's
// own words made inert. If this fails, a dead router goes unnoticed, or a
// crash loop pages every minute, or a role's output pings a whole channel.
func TestClientWatchSaysOnceEachWay(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.IssueClientEnrollment(ctx, "router", []string{"sensor"}, []byte("h")); err != nil {
		t.Fatal(err)
	}
	if err := st.EnrollClient(ctx, "router", []byte("h"), []byte("s")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var said []string
	w := &ClientWatch{Store: st, Notify: func(s string) { said = append(said, s) }, Now: func() time.Time { return now }}
	report := func(seen time.Time, h map[string]store.RoleHealth) {
		t.Helper()
		if err := st.ReportClient(ctx, "router", store.ClientReport{LastSeen: seen, Health: h}); err != nil {
			t.Fatal(err)
		}
		if err := w.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	report(now, nil)
	report(now.Add(-time.Hour), nil)
	report(now.Add(-time.Hour), nil)
	report(now, nil)
	exit := now.Add(-time.Minute)
	loop := map[string]store.RoleHealth{"sensor": {Restarts: 4, LastExit: "exit status 1: <!channel> @everyone can't open br-lan", LastExitAt: &exit}}
	report(now, loop)
	report(now, loop)
	now = now.Add(time.Hour)
	report(now, loop)
	if len(said) != 4 {
		t.Fatalf("said %d things: %q", len(said), said)
	}
	if !strings.Contains(said[0], "router has been quiet") || !strings.Contains(said[1], "reporting again") ||
		!strings.Contains(said[2], "sensor role keeps stopping (4 restarts") || !strings.Contains(said[3], "settled") {
		t.Fatalf("said %q", said)
	}
	if strings.Contains(said[2], "<!channel>") || strings.Contains(said[2], "@everyone") {
		t.Errorf("a role's words reached a channel as markup: %q", said[2])
	}
}

// What a client says of its roles is kept for the roles there are, as text.
func TestAClientReportsItsRolesHealth(t *testing.T) {
	srv, _ := edgeServer(t, true)
	var iss struct{ Token string }
	_, b := (edgeCall{"POST", "/api/v1/clients/nas/enrollment", "adm-tok", "", map[string]any{"roles": []string{"agent"}}}).do(t, srv.URL)
	_ = json.Unmarshal(b, &iss)
	var c struct{ Credential string }
	_, b = (edgeCall{"POST", "/api/v1/client/enroll", "", "", map[string]string{"client": "nas", "token": iss.Token}}).do(t, srv.URL)
	_ = json.Unmarshal(b, &c)
	rep := clientproto.Report{Allowed: []string{"agent"}, Roles: map[string]clientproto.RoleStatus{
		"agent":   {Version: "1.2.3", Since: time.Now().UnixMilli(), Restarts: 2, LastExit: "exit status 2:\x1b[31m boom\x00", LastExitAt: time.Now().UnixMilli()},
		"rootkit": {Version: "6.6.6"},
	}}
	if code, body := (edgeCall{"POST", "/api/v1/client/manifest", c.Credential, "", rep}).do(t, srv.URL); code != 200 {
		t.Fatalf("manifest: %d %s", code, body)
	}
	_, b = (edgeCall{"GET", "/api/v1/clients", "rd-tok", "", nil}).do(t, srv.URL)
	var list []store.Client
	_ = json.Unmarshal(b, &list)
	if len(list) != 1 {
		t.Fatalf("clients: %s", b)
	}
	h := list[0].Health
	if _, ok := h["rootkit"]; ok || h["agent"].Restarts != 2 || h["agent"].Version != "1.2.3" || h["agent"].Since == nil {
		t.Fatalf("health: %+v", h)
	}
	if strings.ContainsAny(h["agent"].LastExit, "\x1b\x00") {
		t.Errorf("control characters kept: %q", h["agent"].LastExit)
	}
}
