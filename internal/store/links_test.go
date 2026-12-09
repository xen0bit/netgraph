package store

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/testutil"
	"github.com/xen0bit/netgraph/internal/wire"
)

// copyOf is a record of the same connection as one sensor sees it: the LAN
// sensor sees the laptop's MAC; the edge, behind the router, sees no MAC.
func copyOf(id uint64, mac string, out, in uint64, at time.Time, final bool) wire.Event {
	return wire.Event{Type: wire.TypeFlow, TS: at, Flow: &wire.Flow{ID: id, Proto: 6,
		Src: netip.MustParseAddr("192.168.1.10"), SrcPort: 50000, Dst: netip.MustParseAddr("93.184.216.34"), DstPort: 443,
		SrcMAC: mac, FirstSeen: at, Start: at, End: at.Add(30 * time.Second), BytesOut: out, BytesIn: in, PktsOut: 4, PktsIn: 4, Final: final}}
}

type linkResult struct {
	conns    []string
	bytes    uint64
	hourly   []string
	minute   []string
	timeline []string
	sni      string
}

func linkRun(t *testing.T, link bool, edgeFirst bool) linkResult {
	t.Helper()
	ctx := context.Background()
	st := openSites(t)
	if link {
		if err := st.PutLink(ctx, "lan", "edge"); err != nil {
			t.Fatal(err)
		}
	}
	at := testutil.Base.Add(time.Minute)
	lan := newSiteSensor(t, st, "lan", "", "aa:00:00:00:00:01", "192.168.1.1/24")
	edge := newSiteSensor(t, st, "edge", "", "aa:00:00:00:00:02", "192.168.1.2/24")
	lanRec := copyOf(1, "3c:22:fb:00:00:10", 1000, 2000, at, true)
	edgeRec := copyOf(7, "", 1100, 2100, at.Add(2*time.Second), true)
	edgeRec.Flow.SNI = "example.com" // only the edge saw the ClientHello
	if edgeFirst {
		edge.send(edgeRec)
		lan.send(lanRec)
	} else {
		lan.send(lanRec)
		edge.send(edgeRec)
	}
	flows, err := st.Flows(ctx, siteWindow())
	if err != nil {
		t.Fatal(err)
	}
	var r linkResult
	for _, f := range flows {
		r.bytes += f.BytesOut + f.BytesIn
		r.sni = f.SNI
	}
	r.conns = column(t, st, `SELECT flow_key || ' ' || client_mac FROM connections`)
	r.hourly = column(t, st, `SELECT flow_key || ' ' || bytes_out || ' ' || bytes_in FROM traffic_hourly`)
	r.minute = column(t, st, `SELECT bucket || ' ' || flows || ' ' || bytes_out || ' ' || bytes_in FROM traffic_minute`)
	r.timeline = column(t, st, `SELECT kind || ' ' || ref_key FROM timeline_events WHERE ref_table = 'connections'`)
	return r
}

// Two linked sensors see one connection: it's kept once, as the copy that
// saw the device's MAC, whichever arrived first, with the name only the
// other copy saw.
func TestLinkKeepsOneCopy(t *testing.T) {
	a := linkRun(t, true, false)
	b := linkRun(t, true, true)
	for _, r := range []linkResult{a, b} {
		if len(r.conns) != 1 || !strings.HasSuffix(r.conns[0], ":boot:1 3c:22:fb:00:00:10") {
			t.Errorf("connections: %v", r.conns)
		}
		if r.bytes != 3000 {
			t.Errorf("bytes: %d", r.bytes)
		}
		if r.sni != "example.com" {
			t.Errorf("the edge's name didn't reach the kept copy: %q", r.sni)
		}
	}
	if a.bytes != b.bytes || len(a.hourly) != len(b.hourly) || len(a.minute) != len(b.minute) || len(a.timeline) != len(b.timeline) {
		t.Errorf("arrival order changed what's kept:\n%+v\n%+v", a, b)
	}
	for i := range a.minute {
		if a.minute[i] != b.minute[i] {
			t.Errorf("minutes differ by arrival order: %v vs %v", a.minute, b.minute)
			break
		}
	}
	for i := range a.hourly {
		if a.hourly[i] != b.hourly[i] {
			t.Errorf("hours differ by arrival order: %v vs %v", a.hourly, b.hourly)
			break
		}
	}
	for _, e := range b.timeline {
		if strings.Contains(e, ":boot:7") {
			t.Errorf("the dropped copy's timeline stayed: %v", b.timeline)
		}
	}
}

// Without a link, both sensors' copies count: nothing is hidden by a guess.
func TestNoLinkKeepsBoth(t *testing.T) {
	r := linkRun(t, false, false)
	if len(r.conns) != 2 || r.bytes != 6200 {
		t.Errorf("connections %v, bytes %d", r.conns, r.bytes)
	}
}

// A copy that isn't kept stays out for its later records too, and an
// unrelated connection between the same hosts isn't a copy.
func TestLinkLaterRecords(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	if err := st.PutLink(ctx, "edge", "lan"); err != nil {
		t.Fatal(err)
	}
	at := testutil.Base.Add(time.Minute)
	lan := newSiteSensor(t, st, "lan", "", "aa:00:00:00:00:01", "192.168.1.1/24")
	edge := newSiteSensor(t, st, "edge", "", "aa:00:00:00:00:02", "192.168.1.2/24")
	lan.send(copyOf(1, "3c:22:fb:00:00:10", 1000, 2000, at, false))
	edge.send(copyOf(7, "", 1000, 2000, at, false))
	later := copyOf(7, "", 500, 500, at, true)
	later.Flow.Start, later.Flow.End = at.Add(30*time.Second), at.Add(60*time.Second)
	edge.send(later)
	// The same ends, ten minutes on: another connection.
	edge.send(copyOf(8, "", 10, 10, at.Add(10*time.Minute), true))
	got := column(t, st, `SELECT flow_key FROM connections`)
	if len(got) != 2 || !strings.HasSuffix(got[0], "lan:4:boot:1") || !strings.HasSuffix(got[1], "edge:4:boot:8") {
		t.Errorf("connections: %v", got)
	}
	links, err := st.Links(ctx)
	if err != nil || len(links) != 1 || links[0].A != "edge" || links[0].B != "lan" {
		t.Errorf("links: %v %v", links, err)
	}
	if err := st.DeleteLink(ctx, "lan", "edge"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutLink(ctx, "lan", "lan"); err == nil {
		t.Error("a sensor linked to itself")
	}
	_ = model.KindDevice
}
