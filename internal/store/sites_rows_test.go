package store

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/testutil"
	"github.com/xen0bit/netgraph/internal/wire"
)

// Every row a sensor records is recorded at the site it is at then; moving
// it later leaves its history where it was.
func TestRowsCarryTheirSite(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	branch, err := st.PutSite(ctx, Site{Name: "branch"})
	if err != nil {
		t.Fatal(err)
	}
	at := testutil.Base
	client, remote := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("93.184.216.34")
	batch := func(seq uint64, t0 time.Time, id uint64, site string) []wire.Event {
		return []wire.Event{
			{Seq: seq, Type: wire.TypeHello, TS: t0, Hello: &wire.Hello{Name: "r", Version: "test", Site: site,
				Interfaces: []wire.Interface{{Name: "br-lan", MAC: "3c:22:fb:00:00:01", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24")}}}}},
			{Seq: seq + 1, Type: wire.TypeDNS, TS: t0, DNS: &wire.DNS{Client: client, Server: netip.MustParseAddr("192.168.1.1"),
				QName: "example.com", QType: "A", RCode: "NOERROR", Answers: []wire.Answer{{Name: "example.com", Type: "A", Data: remote.String(), TTL: 60}}}},
			{Seq: seq + 2, Type: wire.TypeFlow, TS: t0, Flow: &wire.Flow{ID: id, Proto: 6, Src: client, SrcPort: 40000, Dst: remote, DstPort: 443,
				SrcMAC: "3c:22:fb:00:00:20", FirstSeen: t0, Start: t0, End: t0.Add(10 * time.Second), BytesOut: 100, BytesIn: 200, PktsOut: 3, PktsIn: 3, Final: true}},
		}
	}
	if _, err := st.Ingest(ctx, "r", "b", batch(1, at, 1, "branch")); err != nil {
		t.Fatal(err)
	}
	// A person moves it back to the default; what it recorded stays at branch.
	if err := st.AssignSite(ctx, SiteSensor, "r", DefaultSite); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Ingest(ctx, "r", "b", batch(10, at.Add(time.Hour), 2, "branch")); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"flows", "connections", "dns", "traffic_hourly", "traffic_minute", "dns_hourly"} {
		got := map[int64]int{}
		rows, err := st.r.Query(`SELECT site_id, count(*) FROM ` + table + ` GROUP BY site_id`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var site int64
			var n int
			if err := rows.Scan(&site, &n); err != nil {
				t.Fatal(err)
			}
			got[site] = n
		}
		rows.Close()
		if got[branch] == 0 || got[DefaultSite] == 0 || len(got) != 2 {
			t.Errorf("%s by site: %v", table, got)
		}
	}
}
