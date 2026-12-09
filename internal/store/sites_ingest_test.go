package store

import (
	"context"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/agent"
	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/testutil"
	"github.com/xen0bit/netgraph/internal/wire"
)

// siteSensor reports as one sensor at one site: a hello with its LAN, then
// whatever events a test gives it.
type siteSensor struct {
	t      *testing.T
	st     *Store
	name   string
	router string // its interface MAC
	lan    netip.Prefix
	seq    uint64
}

func newSiteSensor(t *testing.T, st *Store, name, site, router, lan string) *siteSensor {
	t.Helper()
	ctx := context.Background()
	if site != "" {
		id := siteIDs(t, st)[site]
		if id == 0 {
			var err error
			if id, err = st.PutSite(ctx, Site{Name: site}); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.AssignSite(ctx, SiteSensor, name, id); err != nil {
			t.Fatal(err)
		}
	}
	s := &siteSensor{t: t, st: st, name: name, router: router, lan: netip.MustParsePrefix(lan)}
	s.send(wire.Event{Type: wire.TypeHello, TS: testutil.Base, Hello: &wire.Hello{Name: name, Version: "test",
		Interfaces: []wire.Interface{{Name: "eth0", MAC: router, Prefixes: []netip.Prefix{s.lan}}}}})
	return s
}

func (s *siteSensor) send(evs ...wire.Event) {
	s.t.Helper()
	for i := range evs {
		s.seq++
		evs[i].Seq = s.seq
	}
	if _, err := s.st.Ingest(context.Background(), s.name, "boot", evs); err != nil {
		s.t.Fatal(err)
	}
}

func (s *siteSensor) flow(id uint64, src string, srcMAC string, dst string, at time.Time) wire.Event {
	return wire.Event{Type: wire.TypeFlow, TS: at, Flow: &wire.Flow{ID: id, Proto: 6,
		Src: netip.MustParseAddr(src), SrcPort: 40000 + uint16(id), Dst: netip.MustParseAddr(dst), DstPort: 443,
		SrcMAC: srcMAC, FirstSeen: at, Start: at, End: at.Add(10 * time.Second), BytesOut: 100, BytesIn: 200, PktsOut: 4, PktsIn: 4, Final: true}}
}

func entityKeys(t *testing.T, st *Store, kind string) []string {
	t.Helper()
	rows, err := st.r.Query(`SELECT key FROM entities WHERE kind = ? ORDER BY key`, kind)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

func column(t *testing.T, st *Store, q string, args ...any) []string {
	t.Helper()
	rows, err := st.r.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func siteWindow() model.Filter {
	return model.Filter{From: testutil.Base.Add(-time.Hour), To: testutil.Base.Add(2 * time.Hour)}
}

// Two Docker hosts number their containers alike and derive the MACs from
// the addresses: at different sites they're different devices.
func TestTwoSitesOverlappingDocker(t *testing.T) {
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	const container = "02:42:ac:11:00:02"
	remote := "93.184.216.34"
	a := newSiteSensor(t, st, "hetzner", "", "02:42:ac:11:00:01", "172.17.0.1/16")
	b := newSiteSensor(t, st, "homelab", "homelab", "02:42:ac:11:00:01", "172.17.0.1/16")
	a.send(a.flow(1, "172.17.0.2", container, remote, at))
	b.send(b.flow(1, "172.17.0.2", container, remote, at))

	devs := entityKeys(t, st, model.KindDevice)
	for _, want := range []string{container, container + "@2", "02:42:ac:11:00:01", "02:42:ac:11:00:01@2"} {
		if !slices.Contains(devs, want) {
			t.Errorf("no device %s in %v", want, devs)
		}
	}
	ips := entityKeys(t, st, model.KindIP)
	for _, want := range []string{"172.17.0.2", "172.17.0.2@2", remote} {
		if !slices.Contains(ips, want) {
			t.Errorf("no address %s in %v", want, ips)
		}
	}
	if slices.Contains(ips, remote+"@2") {
		t.Errorf("a public address took a site: %v", ips)
	}
	if got := column(t, st, `SELECT client_ip FROM connections`); !slices.Equal(got, []string{"172.17.0.2", "172.17.0.2@2"}) {
		t.Errorf("client_ip: %v", got)
	}
	flows, err := st.Flows(context.Background(), siteWindow())
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 2 || flows[0].Device == flows[1].Device || flows[0].Device == "" {
		t.Errorf("each connection is its own site's container's: %+v", flows)
	}
	// A bare private address asks about it at every site; with its site, one.
	f := siteWindow()
	f.IP = "172.17.0.2"
	if flows, err = st.Flows(context.Background(), f); err != nil || len(flows) != 2 {
		t.Errorf("ip:172.17.0.2 found %d, %v", len(flows), err)
	}
	f.IP = "172.17.0.2@2"
	if flows, err = st.Flows(context.Background(), f); err != nil || len(flows) != 1 || flows[0].Device != model.EntityID(model.KindDevice, container+"@2") {
		t.Errorf("ip:172.17.0.2@2 found %+v, %v", flows, err)
	}
	f.IP = "172.17.0.0/16"
	if flows, err = st.Flows(context.Background(), f); err != nil || len(flows) != 2 {
		t.Errorf("a prefix matches every site: %d, %v", len(flows), err)
	}
}

// Two homes on the same LAN, reported without MACs (as NetFlow is): each
// address is attributed from its own site's leases.
func TestTwoHomesSameLAN(t *testing.T) {
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	home := newSiteSensor(t, st, "home", "", "3c:22:fb:00:00:01", "192.168.1.1/24")
	parents := newSiteSensor(t, st, "parents", "parents", "3c:22:fb:00:00:02", "192.168.1.1/24")
	lease := func(mac string) wire.Event {
		return wire.Event{Type: wire.TypeDHCP, TS: at, DHCP: &wire.DHCP{Version: 4, MsgType: "ACK", MAC: mac,
			YourIP: netip.MustParseAddr("192.168.1.50"), Hostname: "tv-" + mac[len(mac)-2:]}}
	}
	home.send(lease("3c:22:fb:00:00:aa"))
	parents.send(lease("3c:22:fb:00:00:bb"))
	home.send(home.flow(1, "192.168.1.50", "", "93.184.216.34", at.Add(time.Second)))
	parents.send(parents.flow(1, "192.168.1.50", "", "93.184.216.34", at.Add(time.Second)))
	flows, err := st.Flows(context.Background(), siteWindow())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, fl := range flows {
		got[fl.ClientIP] = fl.Device
	}
	if got["192.168.1.50"] != "device:3c:22:fb:00:00:aa" || got["192.168.1.50@2"] != "device:3c:22:fb:00:00:bb" {
		t.Errorf("attributed: %v", got)
	}
}

// A laptop with its vendor's MAC is one device wherever it goes, holding an
// address at each site.
func TestRoamingGlobalMAC(t *testing.T) {
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	const laptop = "3c:22:fb:00:00:64"
	home := newSiteSensor(t, st, "home", "", "3c:22:fb:00:00:01", "192.168.1.1/24")
	office := newSiteSensor(t, st, "office", "office", "3c:22:fb:00:00:02", "192.168.1.1/24")
	home.send(home.flow(1, "192.168.1.5", laptop, "93.184.216.34", at))
	office.send(office.flow(1, "192.168.1.5", laptop, "93.184.216.34", at.Add(time.Hour)))
	if devs := entityKeys(t, st, model.KindDevice); slices.Contains(devs, laptop+"@2") || !slices.Contains(devs, laptop) {
		t.Errorf("devices: %v", devs)
	}
	got := column(t, st, `SELECT e.key FROM facts f JOIN entities d ON d.id = f.src JOIN entities e ON e.id = f.dst
		WHERE f.rel = 'has_ip' AND d.key = ?`, laptop)
	if !slices.Equal(got, []string{"192.168.1.5", "192.168.1.5@2"}) {
		t.Errorf("the laptop's addresses: %v", got)
	}
}

// A LAN numbered from a public IPv6 prefix is unique everywhere: its keys
// take no site, though it is still local to the site for direction.
func TestPublicIPv6LANStaysGlobal(t *testing.T) {
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	s := newSiteSensor(t, st, "branch", "branch", "3c:22:fb:00:00:02", "2001:db8:5::1/64")
	s.send(s.flow(1, "2001:db8:5::20", "3c:22:fb:00:00:20", "2606:4700::1111", at))
	if got := column(t, st, `SELECT client_ip || ' ' || direction FROM connections`); !slices.Equal(got, []string{"2001:db8:5::20 out"}) {
		t.Errorf("connections: %v", got)
	}
}

// An address arriving under the router's MAC (routed from elsewhere) that
// only another site's prefix covers is that site's; the same address sent
// by a host on this site's own link is this site's.
func TestForeignSitePrefix(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	const router = "3c:22:fb:00:00:01"
	home := newSiteSensor(t, st, "home", "", router, "192.168.1.1/24")
	if _, err := st.PutSite(ctx, Site{Name: "office", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")}}); err != nil {
		t.Fatal(err)
	}
	// Across the site-to-site link: a local flow whose far end is the office's.
	home.send(home.flow(1, "192.168.1.20", "3c:22:fb:00:00:20", "10.0.2.7", at))
	// A host on home's own link with that address is home's.
	home.send(home.flow(2, "10.0.2.7", "3c:22:fb:00:00:77", "93.184.216.34", at))
	got := column(t, st, `SELECT client_ip || ' > ' || remote_ip FROM connections`)
	want := []string{"10.0.2.7 > 93.184.216.34", "192.168.1.20 > 10.0.2.7@2"}
	if !slices.Equal(got, want) {
		t.Errorf("connections: %v, want %v", got, want)
	}
}

// Moving a sensor leaves what it recorded where it was.
func TestReassignKeepsHistory(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	s := newSiteSensor(t, st, "r", "", "3c:22:fb:00:00:01", "192.168.1.1/24")
	s.send(s.flow(1, "192.168.1.20", "02:00:00:00:00:20", "93.184.216.34", at))
	branch, err := st.PutSite(ctx, Site{Name: "branch"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AssignSite(ctx, SiteSensor, "r", branch); err != nil {
		t.Fatal(err)
	}
	s.send(s.flow(2, "192.168.1.20", "02:00:00:00:00:20", "93.184.216.34", at.Add(time.Minute)))
	got := column(t, st, `SELECT client_ip || ' ' || site_id FROM connections`)
	if !slices.Equal(got, []string{"192.168.1.20 1", "192.168.1.20@2 2"}) {
		t.Errorf("connections: %v", got)
	}
	if devs := entityKeys(t, st, model.KindDevice); !slices.Contains(devs, "02:00:00:00:00:20") || !slices.Contains(devs, "02:00:00:00:00:20@2") {
		t.Errorf("devices: %v", devs)
	}
}

// Everything at the default site keys as it always did.
func TestSiteOneUnchanged(t *testing.T) {
	st, _, _ := homeStore(t)
	for _, q := range []string{
		`SELECT key FROM entities WHERE key GLOB '*@[0-9]*' AND kind IN ('ip', 'device')`,
		`SELECT client_ip FROM connections WHERE client_ip GLOB '*@*'`,
		`SELECT remote_ip FROM connections WHERE remote_ip GLOB '*@*'`,
		`SELECT client_ip FROM dns WHERE client_ip GLOB '*@*'`,
		`SELECT data FROM dns_answers WHERE data GLOB '*@*'`,
	} {
		if got := column(t, st, q); len(got) != 0 {
			t.Errorf("%s: %v", strings.Fields(q)[1], got)
		}
	}
}

// A host agent's sockets name the programs of its own site's connections
// only: another site's host with the same address and ports is another host.
func TestAgentMatchStaysInSite(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	a := newSiteSensor(t, st, "hetzner", "", "02:42:ac:11:00:01", "172.17.0.1/16")
	b := newSiteSensor(t, st, "homelab", "homelab", "02:42:ac:11:00:01", "172.17.0.1/16")
	a.send(a.flow(1, "172.17.0.2", "02:42:ac:11:00:02", "93.184.216.34", at))
	b.send(b.flow(1, "172.17.0.2", "02:42:ac:11:00:02", "93.184.216.34", at))
	if err := st.AssignSite(ctx, SiteAgent, "homelab-agent", siteIDs(t, st)["homelab"]); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestAgentBatch(ctx, &agent.Batch{Version: agent.Version, Agent: "homelab-agent", Boot: "b", Seq: 1,
		Connections: []agent.Connection{{Key: "c", Proto: "tcp", LocalIP: "172.17.0.2", LocalPort: 40001, RemoteIP: "93.184.216.34", RemotePort: 443,
			Direction: "out", PID: 7, App: "curl", FirstSeen: at.UnixMilli(), LastSeen: at.Add(10 * time.Second).UnixMilli()}}}); err != nil {
		t.Fatal(err)
	}
	flows, err := st.Flows(ctx, siteWindow())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, fl := range flows {
		got[fl.ClientIP] = fl.Process
	}
	if got["172.17.0.2@2"] != "curl" || got["172.17.0.2"] != "" {
		t.Errorf("programs by client: %v", got)
	}
}
