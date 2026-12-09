package store

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/testutil"
	"github.com/xen0bit/netgraph/internal/wire"
)

// site: narrows flows, devices and lookups to what one site recorded, by
// the site's name or its id, and -site: leaves it out.
func TestSiteFilter(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	a := newSiteSensor(t, st, "hetzner", "", "02:42:ac:11:00:01", "172.17.0.1/16")
	b := newSiteSensor(t, st, "homelab", "homelab", "02:42:ac:11:00:01", "172.17.0.1/16")
	a.send(a.flow(1, "172.17.0.2", "02:42:ac:11:00:02", "93.184.216.34", at))
	b.send(b.flow(1, "172.17.0.2", "02:42:ac:11:00:02", "93.184.216.34", at),
		b.flow(2, "172.17.0.3", "02:42:ac:11:00:03", "93.184.216.34", at))

	clients := func(f model.Filter) map[string]bool {
		t.Helper()
		flows, err := st.Flows(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, fl := range flows {
			out[fl.ClientIP] = true
		}
		return out
	}
	for _, term := range []string{"homelab", "2"} {
		f := siteWindow()
		f.Site = term
		if got := clients(f); len(got) != 2 || !got["172.17.0.2@2"] || !got["172.17.0.3@2"] {
			t.Errorf("site:%s flows: %v", term, got)
		}
	}
	f := siteWindow()
	f.Site = "default"
	if got := clients(f); len(got) != 1 || !got["172.17.0.2"] {
		t.Errorf("site:default flows: %v", got)
	}
	f = siteWindow()
	f.Not = &model.Filter{Site: "homelab"}
	if got := clients(f); len(got) != 1 || !got["172.17.0.2"] {
		t.Errorf("-site:homelab flows: %v", got)
	}
	f = siteWindow()
	f.Site = "nowhere"
	if got := clients(f); len(got) != 0 {
		t.Errorf("site:nowhere flows: %v", got)
	}
	// A bare private address is at every site; one with its site, at one.
	f = siteWindow()
	f.IP = "172.17.0.2"
	if got := clients(f); len(got) != 2 {
		t.Errorf("ip:172.17.0.2 flows: %v", got)
	}
	f.IP = "172.17.0.2@2"
	if got := clients(f); len(got) != 1 || !got["172.17.0.2@2"] {
		t.Errorf("ip:172.17.0.2@2 flows: %v", got)
	}

	f = siteWindow()
	f.Site = "homelab"
	devs, err := st.Devices(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	var macs []string
	for _, d := range devs {
		if d.Site != 2 {
			t.Errorf("%s: site %d", d.MAC, d.Site)
		}
		if d.Label == "" || d.Label[len(d.Label)-2:] == "@2" {
			t.Errorf("%s: label %q carries the key's site", d.MAC, d.Label)
		}
		macs = append(macs, d.MAC)
	}
	if len(macs) != 2 {
		t.Errorf("site:homelab devices: %v", macs)
	}
}

// A new site learns its own first day: the devices it finds then didn't
// join, while the ones after it did.
func TestNewSiteLearns(t *testing.T) {
	ctx := context.Background()
	// A sensor's first report is the server's time.
	now := testutil.Base.Add(time.Hour)
	st, err := Open(filepath.Join(t.TempDir(), "ng.db"), Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a := newSiteSensor(t, st, "home", "", "aa:00:00:00:00:01", "192.168.1.1/24")
	a.send(a.flow(1, "192.168.1.10", "aa:00:00:00:00:10", "93.184.216.34", testutil.Base.Add(time.Minute)))

	onboard := testutil.Base.Add(72 * time.Hour)
	now = onboard
	id, err := st.PutSite(ctx, Site{Name: "office"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AssignSite(ctx, SiteSensor, "office", id); err != nil {
		t.Fatal(err)
	}
	b := &siteSensor{t: t, st: st, name: "office", router: "ba:00:00:00:00:01", lan: netip.MustParsePrefix("192.168.1.1/24")}
	b.send(wire.Event{Type: wire.TypeHello, TS: onboard, Hello: &wire.Hello{Name: "office", Version: "test",
		Interfaces: []wire.Interface{{Name: "eth0", MAC: b.router, Prefixes: []netip.Prefix{b.lan}}}}})
	b.send(b.flow(1, "192.168.1.20", "ba:00:00:00:00:20", "93.184.216.34", onboard.Add(time.Hour)))
	now = onboard.Add(30 * time.Hour)
	b.send(b.flow(2, "192.168.1.21", "ba:00:00:00:00:21", "93.184.216.34", onboard.Add(30*time.Hour)))
	now = onboard.Add(48 * time.Hour)

	rep, err := st.Anomalies(ctx, model.Filter{From: onboard, To: onboard.Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	var joined []string
	for _, x := range rep.Anomalies {
		if x.Kind == model.AnomalyNewDevice {
			joined = append(joined, x.Device)
		}
	}
	if len(joined) != 1 || joined[0] != model.EntityID(model.KindDevice, "ba:00:00:00:00:21@2") {
		t.Errorf("new devices: %v", joined)
	}
	rep, err = st.Anomalies(ctx, model.Filter{From: onboard, To: onboard.Add(48 * time.Hour), Site: "default"})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rep.Anomalies {
		if x.Kind == model.AnomalyNewDevice {
			t.Errorf("site:default has %s", x.Summary)
		}
	}
}

// A person names a device at another site by its key; the same made-up MAC
// at the default site keeps its own name. A vendor's MAC has no site.
func TestLabelAtSite(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	a := newSiteSensor(t, st, "hetzner", "", "02:42:ac:11:00:01", "172.17.0.1/16")
	b := newSiteSensor(t, st, "homelab", "homelab", "02:42:ac:11:00:01", "172.17.0.1/16")
	a.send(a.flow(1, "172.17.0.2", "02:42:ac:11:00:02", "93.184.216.34", at))
	b.send(b.flow(1, "172.17.0.2", "02:42:ac:11:00:02", "93.184.216.34", at))
	if err := st.SetDeviceLabel(ctx, "02:42:AC:11:00:02@2", "homelab-web"); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{}
	devs, err := st.Devices(ctx, siteWindow())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		labels[d.MAC] = d.Label
	}
	if labels["02:42:ac:11:00:02@2"] != "homelab-web" || labels["02:42:ac:11:00:02"] == "homelab-web" {
		t.Errorf("labels: %v", labels)
	}
	if k, ok := deviceKey("3c:22:fb:01:02:03@2"); !ok || k != "3c:22:fb:01:02:03" {
		t.Errorf("a vendor's MAC at a site: %q %v", k, ok)
	}
}
