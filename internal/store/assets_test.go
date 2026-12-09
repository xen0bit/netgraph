package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/agent"
	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/testutil"
)

func assetsByID(t *testing.T, st *Store) map[string]model.Asset {
	t.Helper()
	list, err := st.Assets(context.Background(), siteWindow())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]model.Asset{}
	for _, a := range list {
		out[a.ID] = a
	}
	return out
}

// A phone's private MAC a person said is the phone joins its asset; one only
// suggested stays its own.
func TestAssetsFollowAnsweredLinks(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	home := newSiteSensor(t, st, "home", "", "aa:00:00:00:00:01", "192.168.1.1/24")
	home.send(home.flow(1, "192.168.1.10", "3c:22:fb:00:00:10", "93.184.216.34", at),
		home.flow(2, "192.168.1.11", "da:00:00:00:00:11", "93.184.216.34", at),
		home.flow(3, "192.168.1.12", "da:00:00:00:00:12", "93.184.216.34", at))
	if err := st.DecideLink(ctx, "da:00:00:00:00:11", "3c:22:fb:00:00:10", LinkSame); err != nil {
		t.Fatal(err)
	}
	got := assetsByID(t, st)
	phone := got[model.EntityID(model.KindDevice, "3c:22:fb:00:00:10")]
	if !slices.Equal(phone.MACs, []string{"3c:22:fb:00:00:10", "da:00:00:00:00:11"}) {
		t.Errorf("the phone's MACs: %v", phone.MACs)
	}
	if _, ok := got[model.EntityID(model.KindDevice, "da:00:00:00:00:11")]; ok {
		t.Error("the linked private MAC is an asset of its own too")
	}
	if _, ok := got[model.EntityID(model.KindDevice, "da:00:00:00:00:12")]; !ok {
		t.Error("an unlinked private MAC is no asset")
	}
	if !slices.Contains(phone.Coverage, "network") || !slices.Equal(phone.Sites, []string{"default"}) {
		t.Errorf("phone: %+v", phone)
	}
}

// A host agent is the device its sockets matched; one behind NAT, whose
// sockets name addresses the sensor never saw, names none.
func TestAssetsAgentsByEvidence(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	home := newSiteSensor(t, st, "home", "", "aa:00:00:00:00:01", "192.168.1.1/24")
	home.send(home.flow(1, "192.168.1.10", "3c:22:fb:00:00:10", "93.184.216.34", at))
	ms := func(t time.Time) int64 { return t.UnixMilli() }
	if err := st.RegisterAgent(ctx, &agent.Hello{Name: "laptop", Host: "laptop.lan"}, "b"); err != nil {
		t.Fatal(err)
	}
	for _, b := range []*agent.Batch{
		{Version: agent.Version, Agent: "laptop", Boot: "b", Seq: 1, Connections: []agent.Connection{{Key: "c", Proto: "tcp",
			LocalIP: "192.168.1.10", LocalPort: 40001, RemoteIP: "93.184.216.34", RemotePort: 443, Direction: "out", PID: 7, App: "curl",
			FirstSeen: ms(at), LastSeen: ms(at.Add(10 * time.Second))}}},
		{Version: agent.Version, Agent: "container", Boot: "b", Seq: 1, Connections: []agent.Connection{{Key: "c", Proto: "tcp",
			LocalIP: "172.17.0.5", LocalPort: 40001, RemoteIP: "93.184.216.34", RemotePort: 443, Direction: "out", PID: 8, App: "wget",
			FirstSeen: ms(at), LastSeen: ms(at.Add(10 * time.Second))}}},
	} {
		if _, err := st.IngestAgentBatch(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	got := assetsByID(t, st)
	laptop := got[model.EntityID(model.KindDevice, "3c:22:fb:00:00:10")]
	if laptop.Agent != "laptop" || laptop.Host != "laptop.lan" || !slices.Contains(laptop.Coverage, "agent") {
		t.Errorf("laptop: %+v", laptop)
	}
	for _, a := range got {
		if a.Agent == "container" {
			t.Errorf("the agent behind NAT named %s", a.ID)
		}
	}
	router := got[model.EntityID(model.KindDevice, "aa:00:00:00:00:01")]
	if router.ID != "" && router.Sensor != "home" {
		t.Errorf("router: %+v", router)
	}
}

// A laptop with its vendor's MAC is one asset at both sites it was at.
func TestAssetsRoamingLaptop(t *testing.T) {
	st := openSites(t)
	at := testutil.Base.Add(time.Minute)
	home := newSiteSensor(t, st, "home", "", "aa:00:00:00:00:01", "192.168.1.1/24")
	office := newSiteSensor(t, st, "office", "office", "aa:00:00:00:00:02", "10.20.0.1/16")
	home.send(home.flow(1, "192.168.1.10", "3c:22:fb:00:00:10", "93.184.216.34", at))
	office.send(office.flow(1, "10.20.0.50", "3c:22:fb:00:00:10", "93.184.216.34", at.Add(time.Hour)))
	laptop := assetsByID(t, st)[model.EntityID(model.KindDevice, "3c:22:fb:00:00:10")]
	if !slices.Equal(laptop.Sites, []string{"default", "office"}) {
		t.Errorf("sites: %v", laptop.Sites)
	}
	if !slices.Equal(laptop.IPs, []string{"10.20.0.50@2", "192.168.1.10"}) {
		t.Errorf("addresses: %v", laptop.IPs)
	}
}
