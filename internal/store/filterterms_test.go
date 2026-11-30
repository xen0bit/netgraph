package store

import (
	"context"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/agent"
	"github.com/xen0bit/netgraph/internal/graph"
	"github.com/xen0bit/netgraph/internal/model"
)

// Every node on the map can be a filter: a program by the sockets its agent
// reported for it, a sensor by what it recorded, a fingerprint by the
// connections that sent it; and any term can leave things out instead. If
// this fails, "Filter to this" shows the wrong traffic, or none.
func TestFilterTermsForEveryNode(t *testing.T) {
	ctx := context.Background()
	st, at := inboundStore(t, Config{})
	ms := func(d time.Duration) int64 { return at.Add(d).UnixMilli() }
	if _, err := st.IngestAgentBatch(ctx, &agent.Batch{Version: agent.Version, Agent: "web-agent", Boot: "b", Seq: 1,
		Connections: []agent.Connection{
			{Key: "in", Proto: "tcp6", LocalIP: webIP.String(), LocalPort: 443, RemoteIP: visitor.String(), RemotePort: 51234,
				Direction: "in", PID: 80, App: "nginx", FirstSeen: ms(5 * time.Second), LastSeen: ms(5 * time.Second)},
			{Key: "out", Proto: "tcp", LocalIP: webIP.String(), LocalPort: 40001, RemoteIP: upstream.String(), RemotePort: 443,
				Direction: "out", PID: 99, App: "python3", FirstSeen: ms(10 * time.Second), LastSeen: ms(70 * time.Second)},
		}}); err != nil {
		t.Fatal(err)
	}
	win := model.Filter{From: at, To: at.Add(time.Hour)}
	all, err := st.Flows(ctx, win)
	if err != nil || len(all) < 3 {
		t.Fatalf("%d flows, %v", len(all), err)
	}
	ports := func(f model.Filter) []int {
		t.Helper()
		f.From, f.To = win.From, win.To
		fl, err := st.Flows(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []int
		for _, x := range fl {
			out = append(out, x.RemotePort)
		}
		slices.Sort(out)
		return out
	}
	dev := model.EntityID(model.KindDevice, webMAC)
	nginx := graph.ProcessID(dev, "nginx")[len("process:"):]
	if got := ports(model.Filter{Process: nginx}); !slices.Equal(got, []int{51234}) {
		t.Errorf("process:nginx = %v", got)
	}
	if got := ports(model.Filter{Process: graph.ProcessID(dev, "python3")[len("process:"):]}); !slices.Equal(got, []int{443}) {
		t.Errorf("process:python3 = %v", got)
	}
	if got := ports(model.Filter{Process: dev[len("device:"):] + "/nothing"}); len(got) != 0 {
		t.Errorf("a program with no sockets = %v", got)
	}
	if got := ports(model.Filter{JA4: "t13d_visitor"}); !slices.Equal(got, []int{51234}) {
		t.Errorf("ja4 = %v", got)
	}
	if got := ports(model.Filter{Sensor: "web"}); len(got) != len(all) {
		t.Errorf("sensor:web = %v of %d", got, len(all))
	}
	if got := ports(model.Filter{Sensor: "elsewhere"}); len(got) != 0 {
		t.Errorf("another sensor = %v", got)
	}
	// Leaving out: every flow but nginx's, and a NULL network isn't a match.
	if got := ports(model.Filter{Not: &model.Filter{Process: nginx}}); len(got) != len(all)-1 || slices.Contains(got, 51234) {
		t.Errorf("-process:nginx = %v", got)
	}
	if got := ports(model.Filter{Not: &model.Filter{ASN: 64496}}); len(got) != len(all) {
		t.Errorf("-asn on unknown networks = %v", got)
	}
	if got := ports(model.Filter{Not: &model.Filter{JA4: "t13d_visitor", Port: 443}}); slices.Contains(got, 51234) || slices.Contains(got, 443) {
		t.Errorf("either term leaves a flow out: %v", got)
	}
	// The graph and the summary answer the same filter.
	s, err := st.Summary(ctx, model.Filter{From: win.From, To: win.To, Process: nginx})
	if err != nil || s.Flows != 1 {
		t.Errorf("summary = %+v, %v", s, err)
	}
	if _, err := st.Graph(ctx, model.Filter{From: win.From, To: win.To, Not: &model.Filter{Sensor: "web"}}, model.DefaultGraphOptions); err != nil {
		t.Errorf("graph: %v", err)
	}
}

// The terms survive the URL both ways, negation included, and nonsense is
// refused rather than read as no filter.
func TestFilterTermsRoundTrip(t *testing.T) {
	f := model.Filter{Process: "device:aa:bb:cc:00:00:01/curl", User: "alice", Session: 7, Sensor: "router", JA4: "t13d",
		Not: &model.Filter{Domain: "*.example.com", Port: 443}}
	got, err := model.ParseFilter(f.Values(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.Process != f.Process || got.User != f.User || got.Session != 7 || got.Sensor != f.Sensor || got.JA4 != f.JA4 ||
		got.Not == nil || got.Not.Domain != "*.example.com" || got.Not.Port != 443 {
		t.Errorf("%+v %+v", got, got.Not)
	}
	for _, bad := range []string{"process=curl", "session=x", "session=-1", "not_port=99999", "not_dir=up"} {
		v, _ := url.ParseQuery(bad)
		if _, err := model.ParseFilter(v, time.Now()); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
