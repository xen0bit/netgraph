package edge

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

type fakeFirewall struct {
	mu      sync.Mutex
	scripts []string
	ops     []string
	removed int
}

func (f *fakeFirewall) Replace(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts = append(f.scripts, s)
	return nil
}
func (f *fakeFirewall) Add(set string, p []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, fmt.Sprintf("add %s %s", set, prefixList(p)))
	return nil
}
func (f *fakeFirewall) Del(set string, p []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, fmt.Sprintf("del %s %s", set, prefixList(p)))
	return nil
}
func (f *fakeFirewall) Remove() error { f.mu.Lock(); f.removed++; f.mu.Unlock(); return nil }

func (f *fakeFirewall) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.scripts) == 0 {
		return ""
	}
	return f.scripts[len(f.scripts)-1]
}

func hosts(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range s {
		out = append(out, netip.PrefixFrom(netip.MustParseAddr(a), netip.MustParseAddr(a).BitLen()))
	}
	return out
}

var carolOnly = edgeconf.Access{Default: "deny", Rules: []edgeconf.AccessRule{
	{Action: "allow", Users: []string{"carol"}, To: []string{"10.78.0.30/32", "2001:db8::/32"}, Ports: []string{"tcp/5203", "tcp/8000-8100", "icmp"}},
	{Action: "deny", Users: []string{"*"}, To: []string{"10.78.0.20/32"}},
	{Action: "allow", Users: []string{"*"}, To: []string{"10.78.0.0/24"}, Ports: []string{"udp/53"}},
}}

// A listener's policy becomes its own chain: rules in order, then its
// default, matching source addresses from sets that hold the sessions whose
// user each rule names. Values come out as parsed -- prefixes masked, ports
// as numbers -- and a TUN that isn't an interface name gets no rule at all.
func TestAccessRendersAListenersPolicyAsItsChain(t *testing.T) {
	open := map[string]map[uint64]openSession{"ssl": {
		1: {user: "carol", addrs: hosts("10.12.12.2", "fd00::2")},
		2: {user: "dave", addrs: hosts("10.12.12.3")},
	}}
	script, sets := render(map[string]edgeconf.Access{"ssl": carolOnly}, map[string]string{"ssl": "ac-ssl"}, open)
	for _, want := range []string{
		"table inet netgraph_edge\ndelete table inet netgraph_edge\ntable inet netgraph_edge {",
		"set l0_r0_4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.12.12.2/32 }; }",
		"set l0_r0_6 { type ipv6_addr; flags interval; auto-merge; elements = { fd00::2/128 }; }",
		"set l0_r1_4 { type ipv4_addr; flags interval; auto-merge; elements = { 10.12.12.2/32, 10.12.12.3/32 }; }",
		"ip saddr @l0_r0_4 ip daddr { 10.78.0.30/32 } meta l4proto tcp th dport { 5203, 8000-8100 } accept",
		"ip saddr @l0_r0_4 ip daddr { 10.78.0.30/32 } meta l4proto icmp accept",
		"ip6 saddr @l0_r0_6 ip6 daddr { 2001:db8::/32 } meta l4proto ipv6-icmp accept",
		"ip saddr @l0_r1_4 ip daddr { 10.78.0.20/32 } drop",
		"ip saddr @l0_r2_4 ip daddr { 10.78.0.0/24 } meta l4proto udp th dport { 53 } accept",
		"\t\tdrop\n\t}",
		"type filter hook forward priority -1; policy accept;",
		`iifname "ac-ssl" jump l0`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the table lacks %q:\n%s", want, script)
		}
	}
	if len(sets["ssl"]) != 3 || sets["ssl"][0] != [2]string{"l0_r0_4", "l0_r0_6"} {
		t.Errorf("set names: %v", sets)
	}
	// A rule's order is its precedence: the deny for the server comes before
	// the allow for the whole subnet.
	if strings.Index(script, "@l0_r1_4") > strings.Index(script, "@l0_r2_4 ip daddr") {
		t.Error("rules are out of order")
	}

	if s, _ := render(map[string]edgeconf.Access{"ssl": carolOnly}, map[string]string{"ssl": `ac"; flush ruleset; "`}, open); s != "" {
		t.Errorf("a TUN that isn't an interface name made it into the table:\n%s", s)
	}
	if s, _ := render(map[string]edgeconf.Access{"ssl": carolOnly}, map[string]string{}, open); s != "" {
		t.Error("a table for a listener that isn't running")
	}
}

// Enforcement follows the evidence: a session's addresses join the sets of
// the rules naming its user when it opens, and leave when it closes; a
// listener's policy is in force from before its server serves; and the table
// goes when no running listener has a policy, and when the edge stops.
func TestAccessFollowsSessionsInAndOut(t *testing.T) {
	fw := &fakeFirewall{}
	a := newAccess(fw, slog.Default())
	if err := a.setPolicy(map[string]edgeconf.Access{"ssl": carolOnly}); err != nil {
		t.Fatal(err)
	}
	if len(fw.scripts) != 0 {
		t.Fatal("a table before the listener runs")
	}
	a.listenerUp("ssl", "ac-ssl")
	if !strings.Contains(fw.last(), `iifname "ac-ssl" jump l0`) {
		t.Fatalf("no table once the listener runs: %q", fw.last())
	}
	a.sessionOpen("ssl", 7, "carol", hosts("10.12.12.2"))
	a.sessionOpen("ssl", 8, "dave", hosts("10.12.12.3"))
	a.sessionClose("ssl", 7)
	want := []string{
		"add l0_r0_4 { 10.12.12.2/32 }", "add l0_r1_4 { 10.12.12.2/32 }", "add l0_r2_4 { 10.12.12.2/32 }",
		"add l0_r1_4 { 10.12.12.3/32 }", "add l0_r2_4 { 10.12.12.3/32 }",
		"del l0_r0_4 { 10.12.12.2/32 }", "del l0_r1_4 { 10.12.12.2/32 }", "del l0_r2_4 { 10.12.12.2/32 }",
	}
	if strings.Join(fw.ops, "\n") != strings.Join(want, "\n") {
		t.Errorf("firewall changes:\n%s\nwant:\n%s", strings.Join(fw.ops, "\n"), strings.Join(want, "\n"))
	}

	// A new policy is rebuilt with the sessions open now: dave's address
	// arrives in the replacement, not by an add after it.
	strict := edgeconf.Access{Default: "deny", Rules: []edgeconf.AccessRule{{Action: "allow", Users: []string{"dave"}, To: []string{"10.78.0.0/24"}}}}
	if err := a.setPolicy(map[string]edgeconf.Access{"ssl": strict}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fw.last(), "elements = { 10.12.12.3/32 }") {
		t.Errorf("the rebuilt table lacks dave's open session:\n%s", fw.last())
	}

	a.listenerDown("ssl", "some-older-tun") // a stale stop for an older generation
	if fw.removed != 0 {
		t.Fatal("a stale stop removed the table")
	}
	a.listenerDown("ssl", "ac-ssl")
	if fw.removed != 1 {
		t.Fatalf("the table stayed after its only listener stopped (removed %d)", fw.removed)
	}
	a.listenerUp("ssl", "ac-ssl")
	a.close()
	if fw.removed != 2 {
		t.Fatalf("the table stayed after the edge stopped (removed %d)", fw.removed)
	}
}
