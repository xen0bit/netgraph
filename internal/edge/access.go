package edge

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

// Access policy at the edge (edgeconf.Access), enforced by evidence.
//
// The edge owns one nftables table, inet netgraph_edge, and replaces it whole
// whenever the policy or the set of running listeners changes. Traffic a
// listener's TUN brings in goes through that listener's chain: its rules in
// order, then its default. Each rule matches source addresses from a set, and
// a set holds the inner addresses of the sessions open now whose user the rule
// names -- the identity the protocol's handshake proved. An address enters a
// rule's set when its session opens and leaves when it closes, so an address
// nobody proved holding gets the default, and so does one whose session ended.
//
// The table is built only from parsed values: prefixes, port numbers, and
// interface names that match a strict pattern. Nothing from the network, and
// no string from the bundle but the ones Validate parsed, is written into it.
// It covers traffic forwarded from a tunnel, not traffic to the edge itself,
// and established connections keep going when a rule changes. The edge removes
// the table when no listener has a policy, and when it stops.

// TableName is the one table the edge's access policy lives in.
const TableName = "netgraph_edge"

// Firewall applies the access table. NFT is the real one.
type Firewall interface {
	Replace(script string) error // atomically replace the table with script
	Add(set string, prefixes []netip.Prefix) error
	Del(set string, prefixes []netip.Prefix) error
	Remove() error // delete the table, if it is there
}

var ifaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

type openSession struct {
	user  string
	addrs []netip.Prefix
}

// access is the edge's policy, the listeners it applies to, the sessions it
// is enforced from, and the firewall that does it. Its methods are safe to
// call from the supervisor's hooks and the session hooks at once.
type access struct {
	mu        sync.Mutex
	fw        Firewall
	log       *slog.Logger
	policy    map[string]edgeconf.Access
	tuns      map[string]string
	open      map[string]map[uint64]openSession
	sets      map[string][][2]string // listener -> per rule: its v4 and v6 set names
	installed bool
	warned    bool
}

func newAccess(fw Firewall, log *slog.Logger) *access {
	return &access{fw: fw, log: log, policy: map[string]edgeconf.Access{}, tuns: map[string]string{},
		open: map[string]map[uint64]openSession{}, sets: map[string][][2]string{}}
}

func (a *access) setPolicy(p map[string]edgeconf.Access) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.policy = maps.Clone(p)
	if a.policy == nil {
		a.policy = map[string]edgeconf.Access{}
	}
	return a.applyLocked()
}

func (a *access) listenerUp(name, tun string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tuns[name] = tun
	if _, ok := a.policy[name]; ok {
		a.reportLocked(a.applyLocked())
	}
}

func (a *access) listenerDown(name, tun string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tuns[name] != tun {
		return // a newer generation of the listener has it
	}
	delete(a.tuns, name)
	delete(a.open, name)
	if _, ok := a.policy[name]; ok {
		a.reportLocked(a.applyLocked())
	}
}

func (a *access) sessionOpen(listener string, id uint64, user string, addrs []netip.Prefix) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.open[listener] == nil {
		a.open[listener] = map[uint64]openSession{}
	}
	s := openSession{user: user, addrs: slices.Clone(addrs)}
	a.open[listener][id] = s
	a.elementsLocked(listener, s, a.fwAdd)
}

func (a *access) sessionClose(listener string, id uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.open[listener][id]
	if !ok {
		return
	}
	delete(a.open[listener], id)
	a.elementsLocked(listener, s, a.fwDel)
}

// close removes the table: the edge is stopping, and its policy goes with it.
func (a *access) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.installed && a.fw != nil {
		a.reportLocked(a.fw.Remove())
		a.installed = false
	}
}

func (a *access) fwAdd(set string, p []netip.Prefix) error { return a.fw.Add(set, p) }
func (a *access) fwDel(set string, p []netip.Prefix) error { return a.fw.Del(set, p) }

// elementsLocked adds or removes one session's addresses in the sets of the
// rules on its listener that name its user.
func (a *access) elementsLocked(listener string, s openSession, op func(string, []netip.Prefix) error) {
	if a.fw == nil || !a.installed {
		return
	}
	pol, ok := a.policy[listener]
	sets := a.sets[listener]
	if !ok || len(sets) != len(pol.Rules) {
		return
	}
	v4, v6 := splitFamilies(s.addrs)
	for i, r := range pol.Rules {
		if !names(r, s.user) {
			continue
		}
		if len(v4) > 0 {
			a.reportLocked(op(sets[i][0], v4))
		}
		if len(v6) > 0 {
			a.reportLocked(op(sets[i][1], v6))
		}
	}
}

func (a *access) reportLocked(err error) {
	if err != nil {
		a.log.Error("edge: access policy: the firewall refused a change", "err", err)
	}
}

// applyLocked replaces the table with what the policy, the running listeners
// and the open sessions say now, or removes it when no running listener has
// a policy.
func (a *access) applyLocked() error {
	script, sets := render(a.policy, a.tuns, a.open)
	a.sets = sets
	if a.fw == nil {
		if len(sets) > 0 && !a.warned {
			a.warned = true
			a.log.Error("edge: listeners have an access policy, but this edge has no firewall to enforce it with (-no-hostnet)")
		}
		return nil
	}
	if script == "" {
		if a.installed {
			a.installed = false
			return a.fw.Remove()
		}
		return nil
	}
	if err := a.fw.Replace(script); err != nil {
		return err
	}
	a.installed = true
	return nil
}

// names reports whether rule r applies to a session of user.
func names(r edgeconf.AccessRule, user string) bool {
	return slices.Contains(r.Users, "*") || slices.Contains(r.Users, user)
}

func splitFamilies(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() || p.Addr().Is4In6() {
			v4 = append(v4, netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), 32)).Masked())
		} else {
			v6 = append(v6, p.Masked())
		}
	}
	return v4, v6
}

func prefixList(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// render is the table for a policy, the listeners' TUNs and the open sessions,
// and each rule's set names. It is a pure function of parsed values: the
// policy passed edgeconf's Validate, and a TUN name is used only if it is an
// interface name. "" means no table.
func render(policy map[string]edgeconf.Access, tuns map[string]string, open map[string]map[uint64]openSession) (string, map[string][][2]string) {
	var b strings.Builder
	var jumps []string
	sets := map[string][][2]string{}
	idx := 0
	for _, name := range slices.Sorted(maps.Keys(policy)) {
		tun, ok := tuns[name]
		if !ok || !ifaceName.MatchString(tun) {
			continue
		}
		pol := policy[name]
		chain := fmt.Sprintf("l%d", idx)
		idx++
		var rules []string
		ruleSets := make([][2]string, len(pol.Rules))
		for i, r := range pol.Rules {
			s4, s6 := fmt.Sprintf("%s_r%d_4", chain, i), fmt.Sprintf("%s_r%d_6", chain, i)
			ruleSets[i] = [2]string{s4, s6}
			var e4, e6 []netip.Prefix
			for _, id := range slices.Sorted(maps.Keys(open[name])) {
				if s := open[name][id]; names(r, s.user) {
					v4, v6 := splitFamilies(s.addrs)
					e4, e6 = append(e4, v4...), append(e6, v6...)
				}
			}
			for _, set := range []struct {
				name, typ string
				elems     []netip.Prefix
			}{{s4, "ipv4_addr", e4}, {s6, "ipv6_addr", e6}} {
				fmt.Fprintf(&b, "\tset %s { type %s; flags interval; auto-merge;", set.name, set.typ)
				if len(set.elems) > 0 {
					fmt.Fprintf(&b, " elements = %s;", prefixList(set.elems))
				}
				b.WriteString(" }\n")
			}
			rules = append(rules, ruleLines(r, s4, s6)...)
		}
		sets[name] = ruleSets
		fmt.Fprintf(&b, "\tchain %s {\n\t\tct state established,related accept\n", chain)
		for _, l := range rules {
			fmt.Fprintf(&b, "\t\t%s\n", l)
		}
		if pol.Default == "deny" {
			b.WriteString("\t\tdrop\n")
		}
		b.WriteString("\t}\n")
		jumps = append(jumps, fmt.Sprintf("\t\tiifname %q jump %s\n", tun, chain))
	}
	if len(jumps) == 0 {
		return "", sets
	}
	var out strings.Builder
	fmt.Fprintf(&out, "table inet %s\ndelete table inet %s\ntable inet %s {\n", TableName, TableName, TableName)
	out.WriteString(b.String())
	out.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -1; policy accept;\n")
	for _, j := range jumps {
		out.WriteString(j)
	}
	out.WriteString("\t}\n}\n")
	return out.String(), sets
}

// ruleLines is one access rule as nft rules: one per address family it has
// destinations in, times one per protocol it names.
func ruleLines(r edgeconf.AccessRule, s4, s6 string) []string {
	verdict := "drop"
	if r.Action == "allow" {
		verdict = "accept"
	}
	var to4, to6 []netip.Prefix
	for _, t := range r.To {
		p, err := netip.ParsePrefix(t)
		if err != nil {
			continue // Validate refused it already
		}
		p = p.Masked()
		if p.Addr().Is4() {
			to4 = append(to4, p)
		} else {
			to6 = append(to6, p)
		}
	}
	var tcp, udp []string
	icmp := false
	for _, ps := range r.Ports {
		p, err := edgeconf.ParsePort(ps)
		if err != nil {
			continue
		}
		rng := fmt.Sprint(p.From)
		if p.To != p.From {
			rng = fmt.Sprintf("%d-%d", p.From, p.To)
		}
		switch p.Proto {
		case "tcp":
			tcp = append(tcp, rng)
		case "udp":
			udp = append(udp, rng)
		case "icmp":
			icmp = true
		}
	}
	var l4 []func(v6 bool) string
	if len(r.Ports) == 0 {
		l4 = append(l4, func(bool) string { return "" })
	}
	if len(tcp) > 0 {
		l4 = append(l4, func(bool) string { return " meta l4proto tcp th dport { " + strings.Join(tcp, ", ") + " }" })
	}
	if len(udp) > 0 {
		l4 = append(l4, func(bool) string { return " meta l4proto udp th dport { " + strings.Join(udp, ", ") + " }" })
	}
	if icmp {
		l4 = append(l4, func(v6 bool) string {
			if v6 {
				return " meta l4proto ipv6-icmp"
			}
			return " meta l4proto icmp"
		})
	}
	var out []string
	if len(to4) > 0 {
		for _, f := range l4 {
			out = append(out, fmt.Sprintf("ip saddr @%s ip daddr %s%s %s", s4, prefixList(to4), f(false), verdict))
		}
	}
	if len(to6) > 0 {
		for _, f := range l4 {
			out = append(out, fmt.Sprintf("ip6 saddr @%s ip6 daddr %s%s %s", s6, prefixList(to6), f(true), verdict))
		}
	}
	return out
}

// NFT is the Firewall that runs nft(8).
type NFT struct{}

func (NFT) run(stdin string, args ...string) error {
	cmd := exec.Command("nft", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Replace loads script, which deletes and recreates the table, in one
// transaction: nft applies a file all or nothing.
func (n NFT) Replace(script string) error { return n.run(script, "-f", "-") }

func (n NFT) Add(set string, ps []netip.Prefix) error {
	return n.run("", "add", "element", "inet", TableName, set, prefixList(ps))
}

func (n NFT) Del(set string, ps []netip.Prefix) error {
	return n.run("", "delete", "element", "inet", TableName, set, prefixList(ps))
}

func (n NFT) Remove() error {
	err := n.run("", "delete", "table", "inet", TableName)
	if err != nil && strings.Contains(err.Error(), "No such file") {
		return nil
	}
	return err
}

var _ Firewall = NFT{}
