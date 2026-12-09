package store

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/wire"
)

// localNets decides which addresses are on a site's LAN: the private and
// link-local ranges, plus every prefix its sensors reported on their capture
// interfaces (which covers a LAN with public IPv6) and the prefixes a person
// gave the site.
type localNets struct {
	mu       sync.RWMutex
	prefixes map[string][]netip.Prefix // by sensor
	// own is each sensor's interface MACs and the addresses those
	// interfaces hold. A router forwards other subnets' packets under its
	// own MAC, so that MAC is evidence only for these addresses.
	own map[string]map[string][]netip.Addr // sensor -> MAC -> addresses
	// site is each sensor's site; declared the prefixes a person gave each site.
	site     map[string]int64
	declared map[int64][]netip.Prefix
}

var defaultLocal = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT, and Tailscale-style overlays
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func newLocalNets() *localNets {
	return &localNets{prefixes: map[string][]netip.Prefix{}, own: map[string]map[string][]netip.Addr{},
		site: map[string]int64{}, declared: map[int64][]netip.Prefix{}}
}

// reset forgets every sensor's prefixes, so a rolled-back hello cannot keep
// classifying traffic until the next restart.
func (n *localNets) reset() {
	n.mu.Lock()
	n.prefixes = map[string][]netip.Prefix{}
	n.own = map[string]map[string][]netip.Addr{}
	n.site = map[string]int64{}
	n.declared = map[int64][]netip.Prefix{}
	n.mu.Unlock()
}

func (n *localNets) addHello(sensor string, site int64, h *wire.Hello) {
	var ps []netip.Prefix
	own := map[string][]netip.Addr{}
	for _, ifc := range h.Interfaces {
		if hw, err := net.ParseMAC(ifc.MAC); err == nil {
			addrs := own[hw.String()]
			for _, p := range ifc.Prefixes {
				addrs = append(addrs, p.Addr().Unmap())
			}
			own[hw.String()] = addrs
		}
		for _, p := range ifc.Prefixes {
			if p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			ps = append(ps, p.Masked())
		}
	}
	n.mu.Lock()
	n.prefixes[sensor] = ps
	n.own[sensor] = own
	n.site[sensor] = max(site, DefaultSite)
	n.mu.Unlock()
}

// siteOf is a sensor's site; the caller holds mu.
func (n *localNets) siteOf(sensor string) int64 {
	if s, ok := n.site[sensor]; ok {
		return s
	}
	return DefaultSite
}

// forwarded reports whether a packet from (or to) mac about address a was
// forwarded by a router at the site rather than sent by a: mac is one of its
// sensors' interface MACs and a is not an address the router holds. Hosts on
// a routed subnet (a VLAN, a VPN) reach the captured LAN under the router's
// MAC, which must not make them the router.
func (n *localNets) forwarded(site int64, mac string, a netip.Addr) bool {
	a = a.Unmap()
	n.mu.RLock()
	defer n.mu.RUnlock()
	router := false
	for sensor, macs := range n.own {
		if n.siteOf(sensor) != site {
			continue
		}
		addrs, ok := macs[mac]
		if !ok {
			continue
		}
		router = true
		if slices.Contains(addrs, a) {
			return false
		}
	}
	return router
}

// ownAddress reports whether a is an address held by one of a site's
// sensors' capture interfaces: the router itself, not a second DHCP server.
func (n *localNets) ownAddress(site int64, a netip.Addr) bool {
	a = a.Unmap()
	n.mu.RLock()
	defer n.mu.RUnlock()
	for sensor, macs := range n.own {
		if n.siteOf(sensor) != site {
			continue
		}
		for _, addrs := range macs {
			if slices.Contains(addrs, a) {
				return true
			}
		}
	}
	return false
}

// sitePrefixes calls fn with each prefix of a site until it returns true;
// the caller holds mu.
func (n *localNets) sitePrefixes(site int64, fn func(netip.Prefix) bool) bool {
	for sensor, ps := range n.prefixes {
		if n.siteOf(sensor) != site {
			continue
		}
		for _, p := range ps {
			if fn(p) {
				return true
			}
		}
	}
	for _, p := range n.declared[site] {
		if fn(p) {
			return true
		}
	}
	return false
}

// isLocal reports whether a is on a site's LAN: a private or link-local
// address, or in one of the site's prefixes.
func (n *localNets) isLocal(site int64, a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if inDefaultLocal(a) {
		return true
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.sitePrefixes(site, func(p netip.Prefix) bool { return p.Contains(a) })
}

func inDefaultLocal(a netip.Addr) bool {
	for _, p := range defaultLocal {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// scope is the site an address's key belongs to, as seen from site: 0 for
// one unique everywhere (anything outside the private and link-local
// ranges, a site's public IPv6 LAN included), else the site it was seen at,
// unless nothing on that site's own link said so (onLink: a MAC that sent it
// that isn't a router's) and exactly one other site holds a prefix covering
// it: then it's that site's, reached from here across a link.
func (n *localNets) scope(site int64, a netip.Addr, onLink bool) int64 {
	a = a.Unmap()
	if !a.IsValid() || !inDefaultLocal(a) {
		return 0
	}
	site = max(site, DefaultSite)
	if onLink {
		return site
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	contains := func(p netip.Prefix) bool { return p.Contains(a) }
	if n.sitePrefixes(site, contains) {
		return site
	}
	other := int64(0)
	sites := map[int64]bool{}
	for _, s := range n.site {
		sites[s] = true
	}
	for s := range n.declared {
		sites[s] = true
	}
	for s := range sites {
		if s == site || !n.sitePrefixes(s, contains) {
			continue
		}
		if other != 0 {
			return site // two sites could hold it: say nothing new
		}
		other = s
	}
	if other != 0 {
		return other
	}
	return site
}

// isBroadcast reports a subnet broadcast address of a site's prefix. With
// no prefix covering the address (an imported capture), a private address
// ending in .255 is taken to be one: a /24 LAN's broadcast.
func (n *localNets) isBroadcast(site int64, a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	covered := false
	if n.sitePrefixes(site, func(p netip.Prefix) bool {
		if p.Addr().Is4() && p.Bits() < 31 && p.Contains(a) {
			b := p.Addr().As4()
			host := uint32(1)<<(32-p.Bits()) - 1
			v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
			if netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}) == a {
				return true
			}
			covered = true
		}
		return false
	}) {
		return true
	}
	return !covered && a.IsPrivate() && a.As4()[3] == 255
}

// reloadNets rebuilds the local-network map from committed sensor hellos,
// after a failed batch may have applied one that did not commit, or sites
// changed.
func (s *Store) reloadNets(ctx context.Context) {
	s.nets.reset()
	if err := s.loadSensors(ctx); err != nil {
		s.log.Error("reload sensor prefixes", "err", err)
	}
}

func (s *Store) loadSensors(ctx context.Context) error {
	rows, err := s.r.QueryContext(ctx, `SELECT name, hello, site_id FROM sensors`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, hello string
		var site int64
		if err := rows.Scan(&name, &hello, &site); err != nil {
			return err
		}
		var h wire.Hello
		if json.Unmarshal([]byte(hello), &h) == nil {
			s.nets.addHello(name, site, &h)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	sites, err := s.r.QueryContext(ctx, `SELECT id, prefixes FROM sites`)
	if err != nil {
		return err
	}
	defer sites.Close()
	declared := map[int64][]netip.Prefix{}
	for sites.Next() {
		var id int64
		var prefixes string
		if err := sites.Scan(&id, &prefixes); err != nil {
			return err
		}
		var ps []netip.Prefix
		if json.Unmarshal([]byte(prefixes), &ps) == nil && len(ps) > 0 {
			declared[id] = ps
		}
	}
	s.nets.mu.Lock()
	s.nets.declared = declared
	s.nets.mu.Unlock()
	return sites.Err()
}

// addrKey is the key an address goes by when seen at site: see scope.
// Its base is the address as netgraph always wrote it.
func (n *localNets) addrKey(site int64, a netip.Addr, onLink bool) string {
	return model.ScopedKey(a.String(), n.scope(site, a, onLink))
}
