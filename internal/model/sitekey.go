package model

import (
	"net/netip"
	"strconv"
	"strings"
)

// Keys outside the default site.
//
// Two networks can number their hosts alike: every Docker host uses
// 172.17.0.0/16, and Docker derives its MACs from those addresses. So at any
// site but the default, a key for something only unique within a network (a
// private address, a locally administered MAC) carries the site's id as a
// suffix: "172.17.0.2@2", "02:42:ac:11:00:02@2". Keys at the default site,
// and keys for what is unique everywhere (public addresses, names, globally
// administered MACs), carry none, so a database from before sites keeps every
// key it had.

// ScopedKey is base at site: base itself at the default site (1) or for no
// site (0), else base@site.
func ScopedKey(base string, site int64) string {
	if site <= 1 {
		return base
	}
	return base + "@" + strconv.FormatInt(site, 10)
}

// SplitScopedKey undoes ScopedKey: the base and the site its suffix names,
// or the key and 0 when it carries none.
func SplitScopedKey(key string) (base string, site int64) {
	i := strings.LastIndexByte(key, '@')
	if i <= 0 || i == len(key)-1 {
		return key, 0
	}
	n, err := strconv.ParseInt(key[i+1:], 10, 64)
	if err != nil || n <= 1 || key[i+1] == '0' || key[i+1] == '+' {
		return key, 0
	}
	return key[:i], n
}

// ParseIPKey parses an address as a key holds it: "10.0.0.5" or "10.0.0.5@2".
// Never compare a key with a bare address: parse it.
func ParseIPKey(s string) (netip.Addr, int64, error) {
	base, site := SplitScopedKey(s)
	a, err := netip.ParseAddr(base)
	return a, site, err
}

// LocallyAdministered reports whether a MAC (in any form net.ParseMAC takes,
// already normalised or not) is a unicast address its device made up rather
// than one a vendor assigned: Docker, virtual machines, phones' private
// addresses. Those are unique only within a network.
func LocallyAdministered(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&0x02 != 0 && b&0x01 == 0
}

// Site is a network with its own address space: what's unique only within a
// network is keyed with its id outside the default site (ScopedKey).
type Site struct {
	ID       int64          `json:"id"`
	Name     string         `json:"name"`
	Prefixes []netip.Prefix `json:"prefixes"`
	Notes    string         `json:"notes,omitempty"`
	Created  int64          `json:"created,omitempty"`
	// Who is there now: sensors (edges included), host agents and clients.
	Sensors []string `json:"sensors"`
	Agents  []string `json:"agents"`
	Clients []string `json:"clients"`
}

// Asset is one real thing, as far as evidence says: a device, the private
// MACs a person said are it, and the host agent, machine, sensor and VPN
// identity proved to be on it.
type Asset struct {
	ID        string   `json:"id"` // its device's entity id
	Label     string   `json:"label"`
	MACs      []string `json:"macs"` // device keys: its own, then the private MACs a person linked
	Type      string   `json:"type,omitempty"`
	Owner     string   `json:"owner,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Vendor    string   `json:"vendor,omitempty"`
	Role      string   `json:"role,omitempty"`
	Sites     []string `json:"sites"` // where it was recorded in the window, by name
	IPs       []string `json:"ips,omitempty"`
	FirstSeen int64    `json:"first_seen"`
	LastSeen  int64    `json:"last_seen"`
	Bytes     uint64   `json:"bytes"`
	// Agent is the host agent whose sockets matched its connections, and
	// Host what that agent calls its host.
	Agent string `json:"agent,omitempty"`
	Host  string `json:"host,omitempty"`
	// Sensor is the sensor it is (a router's own interface), and Client the
	// netgraph-client machine whose roles report under that agent's or
	// sensor's name.
	Sensor string `json:"sensor,omitempty"`
	Client string `json:"client,omitempty"`
	// VPN is the managed VPN identity its machine connected as in the window.
	VPN string `json:"vpn,omitempty"`
	// Coverage is how netgraph sees it: network (a sensor recorded its
	// traffic), dns (its lookups), agent, vpn.
	Coverage []string `json:"coverage"`
}
