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
