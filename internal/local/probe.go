package local

import (
	"net"
	"slices"
	"strings"
)

// Roles the server can run itself. A machine's vpn role (connecting out to an
// edge) has no meaning for the server, which is the other end. dns is the
// server's own DNS server, set apart from the client roles: it isn't a client
// role, so it is turned on under Rules → DNS, not here.
const (
	RoleSensor = "sensor"
	RoleAgent  = "agent"
	RoleEdge   = "edge"
)

// AllRoles are the roles the server may run itself, in the order shown.
var AllRoles = []string{RoleSensor, RoleAgent, RoleEdge}

// Requirement is one thing a role needs from the machine, and whether it has
// it. A hint is fixed text saying how to give it: nothing in it comes from
// the network or the machine.
type Requirement struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Optional bool   `json:"optional,omitempty"` // the role runs without it, with less
	Hint     string `json:"hint,omitempty"`
}

// RoleProbe is what a role needs and whether the server can run it now.
type RoleProbe struct {
	Role         string        `json:"role"`
	Ready        bool          `json:"ready"` // every requirement that isn't optional is met
	Requirements []Requirement `json:"requirements"`
}

// Interface is a network interface the server's sensor could capture.
type Interface struct {
	Name    string   `json:"name"`
	Up      bool     `json:"up"`
	Addrs   []string `json:"addrs"`
	Default bool     `json:"default,omitempty"` // holds the default route
}

// Fixed hints. Docker's cap_add gives a non-root user no effective
// capability, so each says to run as root with everything else dropped, as
// the sensor's image does.
const (
	hintRoot       = " In Docker, cap_add gives a non-root user nothing: run the server as root (user: \"0:0\") with cap_drop: [ALL] and only the capabilities it needs."
	hintNetRaw     = "Add CAP_NET_RAW: in Docker, cap_add: [NET_RAW]; under systemd, AmbientCapabilities=CAP_NET_RAW." + hintRoot
	hintNetAdmin   = "Add CAP_NET_ADMIN: in Docker, cap_add: [NET_ADMIN]; under systemd, AmbientCapabilities=CAP_NET_ADMIN." + hintRoot
	hintTun        = "Give the server /dev/net/tun: in Docker, devices: [/dev/net/tun]; under systemd, DeviceAllow=/dev/net/tun rw and PrivateDevices=no."
	hintNft        = "Install nft (the nftables package) for listeners with an access policy. The server's distroless image has none: use ghcr.io/xen0bit/netgraph-full."
	hintIptables   = "Install iptables for listeners with setup_nat. The server's distroless image has none: use ghcr.io/xen0bit/netgraph-full."
	hintPtrace     = "Add CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH to read other programs' sockets: in Docker, cap_add: [SYS_PTRACE, DAC_READ_SEARCH]." + hintRoot
	hintBPF        = "Optional: CAP_BPF and CAP_PERFMON let the agent see short-lived connections as they happen (cap_add: [BPF, PERFMON])."
	hintPidHost    = "The server sees only its own processes: run it in the host's PID namespace (in Docker, pid: host)."
	hintAuth       = "The server runs under -no-auth: an edge's configuration holds secrets, so it needs an ingest token ($NETGRAPH_TOKEN)."
	hintInterfaces = "No network interface besides loopback is up."
	hintPlatform   = "The server runs roles itself only on Linux."
	hintCeiling    = "Not allowed by the server's -local-roles."
)

// Probe is what the server can run itself, and the interfaces it sees.
type Probe struct {
	Roles      map[string]RoleProbe `json:"roles"`
	Interfaces []Interface          `json:"interfaces"`
}

// Has says whether one of a role's requirements, by name, is met.
func (p Probe) Has(role, name string) bool {
	for _, r := range p.Roles[role].Requirements {
		if r.Name == name {
			return r.OK
		}
	}
	return false
}

// reqBPF names the agent's optional requirement for connection events.
const reqBPF = "CAP_BPF and CAP_PERFMON"

// Ready says whether a role's requirements are met.
func (p Probe) Ready(role string) bool { return p.Roles[role].Ready }

func roleProbe(role string, reqs ...Requirement) RoleProbe {
	rp := RoleProbe{Role: role, Ready: true, Requirements: reqs}
	for _, r := range reqs {
		if !r.OK && !r.Optional {
			rp.Ready = false
		}
	}
	return rp
}

// interfaces lists the machine's interfaces, the one holding the default
// route marked.
func interfaces(defaultRoute string) []Interface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := []Interface{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		it := Interface{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Addrs: []string{}, Default: i.Name == defaultRoute}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				it.Addrs = append(it.Addrs, a.String())
			}
		}
		out = append(out, it)
	}
	slices.SortFunc(out, func(a, b Interface) int {
		if a.Default != b.Default {
			if a.Default {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// DefaultInterfaces are what the sensor captures when a person chose none:
// the interface holding the default route, or else every one that is up and
// holds an address.
func (p Probe) DefaultInterfaces() []string {
	for _, i := range p.Interfaces {
		if i.Default && i.Up {
			return []string{i.Name}
		}
	}
	var out []string
	for _, i := range p.Interfaces {
		if i.Up && len(i.Addrs) > 0 {
			out = append(out, i.Name)
		}
	}
	return out
}
