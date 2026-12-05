package local

import "testing"

func TestEffectiveCaps(t *testing.T) {
	status := []byte("Name:\tnetgraph\nCapInh:\t0000000000000000\nCapPrm:\t00000000a80425fb\nCapEff:\t0000000000003000\nCapBnd:\t00000000a80425fb\n")
	caps := effectiveCaps(status)
	if caps&(1<<capNetRaw) == 0 || caps&(1<<capNetAdmin) == 0 {
		t.Errorf("caps %x: want NET_RAW and NET_ADMIN", caps)
	}
	if caps&(1<<capSysPtrace) != 0 {
		t.Errorf("caps %x: no SYS_PTRACE", caps)
	}
	if effectiveCaps([]byte("CapEff:\tzz\n")) != 0 || effectiveCaps(nil) != 0 {
		t.Error("garbage gives capabilities")
	}
}

func TestDefaultRouteIface(t *testing.T) {
	route := []byte("Iface\tDestination\tGateway \tFlags\n" +
		"eth1\t0010A8C0\t00000000\t0001\n" +
		"eth0\t00000000\t0100A8C0\t0003\n")
	if got := defaultRouteIface(route); got != "eth0" {
		t.Errorf("default route %q", got)
	}
	if got := defaultRouteIface([]byte("Iface\tDestination\n")); got != "" {
		t.Errorf("no default route: %q", got)
	}
}

func TestProbeReadiness(t *testing.T) {
	none := probe(0, "", false, false, false, false, false)
	for _, r := range AllRoles {
		if none.Ready(r) {
			t.Errorf("%s ready with no capabilities", r)
		}
	}
	all := uint64(1<<capNetRaw | 1<<capNetAdmin | 1<<capSysPtrace | 1<<capDacReadSearch)
	p := probe(all, "", false, true, false, false, true)
	if !p.Ready(RoleEdge) {
		t.Errorf("edge needs nft and iptables only optionally: %+v", p.Roles[RoleEdge])
	}
	if !p.Ready(RoleAgent) {
		t.Errorf("agent needs BPF only optionally: %+v", p.Roles[RoleAgent])
	}
	if probe(all, "", true, true, true, true, true).Ready(RoleEdge) {
		t.Error("an edge under -no-auth")
	}
	if probe(all, "", false, true, true, true, false).Ready(RoleAgent) {
		t.Error("an agent that sees only its own processes")
	}
	for _, rp := range none.Roles {
		for _, req := range rp.Requirements {
			if !req.OK && req.Hint == "" {
				t.Errorf("%s: %s missing with no hint", rp.Role, req.Name)
			}
		}
	}
}
