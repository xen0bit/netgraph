package local

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Linux capability numbers (linux/capability.h).
const (
	capDacReadSearch = 2
	capNetAdmin      = 12
	capNetRaw        = 13
	capSysPtrace     = 19
	capPerfmon       = 38
	capBPF           = 39
)

// effectiveCaps reads CapEff from a /proc/<pid>/status.
func effectiveCaps(status []byte) uint64 {
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CapEff:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err == nil {
				return n
			}
		}
	}
	return 0
}

// defaultRouteIface reads the interface of the IPv4 default route from
// /proc/net/route.
func defaultRouteIface(route []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(route))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 2 && f[1] == "00000000" && f[0] != "Iface" {
			return f[0]
		}
	}
	return ""
}

// hostPID guesses whether the process shares the host's PID namespace: in a
// namespace of its own, the process is PID 1, or PID 1 is a container's init.
func hostPID() bool {
	if os.Getpid() == 1 {
		return false
	}
	self, err1 := os.Readlink("/proc/self/ns/pid")
	init, err2 := os.Readlink("/proc/1/ns/pid")
	if err1 != nil || err2 != nil {
		return false
	}
	if self != init {
		return false
	}
	comm, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(comm)) {
	case "systemd", "init", "launchd", "openrc-init", "runit", "s6-svscan":
		return true
	}
	return false
}

// RunProbe checks what the server can run itself, now.
func RunProbe(noAuth bool) Probe {
	status, _ := os.ReadFile("/proc/self/status")
	route, _ := os.ReadFile("/proc/net/route")
	return probe(effectiveCaps(status), defaultRouteIface(route), noAuth, tunOK(), lookPath("nft"), lookPath("iptables"), hostPID())
}

func probe(caps uint64, defRoute string, noAuth, tun, nft, iptables, pidHost bool) Probe {
	has := func(c uint) bool { return caps&(1<<c) != 0 }
	ifs := interfaces(defRoute)
	anyUp := false
	for _, i := range ifs {
		if i.Up {
			anyUp = true
		}
	}
	return Probe{
		Interfaces: ifs,
		Roles: map[string]RoleProbe{
			RoleSensor: roleProbe(RoleSensor,
				Requirement{Name: "CAP_NET_RAW", OK: has(capNetRaw), Hint: hintNetRaw},
				Requirement{Name: "a network interface", OK: anyUp, Hint: hintInterfaces},
			),
			RoleAgent: roleProbe(RoleAgent,
				Requirement{Name: "CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH", OK: has(capSysPtrace) && has(capDacReadSearch), Hint: hintPtrace},
				Requirement{Name: "the host's PID namespace", OK: pidHost, Hint: hintPidHost},
				Requirement{Name: "CAP_BPF and CAP_PERFMON", OK: has(capBPF) && has(capPerfmon), Optional: true, Hint: hintBPF},
			),
			RoleEdge: roleProbe(RoleEdge,
				Requirement{Name: "CAP_NET_ADMIN", OK: has(capNetAdmin), Hint: hintNetAdmin},
				Requirement{Name: "CAP_NET_RAW", OK: has(capNetRaw), Hint: hintNetRaw},
				Requirement{Name: "/dev/net/tun", OK: tun, Hint: hintTun},
				Requirement{Name: "an ingest token", OK: !noAuth, Hint: hintAuth},
				Requirement{Name: "nft", OK: nft, Optional: true, Hint: hintNft},
				Requirement{Name: "iptables", OK: iptables, Optional: true, Hint: hintIptables},
			),
		},
	}
}

func tunOK() bool {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func lookPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
