package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The client goes wherever a sensor or an agent does, routers with a few MiB
// of flash included: it fetches, checks and runs binaries, and needs nothing
// of the server's (SQLite, d2, the TUI), of a sensor's (packet decoding), or
// of the VPN code it may run but never links.
func TestClientDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	forbidden := []string{
		"modernc.org/sqlite", "oss.terrastruct.com/d2", "github.com/charmbracelet/",
		"github.com/gopacket/", "github.com/xen0bit/netgraph/vpn",
		"github.com/xen0bit/netgraph/internal/store", "github.com/xen0bit/netgraph/internal/api",
		"github.com/xen0bit/netgraph/internal/model",
	}
	for dep := range strings.FieldsSeq(string(out)) {
		for _, f := range forbidden {
			if dep == f || strings.HasPrefix(dep, f) && (strings.HasSuffix(f, "/") || strings.HasPrefix(dep[len(f):], "/")) {
				t.Errorf("netgraph-client depends on %s (forbidden: %s)", dep, f)
			}
		}
	}
}
