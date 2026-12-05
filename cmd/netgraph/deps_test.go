package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The server runs an edge itself when a person turns that role on, so it links
// vpn/'s production protocols (through internal/edge/protocols). TOY is
// insecure by design and must never carry anyone's traffic.
func TestServerDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	forbidden := []string{"github.com/xen0bit/netgraph/vpn/toy"}
	for dep := range strings.FieldsSeq(string(out)) {
		for _, f := range forbidden {
			if dep == f || strings.HasPrefix(dep, f+"/") {
				t.Errorf("netgraph depends on %s (forbidden: %s)", dep, f)
			}
		}
	}
}
