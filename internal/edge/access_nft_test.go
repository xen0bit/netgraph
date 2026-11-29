package edge

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

// The table is real nft: loaded into a throwaway network namespace (a user
// namespace, so no privilege and nothing touches the host's firewall), then
// changed and removed the way sessions and a stop do. Skipped where nft or
// unprivileged namespaces aren't available; the edge lab loads it for real.
func TestAccessTableLoadsInNFT(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft")
	}
	if out, err := exec.Command("unshare", "-rn", "nft", "list", "ruleset").CombinedOutput(); err != nil {
		t.Skipf("no unprivileged network namespace: %v %s", err, out)
	}
	open := map[string]map[uint64]openSession{"ssl": {1: {user: "carol", addrs: hosts("10.12.12.2", "fd00::2")}}}
	script, _ := render(map[string]edgeconf.Access{"ssl": carolOnly, "gp": {Default: "allow"}},
		map[string]string{"ssl": "ac-ssl", "gp": "gp-gp"}, open)
	add := "add element inet " + TableName + " l1_r0_4 " + prefixList([]netip.Prefix{netip.MustParsePrefix("10.12.12.9/32")})
	del := "delete element inet " + TableName + " l1_r0_4 " + prefixList([]netip.Prefix{netip.MustParsePrefix("10.12.12.9/32")})
	// One namespace for the whole sequence: load twice (the replace path), add,
	// delete, list, then remove.
	sh := "nft -f - <<'EOF'\n" + script + "EOF\n" +
		"nft -f - <<'EOF'\n" + script + "EOF\n" +
		"nft '" + add + "' && nft '" + del + "' && nft list table inet " + TableName + " && nft delete table inet " + TableName
	out, err := exec.Command("unshare", "-rn", "sh", "-c", sh).CombinedOutput()
	if err != nil {
		t.Fatalf("nft refused the table: %v\n%s\n--- the table:\n%s", err, out, script)
	}
	if !strings.Contains(string(out), "10.12.12.2") || !strings.Contains(string(out), `iifname "ac-ssl" jump l1`) {
		t.Errorf("the loaded table:\n%s", out)
	}
}

// TestAccessTableScript writes the test table to $NETGRAPH_ACCESS_SCRIPT, for
// loading into nft where this machine can't (a container with its own
// network namespace).
func TestAccessTableScript(t *testing.T) {
	path := os.Getenv("NETGRAPH_ACCESS_SCRIPT")
	if path == "" {
		t.Skip("NETGRAPH_ACCESS_SCRIPT not set")
	}
	open := map[string]map[uint64]openSession{"ssl": {1: {user: "carol", addrs: hosts("10.12.12.2", "fd00::2")}}}
	script, _ := render(map[string]edgeconf.Access{"ssl": carolOnly, "gp": {Default: "allow"}},
		map[string]string{"ssl": "ac-ssl", "gp": "gp-gp"}, open)
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
}
