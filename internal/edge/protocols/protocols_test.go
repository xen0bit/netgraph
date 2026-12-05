package protocols

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xen0bit/netgraph/vpn/client"
)

// Every VPN protocol vpn/ can serve, and each one's post-quantum variant, can
// be run by an edge: netgraph-edge and the server's own edge both take this
// list. A protocol package that registers a server must be imported here; only
// TOY, an insecure teaching example, is left out.
func TestEveryServerProtocolIsHere(t *testing.T) {
	got := client.ServerProtocols()
	if slices.Contains(got, "toy") {
		t.Error("TOY can carry traffic")
	}
	root := filepath.Join("..", "..", "..", "vpn")
	dirs, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() || d.Name() == "toy" {
			continue
		}
		for _, sub := range []string{"", "pq"} {
			dir := filepath.Join(root, d.Name(), sub)
			if registersServer(t, dir) && !imported(d.Name(), sub) {
				t.Errorf("vpn/%s registers a server but internal/edge/protocols doesn't import it", filepath.Join(d.Name(), sub))
			}
		}
	}
	if len(got) < 16 { // variants register apart from these
		t.Errorf("only %d server protocols registered: %v", len(got), got)
	}
}

func registersServer(t *testing.T, dir string) bool {
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "client.RegisterServer(") || strings.Contains(string(b), "client.RegisterServerVariant(") {
			return true
		}
	}
	return false
}

func imported(name, sub string) bool {
	b, _ := os.ReadFile("protocols.go")
	p := "github.com/xen0bit/netgraph/vpn/" + name
	if sub != "" {
		p += "/" + sub
	}
	return strings.Contains(string(b), `"`+p+`"`)
}
