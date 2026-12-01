package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const mod = "example.com/ng"

// A small module: a sensor and a server sharing a decoder, an agent alone,
// and a vpn/ protocol with its data plane.
var graph = []pkg{
	{ImportPath: mod + "/internal/decode", Dir: "internal/decode"},
	{ImportPath: mod + "/internal/store", Dir: "internal/store", Deps: []string{mod + "/internal/decode"}},
	{ImportPath: mod + "/internal/wire", Dir: "internal/wire"},
	{ImportPath: mod + "/internal/agent", Dir: "internal/agent", Deps: []string{mod + "/internal/wire"}},
	{ImportPath: mod + "/internal/testutil", Dir: "internal/testutil"},
	{ImportPath: mod + "/internal/report", Dir: "internal/report", TestImports: []string{mod + "/internal/testutil"}},
	{ImportPath: mod + "/cmd/netgraph-sensor", Dir: "cmd/netgraph-sensor", Deps: []string{mod + "/internal/decode"}},
	{ImportPath: mod + "/cmd/netgraph", Dir: "cmd/netgraph", Deps: []string{mod + "/internal/store", mod + "/internal/decode"}},
	{ImportPath: mod + "/cmd/netgraph-agent", Dir: "cmd/netgraph-agent", Deps: []string{mod + "/internal/agent", mod + "/internal/wire"}},
	{ImportPath: mod + "/vpn/dataplane", Dir: "vpn/dataplane"},
	{ImportPath: mod + "/vpn/internal/anyconnect", Dir: "vpn/internal/anyconnect", Deps: []string{mod + "/vpn/dataplane"}},
	{ImportPath: mod + "/vpn/anyconnect", Dir: "vpn/anyconnect", Deps: []string{mod + "/vpn/internal/anyconnect", mod + "/vpn/dataplane"}},
}

// What CI runs follows from what changed: a package and everything that
// imports it, or whose tests do; the binaries among them; the shards of the
// protocols touched. A file every build depends on runs everything, and a
// change that touches no package runs nothing. If this fails, a pull request
// skips a check its change could break, or pays for ones it can't.
func TestWhatAChangeAffects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changed []string
		check   func(Result) bool
	}{
		{"docs only", []string{"docs/edge.md", "README.md"}, func(r Result) bool {
			return !r.Go && !r.Lab && !r.Web && !r.Sensor && len(r.Shards) == 0
		}},
		{"a decoder reaches the sensor and the server through the store", []string{"internal/decode/dns.go"}, func(r Result) bool {
			return r.Sensor && r.Server && !r.Agent && r.Lab && len(r.Packages) == 4 && len(r.VPN) == 0
		}},
		{"a file in testdata belongs to its package", []string{"internal/decode/testdata/fuzz/x"}, func(r Result) bool {
			return r.Sensor && slices.Contains(r.Packages, mod+"/internal/decode")
		}},
		{"a test-only import counts", []string{"internal/testutil/home.go"}, func(r Result) bool {
			return slices.Contains(r.Packages, mod+"/internal/report") && r.Lab
		}},
		{"the agent alone", []string{"internal/agent/proc.go"}, func(r Result) bool {
			return r.Agent && !r.Sensor && !r.Server && !r.Lab
		}},
		{"one protocol's engine runs its shards", []string{"vpn/internal/anyconnect/server.go"}, func(r Result) bool {
			return slices.Equal(r.Shards, []string{"anyconnect", "pq-anyconnect"}) && len(r.VPN) == 2 && !r.Sensor
		}},
		{"the data plane runs every shard", []string{"vpn/dataplane/pump.go"}, func(r Result) bool {
			return slices.Equal(r.Shards, []string{"*"}) && len(r.VPN) == 3
		}},
		{"vpn docs run no shard", []string{"vpn/doc/usage/ikev2.md", "vpn/internal/ikev2/ike/README.md"}, func(r Result) bool {
			return len(r.Shards) == 0
		}},
		{"go.mod runs everything", []string{"go.mod"}, func(r Result) bool {
			return r.All && len(r.Packages) == len(graph) && r.Release && r.Docker && slices.Equal(r.Shards, []string{"*"})
		}},
		{"CI itself runs everything", []string{".github/workflows/ci.yml"}, func(r Result) bool { return r.All && r.Agent }},
		// The agent's macOS and Windows jobs wait on scarce hosted runners: a
		// change that can't reach its tests doesn't queue them.
		{"the Makefile runs everything but the agent's platforms", []string{"Makefile", "web/app/main.tsx"}, func(r Result) bool {
			return r.All && r.Web && r.Lab && !r.Agent
		}},
		{"this tool runs everything but the agent's platforms", []string{"internal/ci/affected/main.go"}, func(r Result) bool { return r.All && !r.Agent }},
		{"a package the agent imports runs them", []string{"internal/wire/wire.go"}, func(r Result) bool { return r.Agent }},
		{"the web UI", []string{"web/app/features/vpn/Sessions.tsx"}, func(r Result) bool { return r.Web && r.Lab && !r.Sensor }},
		{"the edge lab's images", []string{"vpn/tests/interop/openconnect/Dockerfile"}, func(r Result) bool {
			return r.EdgeLab && slices.Equal(r.Shards, []string{"anyconnect"})
		}},
		{"a peer's fixtures run the shards that mount them", []string{"vpn/tests/interop/softether/sstp-init.sh"}, func(r Result) bool {
			return slices.Equal(r.Shards, []string{"pq-softether", "softether-vpn", "sstp"})
		}},
		{"a shared fixture or the harness runs every shard", []string{"vpn/tests/interop/veepin/entrypoint.sh"}, func(r Result) bool {
			return slices.Equal(r.Shards, []string{"*"})
		}},
	} {
		if r := decide(tc.changed, false, graph); !tc.check(r) {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
}

// Every fixture directory named is one in the repository, and every shard it
// names is one the protocol map knows: a typo would quietly run nothing.
func TestFixtureShardsAreReal(t *testing.T) {
	known := map[string]bool{}
	for _, ss := range protocolShards {
		for _, s := range ss {
			known[s] = true
		}
	}
	for dir, ss := range fixtureShards {
		if fi, err := os.Stat(filepath.Join("..", "..", "..", "vpn", "tests", "interop", dir)); err != nil || !fi.IsDir() {
			t.Errorf("fixtureShards names %q, which isn't a directory under vpn/tests/interop", dir)
		}
		for _, s := range ss {
			if !known[s] {
				t.Errorf("fixtureShards[%q] names shard %q, which no protocol has", dir, s)
			}
		}
	}
}
