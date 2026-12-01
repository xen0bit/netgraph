// Command affected decides what CI needs to run for a change: which Go
// packages it can affect, and which of the slower jobs (the cross-builds,
// the Docker labs, the browser, the agent's other platforms, the interop
// shards) have an input it touched.
//
//	go run ./internal/ci/affected -base origin/main [-github-output $GITHUB_OUTPUT]
//
// A package is affected if a file in its directory changed, or if it, or its
// tests, import one that did, however indirectly. Everything is affected when
// a file every build depends on changed (go.mod, the Makefile, CI itself),
// or with -all: pushes to main and scheduled runs check everything, so a
// mistake here can make a pull request too quiet but never the branch.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"sort"
	"strings"
)

// everything names files whose change affects every package and job.
var everything = []string{
	"go.mod", "go.sum", "Makefile", ".golangci.yml",
	".github/workflows/ci.yml", "internal/ci/",
}

type pkg struct {
	ImportPath   string
	Dir          string
	Deps         []string
	TestImports  []string
	XTestImports []string
	Standard     bool
}

// Result is what CI reads: a JSON object, and the same as GitHub step outputs.
type Result struct {
	All      bool     `json:"all"`
	Go       bool     `json:"go"`       // any Go package is affected
	Packages []string `json:"packages"` // affected packages, for go test
	VPN      []string `json:"vpn"`      // the affected packages under vpn/, for the race-free pass

	Sensor bool `json:"sensor"` // cmd/netgraph-sensor is affected
	Server bool `json:"server"` // cmd/netgraph
	Edge   bool `json:"edge"`   // cmd/netgraph-edge
	Agent  bool `json:"agent"`  // cmd/netgraph-agent

	Web     bool `json:"web"`     // the web UI's files or the API behind it
	Lab     bool `json:"lab"`     // what test/lab exercises
	EdgeLab bool `json:"edgelab"` // what test/edge exercises
	// OnboardLab: what test/onboard exercises (the installers, the client).
	OnboardLab bool `json:"onboardlab"`
	BPF        bool `json:"bpf"`
	Docker     bool `json:"docker"`
	Release    bool `json:"release"`
	Vuln       bool `json:"vuln"`

	// Shards are the vpn/ interop shards to run; ["*"] means all of them.
	Shards []string `json:"shards"`
}

func main() {
	base := flag.String("base", "", "the ref the change is against (merge base with HEAD is used)")
	all := flag.Bool("all", false, "everything is affected (a push to main, a schedule)")
	ghOut := flag.String("github-output", "", "append the result to this GitHub Actions output file")
	filesFrom := flag.String("files", "", "read changed paths from this file instead of git (- for stdin)")
	flag.Parse()

	var changed []string
	switch {
	case *all:
	case *filesFrom != "":
		changed = readLines(*filesFrom)
	case *base != "":
		out, err := exec.Command("git", "diff", "--name-only", *base+"...HEAD").Output()
		if err != nil {
			// No merge base we can see (a shallow clone, a force-push): be safe.
			fmt.Fprintln(os.Stderr, "affected: git diff:", err, "- treating everything as affected")
			*all = true
		}
		changed = strings.Fields(string(out))
	default:
		*all = true
	}

	pkgs, err := listPackages()
	if err != nil {
		fmt.Fprintln(os.Stderr, "affected:", err)
		os.Exit(1)
	}
	r := decide(changed, *all, pkgs)

	b, _ := json.Marshal(r)
	fmt.Println(string(b))
	if *ghOut != "" {
		f, err := os.OpenFile(*ghOut, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			fmt.Fprintln(os.Stderr, "affected:", err)
			os.Exit(1)
		}
		defer f.Close()
		writeOutputs(f, r)
	}
}

func readLines(name string) []string {
	var rd io.Reader = os.Stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "affected:", err)
			os.Exit(1)
		}
		defer f.Close()
		rd = f
	}
	var out []string
	sc := bufio.NewScanner(rd)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "affected:", err)
		os.Exit(1)
	}
	return out
}

func listPackages() ([]pkg, error) {
	cmd := exec.Command("go", "list", "-e", "-json=ImportPath,Dir,Deps,TestImports,XTestImports,Standard", "./...")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, stderr.String())
	}
	wd, _ := os.Getwd()
	dec := json.NewDecoder(bytes.NewReader(out))
	var pkgs []pkg
	for dec.More() {
		var p pkg
		if err := dec.Decode(&p); err != nil {
			return nil, err
		}
		if rel, ok := strings.CutPrefix(p.Dir, wd+string(os.PathSeparator)); ok {
			p.Dir = filepathToSlash(rel)
		} else if p.Dir == wd {
			p.Dir = "."
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func filepathToSlash(s string) string { return strings.ReplaceAll(s, string(os.PathSeparator), "/") }

func hasPrefix(files []string, prefixes ...string) bool {
	for _, f := range files {
		for _, p := range prefixes {
			if f == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(f, p)) {
				return true
			}
		}
	}
	return false
}

// decide is the whole policy, a pure function of the changed paths and the
// package graph, so it can be tested without git.
func decide(changed []string, all bool, pkgs []pkg) Result {
	// asked is everything because the run asked for it (a push to main, a
	// schedule), not because a shared file changed.
	asked := all
	if !all && hasPrefix(changed, everything...) {
		all = true
	}
	byDir := map[string]string{}
	for _, p := range pkgs {
		byDir[p.Dir] = p.ImportPath
	}
	// A changed file belongs to the package in its directory, or the nearest
	// enclosing one (testdata, embedded files).
	direct := map[string]bool{}
	for _, f := range changed {
		for dir := path.Dir(f); ; dir = path.Dir(dir) {
			if ip, ok := byDir[dir]; ok {
				direct[ip] = true
				break
			}
			if dir == "." || dir == "/" {
				break
			}
		}
	}
	deps := map[string][]string{}
	for _, p := range pkgs {
		deps[p.ImportPath] = p.Deps
	}
	reaches := func(ips ...string) bool {
		for _, ip := range ips {
			if direct[ip] {
				return true
			}
			for _, d := range deps[ip] {
				if direct[d] {
					return true
				}
			}
		}
		return false
	}

	r := Result{All: all, Packages: []string{}, VPN: []string{}, Shards: []string{}}
	affected := map[string]bool{}
	for _, p := range pkgs {
		if all || reaches(p.ImportPath) || reaches(p.TestImports...) || reaches(p.XTestImports...) {
			affected[p.ImportPath] = true
			r.Packages = append(r.Packages, p.ImportPath)
			if strings.Contains(p.ImportPath, "/vpn/") || strings.HasSuffix(p.ImportPath, "/vpn") {
				r.VPN = append(r.VPN, p.ImportPath)
			}
		}
	}
	sort.Strings(r.Packages)
	sort.Strings(r.VPN)
	mod := modulePath(pkgs)
	cmd := func(name string) bool { return affected[mod+"/cmd/"+name] }

	r.Go = len(r.Packages) > 0
	r.Sensor, r.Server, r.Edge = cmd("netgraph-sensor"), cmd("netgraph"), cmd("netgraph-edge")
	// The agent's jobs run on macOS and Windows, whose hosted runners can
	// queue for hours: on a pull request they run only for what can change
	// the agent's tests (its packages and what they import, the module's
	// dependencies, or the job itself), not for the Makefile or this tool,
	// which they don't use. A push to main still runs them.
	agentPkgs := false
	for _, p := range pkgs {
		if (strings.Contains(p.ImportPath, "/internal/agent") || strings.HasSuffix(p.ImportPath, "/cmd/netgraph-agent")) &&
			(reaches(p.ImportPath) || reaches(p.TestImports...) || reaches(p.XTestImports...)) {
			agentPkgs = true
		}
	}
	r.Agent = asked || agentPkgs || hasPrefix(changed, "go.mod", "go.sum", ".github/workflows/ci.yml")
	serverSide := hasPrefix(changed, "internal/api/", "internal/store/", "web/")
	r.Web = all || hasPrefix(changed, "web/", "test/browser/", "internal/api/")
	r.Lab = all || r.Sensor || serverSide || hasPrefix(changed, "test/lab/", "deploy/", "internal/testutil/")
	// The edge lab builds its clients from vpn/'s interop images.
	r.EdgeLab = all || r.Edge || serverSide || hasPrefix(changed, "test/edge/", "deploy/", "vpn/tests/interop/")
	r.OnboardLab = all || cmd("netgraph-client") || hasPrefix(changed, "internal/api/onboard", "internal/release/", "internal/dist/", "test/onboard/")
	r.BPF = all || hasPrefix(changed, "internal/agent/linux/bpf/")
	r.Docker = all || hasPrefix(changed, "deploy/", ".dockerignore", "vpn/Dockerfile")
	r.Release = all || hasPrefix(changed, ".goreleaser.yaml", ".github/workflows/release.yml", "deploy/", "packaging/")
	r.Vuln = all
	r.Shards = shards(changed, all)
	return r
}

func modulePath(pkgs []pkg) string {
	for _, p := range pkgs {
		if p.Dir == "." {
			return p.ImportPath
		}
	}
	if len(pkgs) > 0 {
		ip := pkgs[0].ImportPath
		if i := strings.Index(ip, "/internal/"); i > 0 {
			return ip[:i]
		}
		if i := strings.Index(ip, "/cmd/"); i > 0 {
			return ip[:i]
		}
	}
	return ""
}

// protocolShards maps a vpn/ protocol's directory name (vpn/<name>/ and
// vpn/internal/<name>/) to the interop shards that exercise it.
var protocolShards = map[string][]string{
	"ikev2":      {"ikev2", "pq-ikev2"},
	"ikev1":      {"cisco-ipsec", "l2tp-ipsec"},
	"wireguard":  {"wireguard", "amneziawg"},
	"amneziawg":  {"amneziawg"},
	"openvpn":    {"openvpn", "pq-openvpn"},
	"sstp":       {"sstp", "pq-sstp"},
	"ssh":        {"ssh", "pq-ssh"},
	"sshtun":     {"ssh", "pq-ssh"},
	"l2tp":       {"l2tp-ipsec"},
	"l2tpv3":     {"l2tpv3"},
	"ppp":        {"sstp", "pq-sstp", "l2tp-ipsec"},
	"mschap":     {"sstp", "pq-sstp", "l2tp-ipsec"},
	"anyconnect": {"anyconnect", "pq-anyconnect"},
	"dtls":       {"anyconnect", "pq-anyconnect", "fortinet", "pq-fortinet"},
	"nebula":     {"nebula"},
	"masque":     {"masque-ip", "masque-udp", "pq-masque"},
	"fortinet":   {"fortinet", "pq-fortinet"},
	"otp":        {"fortinet", "pq-fortinet"},
	"gp":         {"globalprotect", "pq-gp"},
	"cisco":      {"cisco-ipsec"},
	"pulse":      {"ivanti-connect-secure", "pq-pulse"},
	"softether":  {"softether-vpn", "pq-softether"},
	"toy":        {"toy"},
}

// fixtureShards maps a peer's fixture directory (vpn/tests/interop/<name>/,
// the files its compose services mount) to the shards whose cells mount it.
// A directory shared across protocols (veepin, strongswan) isn't here, so it
// runs everything.
var fixtureShards = map[string][]string{
	"amneziawg":     {"amneziawg"},
	"ocserv":        {"anyconnect"},
	"openconnect":   {"anyconnect"},
	"fortinet":      {"fortinet", "pq-fortinet"},
	"gp":            {"globalprotect", "pq-gp"},
	"l2tp-client":   {"l2tp-ipsec"},
	"l2tp-server":   {"l2tp-ipsec"},
	"l2tpv3":        {"l2tpv3"},
	"ql2tpd":        {"l2tpv3"},
	"masque":        {"masque-ip", "masque-udp", "pq-masque"},
	"nebula":        {"nebula"},
	"openvpn":       {"openvpn", "pq-openvpn"},
	"openvpn-pq":    {"pq-openvpn"},
	"pulse":         {"ivanti-connect-secure", "pq-pulse"},
	"softether":     {"softether-vpn", "pq-softether", "sstp"},
	"ssh-client":    {"ssh"},
	"ssh-client-pq": {"pq-ssh"},
	"sshd":          {"ssh"},
	"sshd-pq":       {"pq-ssh"},
	"sstp-client":   {"sstp"},
	"toy":           {"toy"},
	"wireguard":     {"wireguard"},
}

// shards picks the interop shards a change can reach. A change under vpn/
// that belongs to no single protocol (the data plane, the client and server
// framework, shared crypto, the interop harness itself) reaches all of them;
// a change outside vpn/ reaches none, because vpn/ imports nothing from the
// rest of the module (vpn/deps_test.go).
func shards(changed []string, all bool) []string {
	if all {
		return []string{"*"}
	}
	set := map[string]bool{}
	for _, f := range changed {
		rest, ok := strings.CutPrefix(f, "vpn/")
		if !ok {
			continue
		}
		parts := strings.Split(rest, "/")
		name := parts[0]
		if name == "internal" && len(parts) > 2 {
			name = parts[1]
		}
		// Documentation and the NetworkManager plugin carry no interop cells.
		if strings.HasSuffix(f, ".md") || name == "doc" || name == "nm" || (len(parts) == 1) {
			continue
		}
		if name == "tests" && len(parts) > 3 && parts[1] == "interop" {
			if s, ok := fixtureShards[parts[2]]; ok {
				for _, x := range s {
					set[x] = true
				}
				continue
			}
		}
		if s, ok := protocolShards[name]; ok {
			for _, x := range s {
				set[x] = true
			}
			continue
		}
		return []string{"*"}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func writeOutputs(w io.Writer, r Result) {
	b := func(v bool) string { return fmt.Sprint(v) }
	pk := strings.Join(r.Packages, " ")
	vp := strings.Join(r.VPN, " ")
	if r.All {
		pk, vp = "./...", "./vpn/..."
	}
	sh, _ := json.Marshal(r.Shards)
	for _, kv := range [][2]string{
		{"all", b(r.All)}, {"go", b(r.Go)}, {"packages", pk}, {"vpn", vp},
		{"sensor", b(r.Sensor)}, {"server", b(r.Server)}, {"edge", b(r.Edge)}, {"agent", b(r.Agent)},
		{"web", b(r.Web)}, {"lab", b(r.Lab)}, {"edgelab", b(r.EdgeLab)}, {"onboardlab", b(r.OnboardLab)}, {"bpf", b(r.BPF)},
		{"docker", b(r.Docker)}, {"release", b(r.Release)}, {"vuln", b(r.Vuln)}, {"shards", string(sh)},
	} {
		fmt.Fprintf(w, "%s=%s\n", kv[0], kv[1])
	}
}
