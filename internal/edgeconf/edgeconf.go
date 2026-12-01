// Package edgeconf is the configuration a controller (netgraph serve) signs and
// an edge (netgraph-edge) applies: which VPN listeners the edge runs, and with
// what. The server and the edge both import it; it imports neither vpn/ nor
// the store, so the server never links a protocol and the edge never links
// SQLite.
//
// What a bundle can do is the edge's whole remote attack surface, so it is
// deliberately small:
//
//   - It names listeners: a protocol, its options, whether to NAT the tunnel
//     out of a named interface. Nothing in it runs a command.
//   - It names no paths. A protocol option that takes a file (a certificate, a
//     key, a users file) is carried as the file's content in Files, and the
//     edge writes it into its own state directory. Options are checked against
//     each protocol's declared options on the edge, which refuses a file option
//     passed as a path.
//   - It is signed with the controller's Ed25519 key, and names the edge it is
//     for and a version that only goes up. An edge applies only a bundle its
//     enrolled controller signed, for it, newer than what it runs.
package edgeconf

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Bundle is what one edge is told to run.
type Bundle struct {
	Edge      string     `json:"edge"`
	Version   uint64     `json:"version"`
	Issued    time.Time  `json:"issued"`
	Listeners []Listener `json:"listeners"`
}

// Listener is one VPN listener.
type Listener struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	// SetupNAT has the edge address the TUN, enable forwarding and NAT the
	// tunnel subnet out of WAN, with rules tagged with the listener's name.
	SetupNAT bool   `json:"setup_nat,omitempty"`
	WAN      string `json:"wan,omitempty"`
	// Options are the protocol's options, as `veepin serve <protocol>` takes
	// them, except those that name a file.
	Options map[string]string `json:"options,omitempty"`
	// Files are the contents of the options that name a file, by option key.
	Files map[string]string `json:"files,omitempty"`
	// Access, if set, is what each session on this listener may reach, by the
	// user its handshake proved. The edge enforces it in a firewall table it
	// owns (internal/edge/access.go).
	Access *Access `json:"access,omitempty"`
	// Share, if set, also takes this listener's TLS connections on a port the
	// edge shares among several, by the name the client asks for (SNI).
	Share *Share `json:"share,omitempty"`
}

// Share puts a TLS listener on a port shared with others: the edge reads each
// connection's ClientHello there, before any TLS, and hands the connection to
// the listener whose Names it asks for, or to the port's Default when it asks
// for none of them. The listener still serves its own port, which carries its
// UDP companion (DTLS) too.
type Share struct {
	Port    int      `json:"port"`
	Names   []string `json:"names,omitempty"`
	Default bool     `json:"default,omitempty"`
}

// SharedProtocols are those whose listeners can share a port: TLS over TCP,
// starting with a ClientHello.
var SharedProtocols = map[string]bool{"anyconnect": true, "gp": true, "fortinet": true, "pulse": true, "sstp": true, "softether": true}

// MaxShareNames bounds a listener's names on a shared port.
const MaxShareNames = 16

// Access is a listener's policy for traffic its sessions send into the
// network: rules in order, the first that matches decides, and Default decides
// the rest. A session's addresses are in a rule only while the session is
// open and its user is one the rule names, so an address nobody proved holding
// (a protocol that reports no sessions, a session that ended) gets Default.
type Access struct {
	Default string       `json:"default"` // "allow" or "deny"
	Rules   []AccessRule `json:"rules,omitempty"`
}

// AccessRule allows or denies some of a listener's sessions some destinations.
type AccessRule struct {
	Action string   `json:"action"`          // "allow" or "deny"
	Users  []string `json:"users"`           // session users, exactly as the protocol proved them; "*" is every session
	To     []string `json:"to"`              // destination prefixes, e.g. 10.78.0.0/24 or 2001:db8::/32
	Ports  []string `json:"ports,omitempty"` // "tcp/443", "udp/53", "tcp/8000-8100", "icmp"; empty is anything
}

// Signed is a bundle as served: its exact bytes and the controller's signature
// over them. The edge verifies the bytes before it parses them.
type Signed struct {
	Bundle []byte `json:"bundle"`
	Sig    []byte `json:"sig"`
}

// Limits on a bundle. They bound what an edge parses and writes to disk, and
// are far past what an appliance needs.
const (
	MaxRules       = 256
	MaxRuleItems   = 64
	MaxListeners   = 64
	MaxOptions     = 64
	MaxValueBytes  = 64 << 10 // a WireGuard listener's peers option holds hundreds
	MaxFileBytes   = 256 << 10
	MaxBundleBytes = 4 << 20
)

// domain separates these signatures from anything else the key might sign.
const domain = "netgraph-edge-config-v1\n"

var (
	nameRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	protoRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	keyRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	ifaceRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)
	edgeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ValidEdgeName reports whether s can name an edge.
func ValidEdgeName(s string) bool { return edgeName.MatchString(s) }

// Validate checks a bundle's shape: names, sizes and the characters values may
// hold. It cannot know a protocol's options, which only the edge's registry
// does; the edge checks those before it applies anything (see CheckOptions in
// internal/edge).
func (b Bundle) Validate() error {
	if !ValidEdgeName(b.Edge) {
		return fmt.Errorf("edge name %q is not valid", b.Edge)
	}
	if len(b.Listeners) > MaxListeners {
		return fmt.Errorf("%d listeners, more than %d", len(b.Listeners), MaxListeners)
	}
	seen := map[string]bool{}
	type portUse struct {
		names    map[string]string
		fallback string
	}
	shared := map[int]*portUse{}
	for _, l := range b.Listeners {
		if !nameRE.MatchString(l.Name) {
			return fmt.Errorf("listener name %q: lowercase letters, digits and dashes, starting with a letter, at most 32", l.Name)
		}
		if seen[l.Name] {
			return fmt.Errorf("listener %q is named twice", l.Name)
		}
		seen[l.Name] = true
		if !protoRE.MatchString(l.Protocol) {
			return fmt.Errorf("listener %q: protocol %q is not valid", l.Name, l.Protocol)
		}
		if l.WAN != "" && !ifaceRE.MatchString(l.WAN) {
			return fmt.Errorf("listener %q: wan %q is not an interface name", l.Name, l.WAN)
		}
		if l.SetupNAT && l.WAN == "" {
			return fmt.Errorf("listener %q: setup_nat needs wan", l.Name)
		}
		if len(l.Options)+len(l.Files) > MaxOptions {
			return fmt.Errorf("listener %q: more than %d options", l.Name, MaxOptions)
		}
		for k, v := range l.Options {
			if !keyRE.MatchString(k) {
				return fmt.Errorf("listener %q: option %q is not valid", l.Name, k)
			}
			if len(v) > MaxValueBytes || strings.ContainsAny(v, "\x00\r\n") {
				return fmt.Errorf("listener %q: option %q: at most %d bytes on one line", l.Name, k, MaxValueBytes)
			}
			if _, dup := l.Files[k]; dup {
				return fmt.Errorf("listener %q: %q is both an option and a file", l.Name, k)
			}
		}
		if l.Access != nil {
			if err := l.Access.validate(); err != nil {
				return fmt.Errorf("listener %q: access: %w", l.Name, err)
			}
		}
		if sh := l.Share; sh != nil {
			if !SharedProtocols[strings.TrimPrefix(l.Protocol, "pq-")] {
				return fmt.Errorf("listener %q: %s can't share a port: only TLS over TCP can", l.Name, l.Protocol)
			}
			if sh.Port < 1 || sh.Port > 65535 {
				return fmt.Errorf("listener %q: share: port %d out of range", l.Name, sh.Port)
			}
			own, err := strconv.Atoi(l.Options["port"])
			if err != nil || own < 1 || own > 65535 {
				return fmt.Errorf("listener %q: share: the listener names its own port (option port), which the shared port feeds", l.Name)
			}
			if own == sh.Port {
				return fmt.Errorf("listener %q: share: port %d is the listener's own", l.Name, sh.Port)
			}
			if len(sh.Names) == 0 && !sh.Default {
				return fmt.Errorf("listener %q: share: names, or default, or both", l.Name)
			}
			if len(sh.Names) > MaxShareNames {
				return fmt.Errorf("listener %q: share: more than %d names", l.Name, MaxShareNames)
			}
			use := shared[sh.Port]
			if use == nil {
				use = &portUse{names: map[string]string{}}
				shared[sh.Port] = use
			}
			for _, n := range sh.Names {
				if !hostRE.MatchString(n) || len(n) > 253 || n != strings.ToLower(n) {
					return fmt.Errorf("listener %q: share: %q is not a lower-case host name", l.Name, n)
				}
				if other, dup := use.names[n]; dup {
					return fmt.Errorf("listener %q: share: %s on port %d is listener %q's", l.Name, n, sh.Port, other)
				}
				use.names[n] = l.Name
			}
			if sh.Default {
				if use.fallback != "" {
					return fmt.Errorf("listener %q: share: port %d already defaults to listener %q", l.Name, sh.Port, use.fallback)
				}
				use.fallback = l.Name
			}
		}
		for k, v := range l.Files {
			if !keyRE.MatchString(k) {
				return fmt.Errorf("listener %q: file option %q is not valid", l.Name, k)
			}
			if len(v) > MaxFileBytes || strings.ContainsRune(v, 0) {
				return fmt.Errorf("listener %q: file %q: at most %d bytes of text", l.Name, k, MaxFileBytes)
			}
		}
	}
	// A shared port is the edge's to bind: no TLS listener may take it as
	// its own.
	for _, l := range b.Listeners {
		if !SharedProtocols[strings.TrimPrefix(l.Protocol, "pq-")] {
			continue
		}
		if own, err := strconv.Atoi(l.Options["port"]); err == nil && shared[own] != nil {
			return fmt.Errorf("listener %q: port %d is shared, so the edge binds it", l.Name, own)
		}
	}
	return nil
}

// Sign validates b and signs it with the controller's key.
func Sign(key ed25519.PrivateKey, b Bundle) (Signed, error) {
	if err := b.Validate(); err != nil {
		return Signed{}, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return Signed{}, err
	}
	if len(raw) > MaxBundleBytes {
		return Signed{}, fmt.Errorf("bundle is %d bytes, more than %d", len(raw), MaxBundleBytes)
	}
	return Signed{Bundle: raw, Sig: ed25519.Sign(key, append([]byte(domain), raw...))}, nil
}

// Errors from Open that the edge acts on differently.
var (
	ErrSignature = errors.New("edgeconf: the signature does not verify under the controller's key")
	ErrOtherEdge = errors.New("edgeconf: the bundle is for another edge")
)

// Open verifies s under the controller's key and returns the bundle, which
// must be for edge and pass Validate. Whether its version is newer than what
// the edge runs is the edge's to decide.
func Open(key ed25519.PublicKey, s Signed, edge string) (Bundle, error) {
	if len(s.Bundle) > MaxBundleBytes {
		return Bundle{}, fmt.Errorf("edgeconf: bundle is %d bytes, more than %d", len(s.Bundle), MaxBundleBytes)
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(domain), s.Bundle...), s.Sig) {
		return Bundle{}, ErrSignature
	}
	var b Bundle
	if err := json.Unmarshal(s.Bundle, &b); err != nil {
		return Bundle{}, fmt.Errorf("edgeconf: %w", err)
	}
	if b.Edge != edge {
		return Bundle{}, ErrOtherEdge
	}
	if err := b.Validate(); err != nil {
		return Bundle{}, fmt.Errorf("edgeconf: %w", err)
	}
	return b, nil
}

// Key files hold one line: a prefix that says what the key is, and the key in
// base64. The private key file holds the 32-byte seed.
const (
	privPrefix = "netgraph-edge-signing-key:"
	pubPrefix  = "netgraph-edge-controller-key:"
)

// GenerateKey makes a controller signing key and returns the contents of its
// private key file and of the public key file each edge is given.
func GenerateKey() (private, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return privPrefix + base64.StdEncoding.EncodeToString(priv.Seed()) + "\n",
		pubPrefix + base64.StdEncoding.EncodeToString(pub) + "\n", nil
}

// ParsePrivateKey reads a private key file's contents.
func ParsePrivateKey(text string) (ed25519.PrivateKey, error) {
	seed, err := parseKey(text, privPrefix, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParsePublicKey reads a public key file's contents.
func ParsePublicKey(text string) (ed25519.PublicKey, error) {
	b, err := parseKey(text, pubPrefix, ed25519.PublicKeySize)
	return ed25519.PublicKey(b), err
}

// PublicKeyText is the public key file's contents for a private key.
func PublicKeyText(key ed25519.PrivateKey) string {
	return pubPrefix + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) + "\n"
}

func parseKey(text, prefix string, size int) ([]byte, error) {
	s, ok := strings.CutPrefix(strings.TrimSpace(text), prefix)
	if !ok {
		return nil, fmt.Errorf("edgeconf: not a %s file", strings.TrimSuffix(prefix, ":"))
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("edgeconf: %s holds no %d-byte key", strings.TrimSuffix(prefix, ":"), size)
	}
	return b, nil
}

func (a *Access) validate() error {
	if a.Default != "allow" && a.Default != "deny" {
		return fmt.Errorf("default %q: allow or deny", a.Default)
	}
	if len(a.Rules) > MaxRules {
		return fmt.Errorf("%d rules, more than %d", len(a.Rules), MaxRules)
	}
	for i, r := range a.Rules {
		if r.Action != "allow" && r.Action != "deny" {
			return fmt.Errorf("rule %d: action %q: allow or deny", i+1, r.Action)
		}
		if len(r.Users) == 0 || len(r.To) == 0 {
			return fmt.Errorf("rule %d: names no users or no destinations", i+1)
		}
		if len(r.Users) > MaxRuleItems || len(r.To) > MaxRuleItems || len(r.Ports) > MaxRuleItems {
			return fmt.Errorf("rule %d: more than %d users, destinations or ports", i+1, MaxRuleItems)
		}
		for _, u := range r.Users {
			if u == "" || len(u) > 256 || strings.ContainsFunc(u, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
				return fmt.Errorf("rule %d: user %q", i+1, u)
			}
		}
		for _, to := range r.To {
			if _, err := netip.ParsePrefix(to); err != nil {
				return fmt.Errorf("rule %d: destination %q is not a prefix", i+1, to)
			}
		}
		for _, p := range r.Ports {
			if _, err := ParsePort(p); err != nil {
				return fmt.Errorf("rule %d: %w", i+1, err)
			}
		}
	}
	return nil
}

// Port is a parsed AccessRule port: a protocol and, for TCP and UDP, a range.
type Port struct {
	Proto    string // "tcp", "udp" or "icmp"
	From, To uint16 // 0, 0 for icmp
}

// ParsePort reads "tcp/443", "udp/53", "tcp/8000-8100" or "icmp".
func ParsePort(s string) (Port, error) {
	if s == "icmp" {
		return Port{Proto: "icmp"}, nil
	}
	proto, rng, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return Port{}, fmt.Errorf("port %q: tcp/N, udp/N, tcp/N-M or icmp", s)
	}
	lo, hi, isRange := strings.Cut(rng, "-")
	from, err1 := strconv.ParseUint(lo, 10, 16)
	to := from
	var err2 error
	if isRange {
		to, err2 = strconv.ParseUint(hi, 10, 16)
	}
	if err1 != nil || err2 != nil || from == 0 || to < from {
		return Port{}, fmt.Errorf("port %q: tcp/N, udp/N, tcp/N-M or icmp", s)
	}
	return Port{Proto: proto, From: uint16(from), To: uint16(to)}, nil
}
