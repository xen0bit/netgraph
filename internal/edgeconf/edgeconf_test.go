package edgeconf

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testBundle() Bundle {
	return Bundle{Edge: "branch-1", Version: 3, Issued: time.Unix(1_800_000_000, 0).UTC(), Listeners: []Listener{{
		Name: "office", Protocol: "wireguard", SetupNAT: true, WAN: "eth1",
		Options: map[string]string{"listen-port": "51820", "address": "10.10.10.1/24"},
	}, {
		Name: "ssl", Protocol: "anyconnect",
		Options: map[string]string{"port": "8443"},
		Files:   map[string]string{"cert": "-----BEGIN CERTIFICATE-----\n…\n", "key": "-----BEGIN PRIVATE KEY-----\n…\n"},
	}}}
}

// A bundle the controller signed opens on the edge it names, and on no other;
// one changed after signing, or signed by another key, does not open at all.
// If this fails, an edge runs listeners nobody it trusts asked for.
func TestOnlyTheControllersBundleForThisEdgeOpens(t *testing.T) {
	privText, pubText, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKey(privText)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pubText)
	if err != nil {
		t.Fatal(err)
	}
	if PublicKeyText(priv) != pubText {
		t.Error("PublicKeyText does not match the generated public key")
	}
	s, err := Sign(priv, testBundle())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(pub, s, "branch-1")
	if err != nil || b.Version != 3 || len(b.Listeners) != 2 || b.Listeners[1].Files["cert"] == "" {
		t.Fatalf("Open = %+v, %v", b, err)
	}
	if _, err := Open(pub, s, "branch-2"); !errors.Is(err, ErrOtherEdge) {
		t.Errorf("another edge opened it: %v", err)
	}

	tampered := s
	tampered.Bundle = []byte(strings.Replace(string(s.Bundle), "51820", "51821", 1))
	if _, err := Open(pub, tampered, "branch-1"); !errors.Is(err, ErrSignature) {
		t.Errorf("a changed bundle opened: %v", err)
	}
	otherText, _, _ := GenerateKey()
	other, _ := ParsePrivateKey(otherText)
	forged, _ := Sign(other, testBundle())
	if _, err := Open(pub, forged, "branch-1"); !errors.Is(err, ErrSignature) {
		t.Errorf("a bundle signed by another key opened: %v", err)
	}
	if _, err := Open(pub, Signed{Bundle: s.Bundle}, "branch-1"); !errors.Is(err, ErrSignature) {
		t.Errorf("an unsigned bundle opened: %v", err)
	}
}

// Validate refuses what an edge should never be asked to parse or write: odd
// names (a listener's name tags firewall rules and names files), a value
// that could carry a second line into a config, an interface that isn't one.
func TestValidateRefusesWhatAnEdgeShouldNotTake(t *testing.T) {
	for name, edit := range map[string]func(*Bundle){
		"edge name with a slash":   func(b *Bundle) { b.Edge = "../etc" },
		"listener name with a dot": func(b *Bundle) { b.Listeners[0].Name = "office.json" },
		"listener named twice":     func(b *Bundle) { b.Listeners[1].Name = "office" },
		"uppercase protocol":       func(b *Bundle) { b.Listeners[0].Protocol = "WireGuard" },
		"newline in a value":       func(b *Bundle) { b.Listeners[0].Options["address"] = "10.0.0.1/24\nrm -rf /" },
		"wan with a space":         func(b *Bundle) { b.Listeners[0].WAN = "eth1 eth2" },
		"nat without wan":          func(b *Bundle) { b.Listeners[0].WAN = "" },
		"option and file at once":  func(b *Bundle) { b.Listeners[1].Options["cert"] = "/etc/passwd" },
		"oversized file":           func(b *Bundle) { b.Listeners[1].Files["cert"] = strings.Repeat("x", MaxFileBytes+1) },
		"bad option key":           func(b *Bundle) { b.Listeners[0].Options["Listen Port"] = "1" },
	} {
		b := testBundle()
		edit(&b)
		if err := b.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := testBundle().Validate(); err != nil {
		t.Errorf("the test bundle itself: %v", err)
	}
}

// The signature covers the exact bytes, so a bundle survives the trip as JSON.
func TestSignedRoundTripsAsJSON(t *testing.T) {
	privText, pubText, _ := GenerateKey()
	priv, _ := ParsePrivateKey(privText)
	pub, _ := ParsePublicKey(pubText)
	s, _ := Sign(priv, testBundle())
	raw, _ := json.Marshal(s)
	var back Signed
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(pub, back, "branch-1"); err != nil {
		t.Fatal(err)
	}
}

func FuzzOpen(f *testing.F) {
	privText, pubText, _ := GenerateKey()
	priv, _ := ParsePrivateKey(privText)
	pub, _ := ParsePublicKey(pubText)
	s, _ := Sign(priv, testBundle())
	f.Add(s.Bundle, s.Sig)
	f.Fuzz(func(t *testing.T, bundle, sig []byte) {
		_, _ = Open(pub, Signed{Bundle: bundle, Sig: sig}, "branch-1")
	})
}

// An access policy holds only what the edge can turn into firewall rules
// from parsed values: allow or deny, prefixes, ports. Anything else is
// refused before it is signed, so text in a rule can never become a rule.
func TestAccessHoldsOnlyWhatParses(t *testing.T) {
	ok := &Access{Default: "deny", Rules: []AccessRule{{Action: "allow", Users: []string{"carol", "CN=frank laptop"}, To: []string{"10.78.0.0/24", "2001:db8::/32"}, Ports: []string{"tcp/443", "udp/53", "tcp/8000-8100", "icmp"}}}}
	b := testBundle()
	b.Listeners[0].Access = ok
	if err := b.Validate(); err != nil {
		t.Fatalf("a good policy: %v", err)
	}
	for name, a := range map[string]*Access{
		"no default":               {Rules: ok.Rules},
		"odd action":               {Default: "deny", Rules: []AccessRule{{Action: "accept", Users: []string{"*"}, To: []string{"10.0.0.0/8"}}}},
		"no users":                 {Default: "deny", Rules: []AccessRule{{Action: "allow", To: []string{"10.0.0.0/8"}}}},
		"a host, not a prefix":     {Default: "deny", Rules: []AccessRule{{Action: "allow", Users: []string{"*"}, To: []string{"10.0.0.1; drop"}}}},
		"a port range upside down": {Default: "deny", Rules: []AccessRule{{Action: "allow", Users: []string{"*"}, To: []string{"10.0.0.0/8"}, Ports: []string{"tcp/90-80"}}}},
		"port zero":                {Default: "deny", Rules: []AccessRule{{Action: "allow", Users: []string{"*"}, To: []string{"10.0.0.0/8"}, Ports: []string{"udp/0"}}}},
		"sctp":                     {Default: "deny", Rules: []AccessRule{{Action: "allow", Users: []string{"*"}, To: []string{"10.0.0.0/8"}, Ports: []string{"sctp/1"}}}},
		"a newline in a user":      {Default: "deny", Rules: []AccessRule{{Action: "allow", Users: []string{"carol\n}"}, To: []string{"10.0.0.0/8"}}}},
	} {
		b := testBundle()
		b.Listeners[0].Access = a
		if err := b.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Listeners share a port only if they speak TLS over TCP, name their own port,
// and leave each name, and the port's default, to one of them.
func TestShareValidation(t *testing.T) {
	l := func(name, proto, port string, sh *Share) Listener {
		return Listener{Name: name, Protocol: proto, Options: map[string]string{"port": port}, Share: sh}
	}
	ok := []Listener{
		l("ssl", "anyconnect", "8443", &Share{Port: 443, Names: []string{"ac.example.com"}, Default: true}),
		l("sstp", "sstp", "4443", &Share{Port: 443, Names: []string{"sstp.example.com", "s.example.com"}}),
		l("pq", "pq-softether", "5555", &Share{Port: 443, Names: []string{"se.example.com"}}),
	}
	if err := (Bundle{Edge: "e", Listeners: ok}).Validate(); err != nil {
		t.Fatalf("a good shared port: %v", err)
	}
	for name, ls := range map[string][]Listener{
		"a UDP protocol":       {l("wg", "wireguard", "51820", &Share{Port: 443, Default: true})},
		"no own port":          {{Name: "ssl", Protocol: "anyconnect", Share: &Share{Port: 443, Default: true}}},
		"its own port":         {l("ssl", "anyconnect", "443", &Share{Port: 443, Default: true})},
		"no names, no default": {l("ssl", "anyconnect", "8443", &Share{Port: 443})},
		"a name twice":         {ok[0], l("b", "sstp", "4443", &Share{Port: 443, Names: []string{"ac.example.com"}})},
		"two defaults":         {ok[0], l("b", "sstp", "4443", &Share{Port: 443, Default: true})},
		"an upper-case name":   {l("ssl", "anyconnect", "8443", &Share{Port: 443, Names: []string{"AC.example.com"}})},
		"a name that isn't":    {l("ssl", "anyconnect", "8443", &Share{Port: 443, Names: []string{"a b"}})},
		"a listener on it":     {ok[0], l("gp", "gp", "443", nil)},
	} {
		if err := (Bundle{Edge: "e", Listeners: ls}).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Two ports, each with its own default and names, are fine.
	two := append(append([]Listener{}, ok...), l("forti", "fortinet", "10443", &Share{Port: 8000, Names: []string{"ac.example.com"}, Default: true}))
	if err := (Bundle{Edge: "e", Listeners: two}).Validate(); err != nil {
		t.Errorf("two shared ports: %v", err)
	}
}
