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
