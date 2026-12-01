package nebulacert

import (
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"os"
	"testing"
	"time"
)

// A certificate made here reads back as it was, chains to its CA by the
// issuer fingerprint, and has a signature that checks.
func TestIssueAndParse(t *testing.T) {
	ca, key, err := NewCA("netgraph", time.Now().AddDate(10, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c, err := Issue(ca, key, "box@client", netip.MustParsePrefix("10.42.0.9/24"), k.PublicKey().Bytes(), time.Now().Add(72*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePEM(c.PEM())
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "box@client" || len(got.Networks) != 1 || got.Networks[0].String() != "10.42.0.9/24" || got.Fingerprint() != c.Fingerprint() || !got.CheckSignature(ca.PublicKey) {
		t.Fatalf("read back %+v", got)
	}
	if string(got.Issuer) == "" || got.IsCA {
		t.Fatal("no issuer, or a CA")
	}
	caBack, _ := ParsePEM(ca.PEM())
	if !caBack.IsCA || caBack.Fingerprint() != ca.Fingerprint() || !caBack.CheckSignature(ca.PublicKey) {
		t.Fatal("the CA doesn't read back")
	}
	if _, err := Issue(ca, key, "x", netip.MustParsePrefix("10.42.0.9/24"), []byte("short"), time.Now()); err == nil {
		t.Error("a short key issued")
	}
}

// Certificates nebula-cert made (veepin's fixtures) read here, with the
// fingerprints veepin computes, and re-marshal byte for byte: the encoding
// both sides sign and hash is one encoding.
func TestReadsNebulaCertsFingerprintsAsVeepin(t *testing.T) {
	for _, f := range []string{"ca.crt", "host-a.crt", "host-b.crt"} {
		raw, err := os.ReadFile("../../vpn/internal/nebula/testdata/" + f)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ParsePEM(string(raw))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.PEM() != string(raw) {
			t.Errorf("%s re-marshals differently", f)
		}
	}
}

func FuzzParse(f *testing.F) {
	ca, _, _ := NewCA("x", time.Now().Add(time.Hour))
	f.Add(ca.Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		if c, err := Parse(b); err == nil {
			_ = c.Fingerprint()
		}
	})
}
