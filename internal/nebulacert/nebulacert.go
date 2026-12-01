// Package nebulacert makes and reads Nebula (v1) certificates, for the server
// to sign managed clients' certificates with a Nebula CA of its own and read
// a lighthouse's. It is netgraph's, not veepin's: the server may not import
// vpn/. The encoding must be byte-exact with veepin's and Nebula's, since a
// signature covers the marshalled details and a fingerprint is their hash;
// the edge lab connects a real veepin host with a certificate made here.
package nebulacert

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// PEM banners.
const (
	CertBanner       = "NEBULA CERTIFICATE"
	X25519KeyBanner  = "NEBULA X25519 PRIVATE KEY"
	Ed25519KeyBanner = "NEBULA ED25519 PRIVATE KEY"
)

// Certificate is a Nebula certificate, Curve25519 only.
type Certificate struct {
	Name     string
	Networks []netip.Prefix // the first is the host's own address, with the overlay's length
	// Subnets are networks beyond the overlay the host routes for (Nebula's
	// unsafe networks): a peer accepts traffic from them only from it.
	Subnets   []netip.Prefix
	Groups    []string
	NotBefore time.Time
	NotAfter  time.Time
	PublicKey []byte
	IsCA      bool
	Issuer    []byte // the signing CA's fingerprint, raw; empty for a CA
	Signature []byte
}

const (
	fCertDetails   = 1
	fCertSignature = 2

	fName      = 1
	fIps       = 2
	fSubnets   = 3
	fGroups    = 4
	fNotBefore = 5
	fNotAfter  = 6
	fPublicKey = 7
	fIsCA      = 8
	fIssuer    = 9
	fCurve     = 100
)

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendBytes(b []byte, field int, v []byte) []byte {
	b = appendVarint(b, uint64(field)<<3|2)
	b = appendVarint(b, uint64(len(v)))
	return append(b, v...)
}

func appendUint(b []byte, field int, v uint64) []byte {
	b = appendVarint(b, uint64(field)<<3)
	return appendVarint(b, v)
}

func appendPacked(b []byte, field int, vs []uint32) []byte {
	if len(vs) == 0 {
		return b
	}
	var packed []byte
	for _, v := range vs {
		packed = appendVarint(packed, uint64(v))
	}
	return appendBytes(b, field, packed)
}

// details is the signed part: fields ascending, proto3 zero values omitted,
// repeated scalars packed, as protobuf-go writes them.
func (c *Certificate) details() []byte {
	var b []byte
	if c.Name != "" {
		b = appendBytes(b, fName, []byte(c.Name))
	}
	b = appendPacked(b, fIps, prefixInts(c.Networks))
	b = appendPacked(b, fSubnets, prefixInts(c.Subnets))
	for _, g := range c.Groups {
		b = appendBytes(b, fGroups, []byte(g))
	}
	if !c.NotBefore.IsZero() {
		b = appendUint(b, fNotBefore, uint64(c.NotBefore.Unix()))
	}
	if !c.NotAfter.IsZero() {
		b = appendUint(b, fNotAfter, uint64(c.NotAfter.Unix()))
	}
	if len(c.PublicKey) > 0 {
		b = appendBytes(b, fPublicKey, c.PublicKey)
	}
	if c.IsCA {
		b = appendUint(b, fIsCA, 1)
	}
	if len(c.Issuer) > 0 {
		b = appendBytes(b, fIssuer, c.Issuer)
	}
	return b
}

func prefixInts(ps []netip.Prefix) []uint32 {
	ints := make([]uint32, 0, len(ps)*2)
	for _, p := range ps {
		a := p.Addr().As4()
		ints = append(ints, uint32(a[0])<<24|uint32(a[1])<<16|uint32(a[2])<<8|uint32(a[3]), ^uint32(0)<<(32-p.Bits()))
	}
	return ints
}

// Marshal is the whole certificate, signature included.
func (c *Certificate) Marshal() []byte {
	b := appendBytes(nil, fCertDetails, c.details())
	if len(c.Signature) > 0 {
		b = appendBytes(b, fCertSignature, c.Signature)
	}
	return b
}

// PEM is the certificate as Nebula reads it from disk.
func (c *Certificate) PEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: CertBanner, Bytes: c.Marshal()}))
}

// Fingerprint is the hex SHA-256 of the marshalled certificate: how a
// certificate names its issuer, and how a blocklist names a revoked one.
func (c *Certificate) Fingerprint() string {
	sum := sha256.Sum256(c.Marshal())
	return hex.EncodeToString(sum[:])
}

// Sign signs the certificate's details with a CA's key.
func (c *Certificate) Sign(key ed25519.PrivateKey) {
	c.Signature = ed25519.Sign(key, c.details())
}

// CheckSignature reports whether the CA holding pub signed c.
func (c *Certificate) CheckSignature(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, c.details(), c.Signature)
}

// NewCA makes a CA certificate and its key, valid until notAfter.
func NewCA(name string, notAfter time.Time) (*Certificate, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	c := &Certificate{Name: name, NotBefore: time.Now().Add(-time.Hour).Truncate(time.Second), NotAfter: notAfter.Truncate(time.Second), PublicKey: pub, IsCA: true}
	c.Sign(priv)
	return c, priv, nil
}

// Issue signs a host certificate for pub (an X25519 public key), as ca.
func Issue(ca *Certificate, key ed25519.PrivateKey, name string, network netip.Prefix, pub []byte, notAfter time.Time) (*Certificate, error) {
	if len(pub) != 32 {
		return nil, errors.New("nebulacert: an X25519 public key is 32 bytes")
	}
	if !network.Addr().Is4() {
		return nil, errors.New("nebulacert: Nebula v1 addresses are IPv4")
	}
	issuer, err := hex.DecodeString(ca.Fingerprint())
	if err != nil {
		return nil, err
	}
	c := &Certificate{Name: name, Networks: []netip.Prefix{network}, NotBefore: time.Now().Add(-5 * time.Minute).Truncate(time.Second),
		NotAfter: notAfter.Truncate(time.Second), PublicKey: append([]byte(nil), pub...), Issuer: issuer}
	c.Sign(key)
	return c, nil
}

// KeyPEM is an X25519 private key as Nebula reads it.
func KeyPEM(raw []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: X25519KeyBanner, Bytes: raw}))
}

// CAKeyPEM is a CA's Ed25519 key, the 64-byte form Nebula writes.
func CAKeyPEM(key ed25519.PrivateKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: Ed25519KeyBanner, Bytes: key}))
}

// ParseCAKeyPEM reads what CAKeyPEM wrote.
func ParseCAKeyPEM(s string) (ed25519.PrivateKey, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil || b.Type != Ed25519KeyBanner || len(b.Bytes) != ed25519.PrivateKeySize {
		return nil, errors.New("nebulacert: not a Nebula Ed25519 private key")
	}
	return ed25519.PrivateKey(b.Bytes), nil
}

// ParsePEM reads the first certificate in a PEM bundle. What a person put in
// a listener's configuration is read with it, so it is bounded.
func ParsePEM(s string) (*Certificate, error) {
	if len(s) > 64<<10 {
		return nil, errors.New("nebulacert: too large")
	}
	for rest := []byte(s); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("nebulacert: no Nebula certificate")
		}
		if b.Type == CertBanner {
			return Parse(b.Bytes)
		}
	}
}

// Parse reads a marshalled certificate.
func Parse(b []byte) (*Certificate, error) {
	c := &Certificate{}
	seen := false
	for len(b) > 0 {
		field, wire, rest, err := tag(b)
		if err != nil {
			return nil, err
		}
		b = rest
		if wire != 2 {
			return nil, errMalformed
		}
		v, rest, err := lenBytes(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch field {
		case fCertDetails:
			if err := c.parseDetails(v); err != nil {
				return nil, err
			}
			seen = true
		case fCertSignature:
			c.Signature = append([]byte(nil), v...)
		}
	}
	if !seen {
		return nil, errMalformed
	}
	return c, nil
}

var errMalformed = errors.New("nebulacert: malformed certificate")

func varint(b []byte) (uint64, []byte, error) {
	var v uint64
	for i := range b {
		if i == 10 {
			return 0, nil, errMalformed
		}
		v |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i] < 0x80 {
			return v, b[i+1:], nil
		}
	}
	return 0, nil, errMalformed
}

func tag(b []byte) (int, uint64, []byte, error) {
	v, rest, err := varint(b)
	if err != nil || v>>3 == 0 || v>>3 > 1<<20 {
		return 0, 0, nil, errMalformed
	}
	return int(v >> 3), v & 7, rest, nil
}

func lenBytes(b []byte) ([]byte, []byte, error) {
	n, rest, err := varint(b)
	if err != nil || n > uint64(len(rest)) {
		return nil, nil, errMalformed
	}
	return rest[:n], rest[n:], nil
}

func (c *Certificate) parseDetails(b []byte) error {
	var ints, subnets []uint32
	for len(b) > 0 {
		field, wire, rest, err := tag(b)
		if err != nil {
			return err
		}
		b = rest
		switch wire {
		case 0:
			v, rest, err := varint(b)
			if err != nil {
				return err
			}
			b = rest
			switch field {
			case fNotBefore:
				c.NotBefore = time.Unix(int64(v), 0)
			case fNotAfter:
				c.NotAfter = time.Unix(int64(v), 0)
			case fIsCA:
				c.IsCA = v != 0
			case fCurve:
				if v != 0 {
					return fmt.Errorf("nebulacert: curve %d isn't Curve25519", v)
				}
			}
		case 2:
			v, rest, err := lenBytes(b)
			if err != nil {
				return err
			}
			b = rest
			switch field {
			case fName:
				c.Name = string(v)
			case fIps, fSubnets:
				var got []uint32
				for len(v) > 0 {
					x, r, err := varint(v)
					if err != nil || x > 0xffffffff {
						return errMalformed
					}
					got, v = append(got, uint32(x)), r
				}
				if field == fIps {
					ints = got
				} else {
					subnets = got
				}
			case fGroups:
				c.Groups = append(c.Groups, string(v))
			case fPublicKey:
				c.PublicKey = append([]byte(nil), v...)
			case fIssuer:
				c.Issuer = append([]byte(nil), v...)
			}
		default:
			return errMalformed
		}
	}
	var err error
	if c.Networks, err = intPrefixes(ints); err != nil {
		return err
	}
	c.Subnets, err = intPrefixes(subnets)
	return err
}

func intPrefixes(ints []uint32) ([]netip.Prefix, error) {
	if len(ints)%2 != 0 {
		return nil, errMalformed
	}
	var out []netip.Prefix
	for i := 0; i < len(ints); i += 2 {
		a, mask := ints[i], ints[i+1]
		bits := 0
		for bits < 32 && mask&(1<<(31-uint(bits))) != 0 {
			bits++
		}
		if mask<<uint(bits) != 0 {
			return nil, errMalformed
		}
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), bits))
	}
	return out, nil
}
