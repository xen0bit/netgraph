// Package release describes a release's binaries and proves where they came
// from: a manifest (release.json) of every archive's name, platform and
// SHA-256, signed with the project's release key, whose public half is built
// into netgraph and netgraph-client.
//
// The server only mirrors what a release signed: it can choose which signed
// version a client runs, but can't hand a client a binary of its own making.
// The private key never touches a server; CI signs with it (`netgraph release
// sign`), from a secret.
package release

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Binaries a client can be given, by role.
var Binaries = map[string]string{
	"sensor": "netgraph-sensor",
	"agent":  "netgraph-agent",
	"edge":   "netgraph-edge",
	"vpn":    "veepin",
	"client": "netgraph-client",
}

// Manifest is a release's archives.
type Manifest struct {
	Version  string    `json:"version"`
	Created  time.Time `json:"created"`
	Archives []Archive `json:"archives"`
}

// Archive is one release archive: a tar.gz or zip holding Binary at its root.
type Archive struct {
	File   string `json:"file"`
	Binary string `json:"binary"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	ARM    string `json:"arm,omitempty"` // 5, 6 or 7 for GOARCH=arm
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Platform is how a machine names its own: GOOS, GOARCH and, on arm, GOARM.
type Platform struct{ OS, Arch, ARM string }

// For is the archive of binary for p, if the release has one. An arm machine
// takes the highest ARM version it can run: v7 runs v6 and v5 code.
func (m *Manifest) For(binary string, p Platform) (Archive, bool) {
	var best Archive
	ok := false
	for _, a := range m.Archives {
		if a.Binary != binary || a.OS != p.OS || a.Arch != p.Arch {
			continue
		}
		if a.Arch == "arm" && p.ARM != "" && a.ARM > p.ARM {
			continue
		}
		if !ok || a.ARM > best.ARM {
			best, ok = a, true
		}
	}
	return best, ok
}

// archiveName is goreleaser's name_template: binary_version_os_arch[vN].ext.
var archiveName = regexp.MustCompile(`^([a-z][a-z0-9-]*)_([0-9][0-9A-Za-z.+-]*)_([a-z0-9]+)_([a-z0-9]+?)(?:v([5-7]))?\.(tar\.gz|zip)$`)

// ParseArchiveName reads a release archive's file name.
func ParseArchiveName(file string) (Archive, string, bool) {
	m := archiveName.FindStringSubmatch(file)
	if m == nil {
		return Archive{}, "", false
	}
	known := false
	for _, b := range Binaries {
		known = known || b == m[1]
	}
	if !known {
		return Archive{}, "", false
	}
	return Archive{File: file, Binary: m[1], OS: m[3], Arch: m[4], ARM: m[5]}, m[2], true
}

// Build makes the manifest of version from archive files, read by name.
func Build(version string, files map[string][]byte) (*Manifest, error) {
	m := &Manifest{Version: version, Created: time.Now().UTC().Truncate(time.Second)}
	want := strings.TrimPrefix(version, "v")
	for name, b := range files {
		a, v, ok := ParseArchiveName(name)
		if !ok {
			continue
		}
		if v != want {
			return nil, fmt.Errorf("%s is version %s, not %s", name, v, want)
		}
		sum := sha256.Sum256(b)
		a.SHA256, a.Size = hex.EncodeToString(sum[:]), int64(len(b))
		m.Archives = append(m.Archives, a)
	}
	if len(m.Archives) == 0 {
		return nil, errors.New("no release archives among the files")
	}
	slices.SortFunc(m.Archives, func(a, b Archive) int { return strings.Compare(a.File, b.File) })
	return m, nil
}

// Check is whether b is the archive the manifest names.
func (a Archive) Check(b []byte) error {
	if int64(len(b)) != a.Size {
		return fmt.Errorf("%s: %d bytes, the release says %d", a.File, len(b), a.Size)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != a.SHA256 {
		return fmt.Errorf("%s: its SHA-256 isn't the release's", a.File)
	}
	return nil
}

// --- signing ---------------------------------------------------------------------

const (
	privPrefix = "netgraph-release-key:"
	pubPrefix  = "netgraph-release-pub:"
	sigContext = "netgraph-release-v1\n"
	// MaxManifest bounds a manifest: a few hundred archives.
	MaxManifest = 1 << 20
)

// Keys are the public keys a release may be signed with. The first is
// current; one stays here for a while after it's replaced, so that clients
// built before still accept releases signed with the new one only once
// they've been given a build that knows it.
var Keys = []string{currentKey}

// GenerateKey makes a release key pair, as text.
func GenerateKey() (priv, pub string, err error) {
	p, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", err
	}
	return privPrefix + base64.StdEncoding.EncodeToString(k), pubPrefix + base64.StdEncoding.EncodeToString(p), nil
}

// ParsePrivateKey reads a private key's text.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), privPrefix))
	if err != nil || !strings.HasPrefix(strings.TrimSpace(s), privPrefix) || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("not a netgraph release key")
	}
	return ed25519.PrivateKey(b), nil
}

// ParsePublicKey reads a public key's text.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), pubPrefix))
	if err != nil || !strings.HasPrefix(strings.TrimSpace(s), pubPrefix) || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not a netgraph release public key")
	}
	return ed25519.PublicKey(b), nil
}

// PublicKeyText is a private key's public half, as text.
func PublicKeyText(k ed25519.PrivateKey) string {
	return pubPrefix + base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

// Sign signs a manifest's bytes.
func Sign(k ed25519.PrivateKey, manifest []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(k, append([]byte(sigContext), manifest...))) + "\n")
}

// Open checks the signature over raw against keys and reads the manifest.
// Nothing is read from raw before its signature is checked.
func Open(raw, sig []byte, keys []string) (*Manifest, error) {
	if len(raw) > MaxManifest {
		return nil, errors.New("release manifest too large")
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(s) != ed25519.SignatureSize {
		return nil, errors.New("release signature isn't one")
	}
	signed := false
	for _, kt := range keys {
		k, err := ParsePublicKey(kt)
		if err == nil && ed25519.Verify(k, append([]byte(sigContext), raw...), s) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, errors.New("release manifest isn't signed with a netgraph release key")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	for _, a := range m.Archives {
		if p, v, ok := ParseArchiveName(a.File); !ok || p.Binary != a.Binary || p.OS != a.OS || p.Arch != a.Arch || p.ARM != a.ARM || v != strings.TrimPrefix(m.Version, "v") {
			return nil, fmt.Errorf("release manifest names %q inconsistently", a.File)
		}
	}
	return &m, nil
}

// --- unpacking ---------------------------------------------------------------------

// MaxBinary bounds a binary taken out of an archive.
const MaxBinary = 256 << 20

// Extract takes binary out of an archive's bytes: from the root of a tar.gz,
// or a zip (binary.exe on Windows). The archive was checked against the
// signed manifest first; this still bounds what it reads.
func Extract(a Archive, b []byte) ([]byte, error) {
	name := a.Binary
	if a.OS == "windows" {
		name += ".exe"
	}
	if strings.HasSuffix(a.File, ".zip") {
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return nil, err
		}
		for _, f := range z.File {
			if f.Name == name {
				if f.UncompressedSize64 > MaxBinary {
					return nil, errors.New("binary too large")
				}
				r, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer r.Close()
				return readMax(r)
			}
		}
		return nil, fmt.Errorf("%s has no %s", a.File, name)
	}
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s has no %s", a.File, name)
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && strings.TrimPrefix(h.Name, "./") == name {
			if h.Size > MaxBinary {
				return nil, errors.New("binary too large")
			}
			return readMax(tr)
		}
	}
}

func readMax(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBinary+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBinary {
		return nil, errors.New("binary too large")
	}
	return b, nil
}
