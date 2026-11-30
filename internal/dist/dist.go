// Package dist is the server's store of releases for netgraph-client: each
// release's signed manifest, and the archives clients run. Nothing goes in
// that the release key didn't sign, and every read checks it again, so a file
// changed on disk afterwards is refused rather than served.
package dist

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/release"
)

const (
	// ManifestFile and SignatureFile are a release's manifest and its
	// signature, as CI uploads them beside the archives.
	ManifestFile  = "release.json"
	SignatureFile = "release.json.sig"
	// DefaultDir is where the server keeps releases.
	DefaultDir = "/var/lib/netgraph/dist"
)

// clientBinaries are the archives clients run: every role's, and the stub's.
var clientBinaries = func() []string {
	var out []string
	for _, b := range release.Binaries {
		out = append(out, b)
	}
	return out
}()

var versionName = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// Normalize is a version as a store names it: without the tag's "v".
func Normalize(v string) string { return strings.TrimPrefix(strings.TrimSpace(v), "v") }

// Store is a directory of releases, one directory each.
type Store struct {
	Dir  string
	Keys []string // the release keys; release.Keys if empty
}

func (s Store) keys() []string {
	if len(s.Keys) > 0 {
		return s.Keys
	}
	return release.Keys
}

// Add brings a release in, through get (which reads a file of the release by
// name): its manifest first, checked against the release keys, then each
// archive it names, checked against the manifest. Only clients' archives,
// unless all. It returns how many archives the store now holds for it.
func (s Store) Add(get func(name string) ([]byte, error), all bool, log func(string)) (int, error) {
	raw, err := get(ManifestFile)
	if err != nil {
		return 0, err
	}
	sig, err := get(SignatureFile)
	if err != nil {
		return 0, err
	}
	m, err := release.Open(raw, sig, s.keys())
	if err != nil {
		return 0, err
	}
	v := Normalize(m.Version)
	if !versionName.MatchString(v) {
		return 0, fmt.Errorf("%q isn't a release version", m.Version)
	}
	dir := filepath.Join(s.Dir, v)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	n := 0
	for _, a := range m.Archives {
		if !all && !slices.Contains(clientBinaries, a.Binary) {
			continue
		}
		path := filepath.Join(dir, a.File)
		if b, err := os.ReadFile(path); err == nil && a.Check(b) == nil {
			n++
			continue
		}
		b, err := get(a.File)
		if err != nil {
			return n, err
		}
		if err := a.Check(b); err != nil {
			return n, err
		}
		if err := writeFile(path, b); err != nil {
			return n, err
		}
		n++
		if log != nil {
			log("  " + a.File)
		}
	}
	// The manifest last: a release is only offered once its archives are in.
	if err := writeFile(filepath.Join(dir, SignatureFile), sig); err != nil {
		return n, err
	}
	return n, writeFile(filepath.Join(dir, ManifestFile), raw)
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Versions are the releases the store holds a signed manifest for, newest first.
func (s Store) Versions() ([]string, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() || !versionName.MatchString(e.Name()) {
			continue
		}
		if _, err := os.Stat(filepath.Join(s.Dir, e.Name(), ManifestFile)); err == nil {
			out = append(out, e.Name())
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		switch {
		case buildinfo.Older(a, b):
			return 1
		case buildinfo.Older(b, a):
			return -1
		}
		return strings.Compare(b, a)
	})
	return out, nil
}

// Manifest is a release's manifest, checked again, and its bytes and
// signature as signed, for a client to check for itself.
func (s Store) Manifest(version string) (*release.Manifest, []byte, []byte, error) {
	v := Normalize(version)
	if !versionName.MatchString(v) {
		return nil, nil, nil, fmt.Errorf("%q isn't a release version", version)
	}
	raw, err := os.ReadFile(filepath.Join(s.Dir, v, ManifestFile))
	if err != nil {
		return nil, nil, nil, err
	}
	sig, err := os.ReadFile(filepath.Join(s.Dir, v, SignatureFile))
	if err != nil {
		return nil, nil, nil, err
	}
	m, err := release.Open(raw, sig, s.keys())
	if err != nil {
		return nil, nil, nil, err
	}
	return m, raw, sig, nil
}

// Archive is one archive of a release, checked against its manifest.
func (s Store) Archive(version, file string) ([]byte, error) {
	m, _, _, err := s.Manifest(version)
	if err != nil {
		return nil, err
	}
	for _, a := range m.Archives {
		if a.File != file {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Dir, Normalize(version), a.File))
		if err != nil {
			return nil, err
		}
		if err := a.Check(b); err != nil {
			return nil, err
		}
		return b, nil
	}
	return nil, fmt.Errorf("release %s has no %q: %w", version, file, os.ErrNotExist)
}

// Offer is the release the server offers its clients: its own version if the
// store holds it, so clients run what the server was built with; otherwise
// the newest it holds. "" if it holds none.
func (s Store) Offer(server string) (string, error) {
	vs, err := s.Versions()
	if err != nil || len(vs) == 0 {
		return "", err
	}
	if slices.Contains(vs, Normalize(server)) {
		return Normalize(server), nil
	}
	return vs[0], nil
}

// VerifyDir checks a directory holding a release as CI left it: the manifest
// against the release keys, and each archive it names that's there.
func VerifyDir(dir string) (*release.Manifest, int, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, 0, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, SignatureFile))
	if err != nil {
		return nil, 0, err
	}
	m, err := release.Open(raw, sig, release.Keys)
	if err != nil {
		return nil, 0, err
	}
	n := 0
	for _, a := range m.Archives {
		b, err := os.ReadFile(filepath.Join(dir, a.File))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return m, n, err
		}
		if err := a.Check(b); err != nil {
			return m, n, err
		}
		n++
	}
	return m, n, nil
}
