package dist

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/xen0bit/netgraph/internal/release"
)

// tarball is an archive as goreleaser makes it: the binary at its root.
func tarball(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct {
		n string
		b []byte
	}{{"README.md", []byte("hi")}, {name, body}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.n, Mode: 0o755, Size: int64(len(f.b)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.b); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// aRelease is a signed release of two archives, as CI leaves it.
func aRelease(t *testing.T) (files map[string][]byte, pub string) {
	t.Helper()
	privText, pubText, err := release.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := release.ParsePrivateKey(privText)
	files = map[string][]byte{
		"netgraph-sensor_1.2.3_linux_mipsle.tar.gz": tarball(t, "netgraph-sensor", []byte("sensor for mipsle")),
		"netgraph-sensor_1.2.3_linux_armv7.tar.gz":  tarball(t, "netgraph-sensor", []byte("sensor for armv7")),
		"netgraph_1.2.3_linux_amd64.tar.gz":         tarball(t, "netgraph", []byte("the server")),
		"checksums.txt":                             []byte("not an archive"),
	}
	m, err := release.Build("v1.2.3", files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	files[ManifestFile], files[SignatureFile] = raw, release.Sign(priv, raw)
	return files, pubText
}

func getFrom(files map[string][]byte) func(string) ([]byte, error) {
	return func(n string) ([]byte, error) {
		b, ok := files[n]
		if !ok {
			return nil, os.ErrNotExist
		}
		return b, nil
	}
}

// The store takes in only what the release key signed: the clients' archives,
// each checked, and the manifest last. A client gets the binary for its own
// platform, out of the archive. If this fails, a server could hand a router a
// binary nobody released.
func TestTheStoreHoldsOnlyWhatWasSigned(t *testing.T) {
	files, pub := aRelease(t)
	st := Store{Dir: t.TempDir(), Keys: []string{pub}}
	n, err := st.Add(getFrom(files), false, nil)
	if err != nil || n != 2 {
		t.Fatalf("added %d, %v", n, err)
	}
	if vs, _ := st.Versions(); len(vs) != 1 || vs[0] != "1.2.3" {
		t.Fatalf("versions %v", vs)
	}
	if v, _ := st.Offer("v9.9.9"); v != "1.2.3" {
		t.Errorf("offer for a server without its own release: %q", v)
	}
	m, _, _, err := st.Manifest("v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	a, ok := m.For("netgraph-sensor", release.Platform{OS: "linux", Arch: "arm", ARM: "7"})
	if !ok || a.ARM != "7" {
		t.Fatalf("armv7: %+v %v", a, ok)
	}
	if _, ok := m.For("netgraph-sensor", release.Platform{OS: "linux", Arch: "arm", ARM: "6"}); ok {
		t.Error("an armv6 machine was offered armv7 code")
	}
	b, err := st.Archive("1.2.3", a.File)
	if err != nil {
		t.Fatal(err)
	}
	bin, err := release.Extract(a, b)
	if err != nil || string(bin) != "sensor for armv7" {
		t.Fatalf("extract: %q %v", bin, err)
	}
	if _, err := st.Archive("1.2.3", "netgraph_1.2.3_linux_amd64.tar.gz"); err == nil {
		t.Error("served the server's own archive, which wasn't kept")
	}

	// A file changed on disk afterwards is refused, not served.
	if err := os.WriteFile(filepath.Join(st.Dir, "1.2.3", a.File), []byte("evil"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Archive("1.2.3", a.File); err == nil {
		t.Error("served an archive that no longer matches its manifest")
	}
}

func TestTheStoreRefusesWhatWasntSigned(t *testing.T) {
	files, pub := aRelease(t)
	other, _, _ := release.GenerateKey()
	for name, change := range map[string]func(map[string][]byte){
		"another key's signature": func(f map[string][]byte) {
			k, _ := release.ParsePrivateKey(other)
			f[SignatureFile] = release.Sign(k, f[ManifestFile])
		},
		"a manifest edited after signing": func(f map[string][]byte) {
			f[ManifestFile] = bytes.Replace(f[ManifestFile], []byte("1.2.3"), []byte("1.2.4"), 1)
		},
		"an archive swapped": func(f map[string][]byte) {
			f["netgraph-sensor_1.2.3_linux_mipsle.tar.gz"] = tarball(t, "netgraph-sensor", []byte("not what was signed"))
		},
	} {
		f := map[string][]byte{}
		for k, v := range files {
			f[k] = v
		}
		change(f)
		st := Store{Dir: t.TempDir(), Keys: []string{pub}}
		if _, err := st.Add(getFrom(f), false, nil); err == nil {
			t.Errorf("%s: added", name)
		}
		if vs, _ := st.Versions(); len(vs) != 0 {
			t.Errorf("%s: offered %v", name, vs)
		}
	}
	if _, _, _, err := (Store{Dir: t.TempDir()}).Manifest("../../etc"); err == nil {
		t.Error("a path for a version")
	}
	if _, err := (Store{Dir: t.TempDir()}).Archive("1.2.3", "x"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("nothing held: %v", err)
	}
}

// The release key built in is a real one, and its private half isn't here.
func TestTheBuiltInKeyIsPublic(t *testing.T) {
	for _, k := range release.Keys {
		if _, err := release.ParsePublicKey(k); err != nil {
			t.Errorf("%q: %v", k, err)
		}
		if _, err := release.ParsePrivateKey(k); err == nil {
			t.Error("a private key is built in")
		}
	}
}
