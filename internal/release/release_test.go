package release

import (
	"testing"
)

// A manifest and its signature come from a server, or a download: whatever
// they hold, Open returns, and accepts nothing it didn't verify.
func FuzzOpen(f *testing.F) {
	priv, pub, _ := GenerateKey()
	k, _ := ParsePrivateKey(priv)
	good := []byte(`{"version":"1.0.0","archives":[{"file":"netgraph-sensor_1.0.0_linux_amd64.tar.gz","binary":"netgraph-sensor","os":"linux","arch":"amd64","sha256":"00","size":1}]}`)
	f.Add(good, Sign(k, good))
	f.Add([]byte("{}"), []byte("AAAA"))
	f.Fuzz(func(t *testing.T, raw, sig []byte) {
		if _, err := Open(raw, sig, []string{pub}); err == nil && string(raw) != string(good) {
			t.Fatalf("accepted a manifest nobody signed: %q", raw)
		}
	})
}

// An archive's bytes are checked against the manifest before they're opened,
// but Extract still bounds what it reads.
func FuzzExtract(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b, 0, 0}, false)
	f.Add([]byte("PK\x03\x04"), true)
	f.Fuzz(func(t *testing.T, b []byte, zip bool) {
		a := Archive{File: "netgraph-sensor_1.0.0_linux_amd64.tar.gz", Binary: "netgraph-sensor", OS: "linux", Arch: "amd64"}
		if zip {
			a.File, a.OS = "netgraph-agent_1.0.0_windows_amd64.zip", "windows"
		}
		if out, err := Extract(a, b); err == nil && len(out) > MaxBinary {
			t.Fatal("unbounded")
		}
	})
}

func TestArchiveNames(t *testing.T) {
	for name, want := range map[string]Archive{
		"netgraph-sensor_0.3.0_linux_armv5.tar.gz":    {Binary: "netgraph-sensor", OS: "linux", Arch: "arm", ARM: "5"},
		"netgraph-agent_0.3.0_windows_arm64.zip":      {Binary: "netgraph-agent", OS: "windows", Arch: "arm64"},
		"veepin_0.3.0_darwin_amd64.tar.gz":            {Binary: "veepin", OS: "darwin", Arch: "amd64"},
		"netgraph-sensor_0.3.0_linux_mips64le.tar.gz": {Binary: "netgraph-sensor", OS: "linux", Arch: "mips64le"},
	} {
		got, v, ok := ParseArchiveName(name)
		if !ok || v != "0.3.0" || got.Binary != want.Binary || got.OS != want.OS || got.Arch != want.Arch || got.ARM != want.ARM {
			t.Errorf("%s: %+v %q %v", name, got, v, ok)
		}
	}
	for _, bad := range []string{"checksums.txt", "netgraph-sensor_0.3.0_linux_amd64.tar.gz.sig", "other_0.3.0_linux_amd64.tar.gz", "../netgraph-sensor_0.3.0_linux_amd64.tar.gz"} {
		if _, _, ok := ParseArchiveName(bad); ok {
			t.Errorf("%s read as an archive", bad)
		}
	}
}
