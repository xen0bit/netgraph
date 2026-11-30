package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xen0bit/netgraph/internal/clientproto"
)

// The vpn role keeps what the server sent it and connects with a profile:
// a secret it was given once is kept and reported by its digest, never sent
// back; a certificate request proves the key it made and keeps; the profile
// it writes names files only under its own directory; and a change to any of
// it is a new digest, so the role reconnects. If this fails, a managed
// client loses its secret on a restart, or keeps an old connection.
func TestTheVPNRoleConnectsWithAProfile(t *testing.T) {
	dir := t.TempDir()
	id, err := loadWGIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(id.csr, "CERTIFICATE REQUEST") || !strings.Contains(id.keyPEM, "PRIVATE KEY") {
		t.Fatal("no key and request for certificates")
	}
	s := &supervisor{log: slog.New(slog.NewTextHandler(io.Discard, nil)), vpn: id, state: state{Dir: dir, Name: "laptop"}}
	v := &clientproto.VPN{Protocol: "sstp", Options: map[string]string{"server": "vpn.example", "user": "laptop@client"},
		Files: map[string]string{"ca": "CA PEM"}, SecretOption: "password", Secret: "s3cret", Routes: []string{"10.0.0.0/24"}}
	sum := s.vpnConfig(v)
	if sum == "" {
		t.Fatal("no profile")
	}
	prof, err := os.ReadFile(filepath.Join(id.profileDir(), "profiles", clientproto.ProfileName+".json"))
	if err != nil || !strings.Contains(string(prof), `"password": "s3cret"`) || !strings.Contains(string(prof), filepath.Join(id.profileDir(), "files", "ca")) {
		t.Fatalf("profile: %s %v", prof, err)
	}
	args, env, err := s.argv("vpn")
	if err != nil || !slices.Equal(args[:3], []string{"connect", clientproto.ProfileName, "-full-tunnel=false"}) || !slices.Contains(args, "10.0.0.0/24") ||
		len(env) != 1 || !strings.HasPrefix(env[0], "VEEPIN_PROFILE_DIR=") {
		t.Fatalf("argv %v %v %v", args, env, err)
	}

	// Restarted, it still holds the secret, which the server doesn't send again.
	again, err := loadWGIdentity(dir)
	if err != nil || again.secret != "s3cret" {
		t.Fatalf("the secret after a restart: %q %v", again.secret, err)
	}
	s.vpn = again
	v.Secret = ""
	if s.vpnConfig(v) != sum {
		t.Error("the same connection, a different digest")
	}
	v.Files["ca"] = "ANOTHER CA"
	if s.vpnConfig(v) == sum {
		t.Error("a new CA, the same digest: it wouldn't reconnect")
	}
	if again.csr == "" || again.keyPEM != id.keyPEM {
		t.Error("the certificate key changed across a restart")
	}

	// A server can't make the client write outside its directory.
	v.Files = map[string]string{"../../etc/passwd": "x"}
	if s.vpnConfig(v) != "" {
		t.Error("a file option that's a path was written")
	}
}
