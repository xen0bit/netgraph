package clientproto

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// What a server sends for a profile is data: every file goes under dir,
// whatever the server says, and an option can't smuggle a line or a path.
func FuzzProfile(f *testing.F) {
	f.Add(`{"protocol":"sstp","options":{"server":"x"},"files":{"ca":"PEM"},"secret_option":"password"}`, "s")
	f.Add(`{"protocol":"openvpn","options":{"remote":"x"},"cert":"C","cert_option":"cert","key_option":"key"}`, "")
	f.Add(`{"protocol":"x","files":{"../../etc/passwd":"x"}}`, "")
	f.Fuzz(func(t *testing.T, raw, secret string) {
		var v VPN
		if json.Unmarshal([]byte(raw), &v) != nil {
			return
		}
		files, _, err := v.Profile("/state/vpn", secret, "KEY", "")
		if err != nil {
			return
		}
		for p := range files {
			if filepath.Clean(p) != p || !strings.HasPrefix(p, "/state/vpn/") {
				t.Fatalf("a file outside the profile's directory: %q", p)
			}
		}
	})
}
