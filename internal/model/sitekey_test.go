package model

import "testing"

func TestScopedKey(t *testing.T) {
	for _, c := range []struct {
		base string
		site int64
		key  string
	}{
		{"172.17.0.2", 2, "172.17.0.2@2"},
		{"172.17.0.2", 1, "172.17.0.2"},
		{"172.17.0.2", 0, "172.17.0.2"},
		{"fe80::1", 12, "fe80::1@12"},
		{"02:42:ac:11:00:02", 3, "02:42:ac:11:00:02@3"},
	} {
		if got := ScopedKey(c.base, c.site); got != c.key {
			t.Errorf("ScopedKey(%q, %d) = %q", c.base, c.site, got)
		}
		base, site := SplitScopedKey(c.key)
		want := c.site
		if want <= 1 {
			want = 0
		}
		if base != c.base || site != want {
			t.Errorf("SplitScopedKey(%q) = %q, %d", c.key, base, site)
		}
	}
	// Only a trailing @ and a site id past the default is a suffix.
	for _, k := range []string{"user@example.com", "a@1", "a@0", "a@02", "a@", "@3", "a@+3", "a@-3", "a@3x"} {
		if base, site := SplitScopedKey(k); base != k || site != 0 {
			t.Errorf("SplitScopedKey(%q) = %q, %d", k, base, site)
		}
	}
	if a, site, err := ParseIPKey("10.0.0.5@4"); err != nil || a.String() != "10.0.0.5" || site != 4 {
		t.Errorf("ParseIPKey: %v %d %v", a, site, err)
	}
	if _, _, err := ParseIPKey("10.0.0.5@x"); err == nil {
		t.Error("ParseIPKey took a bad suffix")
	}
}

func TestLocallyAdministered(t *testing.T) {
	for mac, want := range map[string]bool{
		"02:42:ac:11:00:02": true,  // Docker
		"3c:22:fb:00:00:64": false, // a vendor's
		"da:a1:19:00:00:01": true,  // a phone's private address
		"01:00:5e:00:00:fb": false, // multicast
		"03:00:00:00:00:00": false, // multicast, and local
		"":                  false,
		"zz:00":             false,
	} {
		if got := LocallyAdministered(mac); got != want {
			t.Errorf("LocallyAdministered(%q) = %v", mac, got)
		}
	}
}
