package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/xen0bit/netgraph/internal/store"
)

// The UI being built is served at /next/ beside the first one: its routes
// fall back to its own page, not the first UI's, and its hashed files are
// cached for good while pages are always checked. If this fails, /next/
// loads the old UI, or an upgrade leaves a stale page cached.
func TestTheNextUIBesideTheFirst(t *testing.T) {
	web := fstest.MapFS{
		"index.html":                 {Data: []byte("first")},
		"js/main.js":                 {Data: []byte("first js")},
		"next/index.html":            {Data: []byte("next")},
		"next/assets/main-abc123.js": {Data: []byte("next js")},
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	srv := httptest.NewServer(New(Config{Store: st, Web: web}))
	t.Cleanup(srv.Close)
	get := func(p string) (string, string) {
		t.Helper()
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Header.Get("Cache-Control")
	}
	for p, want := range map[string]string{"/": "first", "/fleet": "first", "/next/": "next", "/next": "next", "/next/fleet/box": "next", "/nextish": "first"} {
		if got, _ := get(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	if _, cc := get("/next/assets/main-abc123.js"); !strings.Contains(cc, "immutable") {
		t.Errorf("a hashed file: Cache-Control %q", cc)
	}
	for _, p := range []string{"/next/", "/js/main.js", "/"} {
		if _, cc := get(p); cc != "no-cache" {
			t.Errorf("%s: Cache-Control %q", p, cc)
		}
	}
}
