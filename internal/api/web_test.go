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

// The UI's routes are the page's, its hashed files are cached for good, and
// the page and the service worker are always checked. If this fails, a link
// into the UI is a 404, or an upgrade leaves a stale page cached.
func TestTheUIIsServed(t *testing.T) {
	web := fstest.MapFS{
		"index.html":            {Data: []byte("page")},
		"sw.js":                 {Data: []byte("worker")},
		"assets/main-abc123.js": {Data: []byte("js")},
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
	for p, want := range map[string]string{"/": "page", "/fleet": "page", "/fleet/machines/box": "page", "/assets/": "page", "/assets/main-abc123.js": "js"} {
		if got, _ := get(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	if _, cc := get("/assets/main-abc123.js"); !strings.Contains(cc, "immutable") {
		t.Errorf("a hashed file: Cache-Control %q", cc)
	}
	for _, p := range []string{"/", "/sw.js", "/fleet"} {
		if _, cc := get(p); cc != "no-cache" {
			t.Errorf("%s: Cache-Control %q", p, cc)
		}
	}
}
