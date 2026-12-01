package web

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The built page names its bundle, and the service worker keeps exactly what
// was built: a file it lists that isn't there fails its install, and the
// installed app the first time the server is away.
func TestTheBuildIsWhole(t *testing.T) {
	if _, err := os.Stat("dist/index.html"); os.IsNotExist(err) {
		t.Skip("web/dist is not built; run make web.build")
	}
	page, err := os.ReadFile("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	refs := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(string(page), -1)
	if len(refs) < 3 {
		t.Fatalf("the page names %d files", len(refs))
	}
	for _, r := range refs {
		if strings.Contains(r[1], ":") || strings.HasPrefix(r[1], "./api/") {
			continue
		}
		if _, err := os.Stat(filepath.Join("dist", filepath.FromSlash(r[1]))); err != nil {
			t.Errorf("the page names %s, which wasn't built", r[1])
		}
	}
	sw, err := os.ReadFile("dist/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const SHELL = (\[[^\]]*\]);`).FindSubmatch(sw)
	if m == nil {
		t.Fatal("sw.js lists no shell")
	}
	for _, f := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(m[1], -1) {
		name := path.Clean(string(f[1]))
		if name == "." {
			continue
		}
		if _, err := os.Stat(filepath.Join("dist", filepath.FromSlash(name))); err != nil {
			t.Errorf("sw.js keeps %s, which wasn't built", name)
		}
	}
	if _, err := os.Stat("dist/capsule.js"); err != nil {
		t.Error("no capsule player: a capsule can't replay")
	}
}
