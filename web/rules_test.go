package web

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The web UI shows hostnames, user agents and UPnP strings that came off the
// LAN, so it renders text only through JSX, which escapes it. These rules keep
// the ways around that out of web/app: if this fails, a string from the
// network could become markup, or a script, on the page.
func TestTheUIRendersTextOnly(t *testing.T) {
	rules := []struct {
		re    *regexp.Regexp
		why   string
		allow map[string]bool // files allowed, relative to web/app
	}{
		{regexp.MustCompile(`\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|dangerouslySetInnerHTML|document\.write|createContextualFragment|DOMParser`),
			"markup from a string: render with JSX", map[string]bool{}},
		{regexp.MustCompile(`\beval\(|new Function\(|setTimeout\(\s*["'\x60]`), "code from a string", nil},
		{regexp.MustCompile(`window\.(confirm|alert|prompt)|(^|[^.\w])alert\(`), "the browser's own dialogs: use ui/Dialog's confirm or prompt", nil},
		// The page's CSP allows no inline styles: set them through the CSSOM
		// (a ref's .style) or use a class.
		{regexp.MustCompile(`\sstyle=["{]|<style[\s>]`), "an inline style: the CSP refuses it", nil},
		{regexp.MustCompile(`\blocalStorage\b|\bsessionStorage\b`), "storage outside core/storage.ts", map[string]bool{"core/storage.ts": true}},
		{regexp.MustCompile(`href=\{\s*["'\x60]?javascript:|href="javascript:`), "a javascript: link", nil},
	}
	// confirm and prompt are ui/Dialog's, never the browser's.
	dialogCall := regexp.MustCompile(`(^|[^.\w])(confirm|prompt)\(`)
	dialogImport := regexp.MustCompile(`import\s*\{[^}]*\b(confirm|prompt)\b[^}]*\}\s*from\s*"[./]*(ui/)?Dialog"`)
	n := 0
	err := filepath.WalkDir("app", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !strings.HasSuffix(p, ".ts") && !strings.HasSuffix(p, ".tsx") || strings.HasSuffix(p, ".test.ts") || strings.HasSuffix(p, ".test.tsx") {
			return nil
		}
		n++
		rel := filepath.ToSlash(strings.TrimPrefix(p, "app"+string(filepath.Separator)))
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(b)
		for i, line := range strings.Split(src, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, r := range rules {
				if r.re.MatchString(line) && !r.allow[rel] {
					t.Errorf("web/app/%s:%d: %s\n\t%s", rel, i+1, r.why, strings.TrimSpace(line))
				}
			}
			if rel != "ui/Dialog.tsx" && dialogCall.MatchString(line) && !dialogImport.MatchString(src) {
				t.Errorf("web/app/%s:%d: confirm or prompt not from ui/Dialog\n\t%s", rel, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("checked only %d files: is web/app where the UI is?", n)
	}
}
