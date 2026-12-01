package model

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The web UI's parser (web/app/core/filters.ts) and this one read the filter box
// the same way: test/browser holds filters.js to the same cases. If this
// fails, a filter typed in the TUI and in the browser shows different traffic.
func TestFilterTextCases(t *testing.T) {
	b, err := os.ReadFile("testdata/filtertext.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text   string            `json:"text"`
		Params map[string]string `json:"params"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		f, err := ParseFilterText(c.Text)
		if err != nil {
			t.Errorf("%q: %v", c.Text, err)
			continue
		}
		v := f.Values()
		if len(v) != len(c.Params) {
			t.Errorf("%q = %v, want %v", c.Text, v, c.Params)
			continue
		}
		for k, want := range c.Params {
			if v.Get(k) != want {
				t.Errorf("%q: %s = %q, want %q", c.Text, k, v.Get(k), want)
			}
		}
		// What it writes back reads the same.
		again, err := ParseFilterText(f.Text())
		if err != nil || again.Values().Encode() != v.Encode() {
			t.Errorf("%q wrote %q, which reads %v (%v)", c.Text, f.Text(), again.Values(), err)
		}
		// And the API reads the parameters to the same filter.
		api, err := ParseFilter(v, time.Now())
		if err != nil || api.Values().Encode() != v.Encode() {
			t.Errorf("%q: the API read %v (%v)", c.Text, api.Values(), err)
		}
	}
	for _, bad := range []string{"bogus:1", "port:http", "-multicast:1", "session:abc", "process:curl"} {
		if _, err := ParseFilterText(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Whatever is typed, the parser returns: no panic, and what it accepts
// round-trips through its own text.
func FuzzFilterText(f *testing.F) {
	for _, s := range []string{"device:alice-* -domain:x", `"a b" -'c d'`, `\`, "-", "-:", "process:device:x/y", "session:9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseFilterText(s)
		if err != nil {
			return
		}
		again, err := ParseFilterText(v.Text())
		if err != nil {
			t.Fatalf("%q wrote %q, which fails: %v", s, v.Text(), err)
		}
		if again.Values().Encode() != v.Values().Encode() {
			t.Fatalf("%q: %v, then %v", s, v.Values(), again.Values())
		}
	})
}
