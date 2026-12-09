package model

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The filter box's grammar, which the TUI and the web UI share: "key:value"
// terms, a bare word for a name, an address or MAC typed bare, and "-" in front
// of a term to leave out what it matches. web/app/core/filters.ts reads the same
// text into the same API parameters; testdata/filtertext.json holds both to it.

// filterAliases are other spellings of a key.
var filterAliases = map[string]string{"dev": "device", "d": "device", "name": "domain", "host": "domain",
	"as": "asn", "country": "cc", "direction": "dir", "fp": "ja4"}

// FilterKeys are the keys the grammar knows, for errors and suggestions.
var FilterKeys = []string{"device", "type", "owner", "group", "ip", "domain", "port", "proto", "app", "dir", "asn", "cc",
	"process", "user", "session", "sensor", "site", "ja4", "multicast"}

func isFilterKey(k string) bool {
	for _, x := range FilterKeys {
		if x == k {
			return true
		}
	}
	return false
}

// ParseFilterText reads the filter box's text.
func ParseFilterText(s string) (Filter, error) {
	var f, not Filter
	if !utf8.ValidString(s) {
		return f, fmt.Errorf("the filter isn't UTF-8 text")
	}
	for _, tok := range SplitFilterText(s) {
		into := &f
		if len(tok) > 1 && tok[0] == '-' {
			into, tok = &not, tok[1:]
		}
		k, v, ok := strings.Cut(tok, ":")
		one := strings.Count(tok, ":") == 1
		if a, alias := filterAliases[k]; alias && one {
			k = a
		}
		// A key's value may hold colons of its own (domain::0: is a name);
		// many colons after a word that isn't a key are an address or a MAC.
		if !ok || !one && !isFilterKey(k) {
			// A bare word, or an IPv6 address or MAC typed bare.
			var err error
			base, site := SplitScopedKey(tok)
			switch {
			case site != 0 && strings.Count(base, ":") == 5 && len(base) == 17:
				// A device with its site: 02:42:ac:11:00:02@2.
				err = into.setTerm("device", tok)
			case site != 0 && into.setTerm("ip", tok) == nil:
				// An address with its site: 172.17.0.2@2.
			case strings.Count(tok, ":") == 5 && len(tok) == 17:
				err = into.setTerm("device", tok)
			case strings.Count(tok, ":") >= 2 && into.setTerm("ip", tok) == nil:
			default:
				err = into.setTerm("domain", tok)
			}
			if err != nil {
				return f, err
			}
			continue
		}
		if err := into.setTerm(k, v); err != nil {
			return f, err
		}
	}
	if not.Multicast {
		return f, fmt.Errorf("-multicast: leave multicast out by not asking for it")
	}
	if not.terms() {
		f.Not = &not
	}
	return f, nil
}

// setTerm sets one key's value, as ParseFilter would read it from a URL.
func (f *Filter) setTerm(k, v string) error {
	switch k {
	case "type", "owner", "group":
		// The server reads these through its device filter.
		f.Device = k + ":" + v
		return nil
	case "multicast":
		f.Multicast = v == "1" || v == "true" || v == "yes"
		return nil
	}
	if !isFilterKey(k) {
		return fmt.Errorf("unknown filter %q (%s)", k, strings.Join(FilterKeys, ", "))
	}
	var g Filter
	if err := g.parseTerms(map[string][]string{k: {v}}, ""); err != nil {
		return err
	}
	switch k {
	case "device":
		f.Device = g.Device
	case "ip":
		f.IP = g.IP
	case "domain":
		f.Domain = g.Domain
	case "port":
		f.Port = g.Port
	case "proto":
		f.Proto = g.Proto
	case "app":
		f.App = g.App
	case "dir":
		f.Dir = g.Dir
	case "asn":
		f.ASN = g.ASN
	case "cc":
		f.Country = g.Country
	case "process":
		f.Process = g.Process
	case "user":
		f.User = g.User
	case "session":
		f.Session = g.Session
	case "sensor":
		f.Sensor = g.Sensor
	case "site":
		f.Site = g.Site
	case "ja4":
		f.JA4 = g.JA4
	}
	return nil
}

// SplitFilterText splits on spaces that aren't inside single or double
// quotes, and honours backslash escapes, so a label with spaces survives.
func SplitFilterText(s string) []string {
	var out []string
	var b strings.Builder
	var quote rune
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
		case r == ' ' || r == '\t':
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// quoteFilterValue wraps a value holding whitespace or quotes.
func quoteFilterValue(v string) string {
	if !strings.ContainsAny(v, " \t\"'\\") {
		return v
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"`
}

// Text renders the filter as the tokens ParseFilterText reads.
func (f Filter) Text() string {
	parts := f.textTerms("")
	if f.Multicast {
		parts = append(parts, "multicast:1")
	}
	if f.Not != nil {
		parts = append(parts, f.Not.textTerms("-")...)
	}
	return strings.Join(parts, " ")
}

func (f Filter) textTerms(prefix string) []string {
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, prefix+k+":"+quoteFilterValue(v))
		}
	}
	add("device", f.Device)
	add("ip", f.IP)
	add("domain", f.Domain)
	if f.Port != 0 {
		add("port", strconv.Itoa(f.Port))
	}
	add("proto", f.Proto)
	add("app", f.App)
	add("dir", f.Dir)
	if f.ASN != 0 {
		add("asn", strconv.FormatUint(uint64(f.ASN), 10))
	}
	add("cc", f.Country)
	add("process", f.Process)
	add("user", f.User)
	if f.Session != 0 {
		add("session", strconv.FormatInt(f.Session, 10))
	}
	add("sensor", f.Sensor)
	add("site", f.Site)
	add("ja4", f.JA4)
	return parts
}
