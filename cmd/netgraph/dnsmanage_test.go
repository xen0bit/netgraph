package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/store"
	"github.com/xen0bit/netgraph/internal/wire"
)

func dnsTestManager(t *testing.T, f dnsFlags) (*dnsManager, *store.Store) {
	t.Helper()
	t.Setenv("NETGRAPH_DNS_UPSTREAM", "")
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sink := func(context.Context, string, string, []wire.Event) error { return nil }
	m, err := newDNSManager(f, st, sink, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return m, st
}

func view(t *testing.T, m *dnsManager) (dnsView, string) {
	t.Helper()
	v, err := m.DNSSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	return v.(dnsView), string(b)
}

// Turned on from the web UI, the DNS server runs, follows new settings, and
// stops when turned off. A custom upstream is stored but never shown, and
// kept when the form leaves it empty.
func TestDNSFromTheUI(t *testing.T) {
	m, _ := dnsTestManager(t, dnsFlags{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	if m.Status().Enabled {
		t.Fatal("on before anyone turned it on")
	}
	secret := "https://dns.example.net/dns-query/abc123secret"
	cfg := func(s string) error { return m.ConfigureDNS(ctx, json.RawMessage(s)) }
	if err := cfg(`{"enabled":true,"listen":"127.0.0.1:0","upstream":"custom","custom":"` + secret + `"}`); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "it runs", func() bool { return m.Status().Enabled })
	v, raw := view(t, m)
	if strings.Contains(raw, "abc123secret") || strings.Contains(raw, "dns-query") {
		t.Errorf("the custom upstream's URL came back: %s", raw)
	}
	if v.Upstream != "custom" || len(v.Upstreams) != 1 || !strings.Contains(v.Upstreams[0], "dns.example.net") {
		t.Errorf("view %+v", v)
	}
	if !strings.Contains(raw, `"block_mode":"null"`) {
		t.Errorf("no default block mode: %s", raw)
	}
	// Saved again without the URL: the stored one stays.
	if err := cfg(`{"enabled":true,"listen":"127.0.0.1:0","upstream":"custom","block_mode":"nxdomain"}`); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the new block mode", func() bool { return m.Status().BlockMode == "nxdomain" })
	var s dnsSettings
	if _, err := m.st.ServerSetting(ctx, dnsSettingsKey, &s); err != nil || s.Custom != secret {
		t.Errorf("custom upstream %q, %v", s.Custom, err)
	}
	// A preset drops it.
	if err := cfg(`{"enabled":true,"listen":"127.0.0.1:0","upstream":"quad9"}`); err != nil {
		t.Fatal(err)
	}
	var s2 dnsSettings
	if _, err := m.st.ServerSetting(ctx, dnsSettingsKey, &s2); err != nil || s2.Custom != "" {
		t.Errorf("custom upstream kept with a preset: %q", s2.Custom)
	}
	for _, bad := range []string{
		`{"enabled":true,"listen":"nonsense","upstream":"quad9"}`,
		`{"enabled":true,"listen":"example.com:53","upstream":"quad9"}`,
		`{"enabled":true,"listen":":5353","upstream":"opendns"}`,
		`{"enabled":true,"listen":":5353","upstream":"quad9","block_mode":"drop"}`,
		`{"enabled":true,"listen":":5353","upstream":"quad9","allow":["not a range"]}`,
		`{"enabled":true,"listen":":5353","upstream":"custom","custom":"ftp://x"}`,
	} {
		if err := cfg(bad); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("accepted %s: %v", bad, err)
		}
	}
	if err := cfg(`{"enabled":false,"upstream":"quad9"}`); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "it stops", func() bool { return !m.Status().Enabled })
}

// An address the server can't take is refused before it's saved, with why.
func TestDNSRefusesAnAddressItCantTake(t *testing.T) {
	m, _ := dnsTestManager(t, dnsFlags{})
	m.bindCheck = func(string) error { return bindHint(errors.New("listen udp :53: bind: permission denied")) }
	err := m.ConfigureDNS(context.Background(), json.RawMessage(`{"enabled":true,"listen":":53","upstream":"quad9"}`))
	if !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), "CAP_NET_BIND_SERVICE") {
		t.Errorf("got %v", err)
	}
}

// -dns-listen configures it entirely, as before: the UI only reads.
func TestDNSByFlags(t *testing.T) {
	t.Setenv("NETGRAPH_DNS_UPSTREAM", "udp://192.0.2.1")
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sink := func(context.Context, string, string, []wire.Event) error { return nil }
	m, err := newDNSManager(dnsFlags{listen: "127.0.0.1:0", blockMode: "null"}, st, sink, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ConfigureDNS(context.Background(), json.RawMessage(`{"enabled":false}`)); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("changed a flag-configured server: %v", err)
	}
	v, _ := view(t, m)
	if v.ConfiguredBy != "flags" || !v.UpstreamFixed || !v.Enabled {
		t.Errorf("view %+v", v)
	}
	if _, err := newDNSManager(dnsFlags{listen: ":5353"}, st, sink, nil, nil); err != nil {
		t.Errorf("with upstreams from the environment: %v", err)
	}
	t.Setenv("NETGRAPH_DNS_UPSTREAM", "")
	if _, err := newDNSManager(dnsFlags{listen: ":5353"}, st, sink, nil, nil); err == nil {
		t.Error("-dns-listen with no upstreams")
	}
}

func waitUntil(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 300 {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never: %s", what)
}
