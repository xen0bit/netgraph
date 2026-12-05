package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/xen0bit/netgraph/internal/dnsserver"
	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/sources"
	"github.com/xen0bit/netgraph/internal/store"
)

// dnsSettingsKey is where the DNS server's settings from the web UI are kept.
const dnsSettingsKey = "dns"

// dnsPresets are upstreams a person picks by name: public resolvers over TLS,
// holding no account's secret.
var dnsPresets = map[string]string{
	"cloudflare": "tls://1.1.1.1#cloudflare-dns.com, tls://1.0.0.1#cloudflare-dns.com",
	"quad9":      "tls://9.9.9.9#dns.quad9.net, tls://149.112.112.112#dns.quad9.net",
	"google":     "tls://8.8.8.8#dns.google, tls://8.8.4.4#dns.google",
}

// dnsSettings are the DNS server's settings as stored. Custom may hold a
// token in its URL: no route returns it.
type dnsSettings struct {
	Enabled   bool     `json:"enabled"`
	Listen    string   `json:"listen"`
	Allow     []string `json:"allow"`
	BlockMode string   `json:"block_mode"`
	Upstream  string   `json:"upstream"` // a preset's name, or "custom"
	Custom    string   `json:"custom,omitempty"`
}

// dnsView is what a person reads: the custom upstream only by scheme and host.
type dnsView struct {
	ConfiguredBy  string   `json:"configured_by"` // "flags" (read-only) or "settings"
	Enabled       bool     `json:"enabled"`
	Listen        string   `json:"listen"`
	Allow         []string `json:"allow"`
	BlockMode     string   `json:"block_mode"`
	Upstream      string   `json:"upstream"`
	UpstreamFixed bool     `json:"upstream_fixed"` // a file or the environment names them, and wins
	Upstreams     []string `json:"upstreams"`      // what's in effect, by scheme and host
	Presets       []string `json:"presets"`
	Error         string   `json:"error,omitempty"`
}

// dnsManager runs netgraph's DNS server as the flags or the web UI set it,
// and starts it again on new settings. The flags, when -dns-listen is set,
// configure it entirely, as before the UI could.
type dnsManager struct {
	flags dnsFlags
	st    *store.Store
	sink  sources.Sink
	local []netip.Prefix
	log   *slog.Logger
	// fixedUps are the upstreams from -dns-upstream-file or the
	// environment, which win over the UI's.
	fixedUps []dnsserver.Upstream
	// bindCheck tries an address before it's saved; tests replace it.
	bindCheck func(listen string) error

	kick chan struct{}

	mu        sync.Mutex
	cur       *dnsControl
	curCfg    string
	curListen string
	lastErr   string
}

func newDNSManager(f dnsFlags, st *store.Store, sink sources.Sink, local []netip.Prefix, log *slog.Logger) (*dnsManager, error) {
	m := &dnsManager{flags: f, st: st, sink: sink, local: local, log: log, kick: make(chan struct{}, 1), bindCheck: tryBind}
	var err error
	switch {
	case f.upstreamFile != "":
		m.fixedUps, err = dnsserver.ReadUpstreams(f.upstreamFile)
	case os.Getenv("NETGRAPH_DNS_UPSTREAM") != "":
		m.fixedUps, err = dnsserver.ParseUpstreams(os.Getenv("NETGRAPH_DNS_UPSTREAM"))
	}
	if err != nil {
		return nil, fmt.Errorf("dns upstreams: %w", err)
	}
	if f.listen != "" {
		if m.fixedUps == nil {
			return nil, fmt.Errorf("-dns-listen needs upstream resolvers: -dns-upstream-file or $NETGRAPH_DNS_UPSTREAM")
		}
		if _, err := parsePrefixes("-dns-allow", f.allow); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *dnsManager) byFlags() bool { return m.flags.listen != "" }

// effective is the configuration to run now, and a key that changes when
// it does; an empty key runs none.
func (m *dnsManager) effective(ctx context.Context) (dnsFlags, []dnsserver.Upstream, string, error) {
	if m.byFlags() {
		return m.flags, m.fixedUps, "flags", nil
	}
	var s dnsSettings
	if _, err := m.st.ServerSetting(ctx, dnsSettingsKey, &s); err != nil {
		return dnsFlags{}, nil, "", err
	}
	if !s.Enabled {
		return dnsFlags{}, nil, "", nil
	}
	ups := m.fixedUps
	if ups == nil {
		var err error
		if ups, err = s.upstreams(); err != nil {
			return dnsFlags{}, nil, "", err
		}
	}
	key, _ := json.Marshal(s)
	return dnsFlags{listen: s.Listen, allow: strings.Join(s.Allow, ","), blockMode: s.BlockMode}, ups, string(key), nil
}

func (s dnsSettings) upstreams() ([]dnsserver.Upstream, error) {
	text := dnsPresets[s.Upstream]
	if s.Upstream == "custom" {
		text = s.Custom
	}
	if text == "" {
		return nil, errors.New("no upstream resolvers chosen")
	}
	return dnsserver.ParseUpstreams(text)
}

// Run keeps the DNS server as it's configured until ctx ends.
func (m *dnsManager) Run(ctx context.Context) {
	var cancel context.CancelFunc
	var done chan struct{}
	stop := func() {
		if cancel != nil {
			cancel()
			<-done
			cancel, done = nil, nil
		}
		m.mu.Lock()
		m.cur, m.curCfg = nil, ""
		m.mu.Unlock()
	}
	defer stop()
	for {
		f, ups, key, err := m.effective(ctx)
		m.mu.Lock()
		same := key == m.curCfg && (key == "" || m.cur != nil)
		m.mu.Unlock()
		if !same {
			stop()
			m.setErr(err)
			if key != "" {
				c, err := newDNSControlWith(f, ups, m.st, m.sink, m.local, m.log)
				if err != nil {
					m.setErr(err)
				} else {
					cctx, ccancel := context.WithCancel(ctx)
					cancel = ccancel
					done = make(chan struct{})
					m.mu.Lock()
					m.cur, m.curCfg, m.curListen = c, key, f.listen
					m.mu.Unlock()
					go func(done chan struct{}) {
						defer close(done)
						if err := c.Run(cctx); err != nil && cctx.Err() == nil {
							m.log.Error("dns server", "err", err)
							m.setErr(err)
							m.mu.Lock()
							if m.cur == c {
								m.cur = nil
							}
							m.mu.Unlock()
						}
					}(done)
					m.log.Info("dns server", "listen", f.listen, "upstreams", len(ups))
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-m.kick:
		}
	}
}

func (m *dnsManager) setErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastErr = ""
	if err != nil {
		m.lastErr = err.Error()
	}
}

// Status is the running server's, or a stopped one's.
func (m *dnsManager) Status() *model.DNSServerStatus {
	m.mu.Lock()
	c, e := m.cur, m.lastErr
	m.mu.Unlock()
	if c == nil {
		return &model.DNSServerStatus{Error: e}
	}
	st := c.Status()
	st.Error = e
	return st
}

// Reload rereads the running server's rules soon.
func (m *dnsManager) Reload() {
	m.mu.Lock()
	c := m.cur
	m.mu.Unlock()
	if c != nil {
		c.Reload()
	}
}

func (m *dnsManager) nudge() {
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

// DNSSettings is what the web UI shows: never the custom upstream's URL.
func (m *dnsManager) DNSSettings(ctx context.Context) (any, error) {
	v := dnsView{ConfiguredBy: "settings", UpstreamFixed: m.fixedUps != nil, Allow: []string{}, Upstreams: []string{}, Presets: presetNames()}
	if m.byFlags() {
		v.ConfiguredBy, v.Enabled, v.Listen, v.BlockMode = "flags", true, m.flags.listen, m.flags.blockMode
		v.Allow = splitCSV(m.flags.allow)
	} else {
		var s dnsSettings
		if _, err := m.st.ServerSetting(ctx, dnsSettingsKey, &s); err != nil {
			return nil, err
		}
		v.Enabled, v.Listen, v.BlockMode, v.Upstream = s.Enabled, s.Listen, s.BlockMode, s.Upstream
		if s.Allow != nil {
			v.Allow = s.Allow
		}
		if m.fixedUps == nil {
			if ups, err := s.upstreams(); err == nil {
				for _, u := range ups {
					v.Upstreams = append(v.Upstreams, u.Name())
				}
			}
		}
	}
	for _, u := range m.fixedUps {
		v.Upstreams = append(v.Upstreams, u.Name())
	}
	m.mu.Lock()
	v.Error = m.lastErr
	m.mu.Unlock()
	return v, nil
}

// ConfigureDNS checks and stores the web UI's settings, and applies them.
func (m *dnsManager) ConfigureDNS(ctx context.Context, raw json.RawMessage) error {
	if m.byFlags() {
		return fmt.Errorf("%w: the DNS server is configured by -dns-listen: change the flags", store.ErrInvalid)
	}
	var in dnsSettings
	if err := json.Unmarshal(raw, &in); err != nil {
		return fmt.Errorf("%w: %v", store.ErrInvalid, err)
	}
	var old dnsSettings
	if _, err := m.st.ServerSetting(ctx, dnsSettingsKey, &old); err != nil {
		return err
	}
	// The custom upstream is write-only: left empty, it keeps the one stored.
	if in.Upstream == "custom" && in.Custom == "" {
		in.Custom = old.Custom
	}
	if in.Upstream != "custom" {
		in.Custom = ""
	}
	if err := m.checkSettings(&in); err != nil {
		return fmt.Errorf("%w: %v", store.ErrInvalid, err)
	}
	if in.Enabled {
		m.mu.Lock()
		running := m.cur != nil && m.curListen == in.Listen
		m.mu.Unlock()
		if !running {
			if err := m.bindCheck(in.Listen); err != nil {
				return fmt.Errorf("%w: %v", store.ErrInvalid, err)
			}
		}
	}
	if err := m.st.SetServerSetting(ctx, dnsSettingsKey, in); err != nil {
		return err
	}
	m.nudge()
	return nil
}

func (m *dnsManager) checkSettings(s *dnsSettings) error {
	if s.Listen == "" {
		s.Listen = ":53"
	}
	if _, port, err := net.SplitHostPort(s.Listen); err != nil || port == "" {
		return fmt.Errorf("listen %q is not host:port, such as :53", s.Listen)
	}
	if host, _, _ := net.SplitHostPort(s.Listen); host != "" {
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("listen %q: the host must be an address", s.Listen)
		}
	}
	if len(s.Allow) > 64 {
		return errors.New("at most 64 allowed ranges")
	}
	if _, err := parsePrefixes("allow", strings.Join(s.Allow, ",")); err != nil {
		return err
	}
	switch s.BlockMode {
	case "":
		s.BlockMode = dnsserver.BlockNull
	case dnsserver.BlockNull, dnsserver.BlockNXDomain, dnsserver.BlockRefused:
	default:
		return fmt.Errorf("block_mode %q is not null, nxdomain or refused", s.BlockMode)
	}
	if m.fixedUps == nil || s.Upstream != "" {
		if _, ok := dnsPresets[s.Upstream]; !ok && s.Upstream != "custom" {
			if m.fixedUps != nil && s.Upstream == "" {
				return nil
			}
			return fmt.Errorf("upstream %q is not one of %v or custom", s.Upstream, presetNames())
		}
		if len(s.Custom) > 4096 {
			return errors.New("the custom upstream is too long")
		}
		if _, err := s.upstreams(); err != nil {
			return fmt.Errorf("upstream: %v", err)
		}
	}
	return nil
}

func presetNames() []string {
	out := make([]string, 0, len(dnsPresets))
	for k := range dnsPresets {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func splitCSV(v string) []string {
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// tryBind says whether the server could listen on an address for DNS, UDP
// and TCP, and why not.
func tryBind(listen string) error {
	u, err := net.ListenPacket("udp", listen)
	if err != nil {
		return bindHint(err)
	}
	defer u.Close()
	t, err := net.Listen("tcp", listen)
	if err != nil {
		return bindHint(err)
	}
	return t.Close()
}

func bindHint(err error) error {
	if strings.Contains(err.Error(), "permission denied") {
		return fmt.Errorf("%w: a port below 1024 needs CAP_NET_BIND_SERVICE (in Docker, cap_add: [NET_BIND_SERVICE] as root; under systemd, AmbientCapabilities=CAP_NET_BIND_SERVICE), or choose a port above 1023", err)
	}
	return err
}
