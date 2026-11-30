package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/wire"
	"github.com/xen0bit/netgraph/vpn/client"
	"github.com/xen0bit/netgraph/vpn/supervisor"
)

// The edge's side of controller configuration (internal/edgeconf).
//
// An edge with a controller key runs what its controller signs, and nothing
// else: its listener directory becomes the edge's own (StateDir/listeners),
// written only from verified bundles. Each new version is applied
// commit-confirmed. The edge applies it, then must reach the controller and
// confirm it within ConfirmWithin; if it can't -- the new listeners broke its
// own path to the controller, say -- it puts the previous version back by
// itself, so a bad push can't strand a remote site.
//
// StateDir holds, all 0600 or 0700:
//
//	credential            the edge's credential, from spending its enrollment token
//	applied.json          the signed bundle it runs, re-verified at start
//	listeners/            the supervisor's directory, written from bundles
//	files/v<N>/<l>/<key>  the files a bundle carried, by version
type Controller struct {
	URL       string // the server, e.g. https://netgraph.example:8443
	Name      string // this edge, as enrolled
	Key       ed25519.PublicKey
	StateDir  string
	EnrollTok string // the one-time token, if not yet enrolled
	HTTP      *http.Client
	Logger    *slog.Logger

	PollEvery     time.Duration // default 30s
	ConfirmWithin time.Duration // default 60s
	KickEvery     time.Duration // default 5s

	// Kick ends a session the controller signed a kick for (edgeconf.Kick):
	// a person disconnecting someone. Nil, kicks are not fetched.
	Kick func(edgeconf.Kick) error

	// Apply reconciles the listeners to the directory and reports each one's
	// error by name; Edge.ApplyListeners in production.
	Apply func() map[string]string
	// SetAccess replaces the listeners' access policy; Edge.SetAccess in
	// production. It runs before Apply, so a listener starts under its policy.
	SetAccess func(map[string]edgeconf.Access) error
	// SetShares makes the shared TLS ports what the listeners say;
	// Edge.SetShares in production. It runs before Apply too.
	SetShares func([]edgeconf.Listener) error

	credential atomic.Pointer[string]
	applied    uint64                     // the version running and confirmed
	policy     map[string]edgeconf.Access // that version's access policy
	listeners  []edgeconf.Listener        // that version's listeners, for its shared ports
	// rolledBack is a version this edge applied and couldn't confirm. It is not
	// tried again: if the version itself cut the edge off, retrying would cut
	// it off on every poll. A person pushes a newer one.
	rolledBack uint64
	// unreported is what the edge has to tell the controller once it can.
	unreported map[string]string
}

// Credential is the edge's credential, or "" before it enrolls. A controlled
// edge ships its events with it (wire.ShipperConfig.TokenFunc).
func (c *Controller) Credential() string {
	if p := c.credential.Load(); p != nil {
		return *p
	}
	return ""
}

func (c *Controller) setCredential(s string) { c.credential.Store(&s) }

// ListenerDir is where a controlled edge's listener files live.
func (c *Controller) ListenerDir() string { return filepath.Join(c.StateDir, "listeners") }

func (c *Controller) defaults() {
	if c.PollEvery <= 0 {
		c.PollEvery = 30 * time.Second
	}
	if c.ConfirmWithin <= 0 {
		c.ConfirmWithin = time.Minute
	}
	if c.KickEvery <= 0 {
		c.KickEvery = 5 * time.Second
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Prepare makes the state directory and works out what the edge already runs:
// the version in applied.json, if its signature still verifies. Call it before
// the edge starts its listeners.
func (c *Controller) Prepare() error {
	c.defaults()
	if err := os.MkdirAll(c.ListenerDir(), 0o700); err != nil {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(c.StateDir, "credential")); err == nil {
		c.setCredential(strings.TrimSpace(string(b)))
	}
	raw, err := os.ReadFile(filepath.Join(c.StateDir, "applied.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var s edgeconf.Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("edge: %s: %w", filepath.Join(c.StateDir, "applied.json"), err)
	}
	b, err := edgeconf.Open(c.Key, s, c.Name)
	if err != nil {
		return fmt.Errorf("edge: the configuration on disk: %w", err)
	}
	c.applied = b.Version
	c.policy = policyOf(b)
	c.listeners = b.Listeners
	return nil
}

// AppliedListeners are the listeners of the version the edge runs, for its
// shared ports from the start.
func (c *Controller) AppliedListeners() []edgeconf.Listener { return c.listeners }

func (c *Controller) setShares(ls []edgeconf.Listener) map[string]string {
	if c.SetShares == nil {
		return nil
	}
	if err := c.SetShares(ls); err != nil {
		return map[string]string{"": fmt.Sprintf("shared ports: %v", err)}
	}
	return nil
}

// AppliedAccess is the access policy of the version the edge runs, for the
// edge to enforce from its first listener on.
func (c *Controller) AppliedAccess() map[string]edgeconf.Access { return c.policy }

func policyOf(b edgeconf.Bundle) map[string]edgeconf.Access {
	p := map[string]edgeconf.Access{}
	for _, l := range b.Listeners {
		if l.Access != nil {
			p[l.Name] = *l.Access
		}
	}
	return p
}

func (c *Controller) setAccess(p map[string]edgeconf.Access) map[string]string {
	if c.SetAccess == nil {
		return nil
	}
	if err := c.SetAccess(p); err != nil {
		return map[string]string{"": fmt.Sprintf("access policy: %v", err)}
	}
	return nil
}

// Run enrolls if it must, then polls for configuration until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	c.defaults()
	if c.Kick != nil {
		go c.kickLoop(ctx)
	}
	for {
		if err := c.step(ctx); err != nil && ctx.Err() == nil {
			c.Logger.Warn("edge: controller", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.PollEvery):
		}
	}
}

func (c *Controller) step(ctx context.Context) error {
	if c.Credential() == "" {
		if err := c.enroll(ctx); err != nil {
			return err
		}
	}
	s, ok, err := c.fetch(ctx)
	if err != nil || !ok {
		return err
	}
	b, err := edgeconf.Open(c.Key, s, c.Name)
	if err != nil {
		return err
	}
	if c.unreported != nil && c.confirm(ctx, c.applied, c.unreported) == nil {
		c.unreported = nil
	}
	if b.Version <= c.applied || b.Version == c.rolledBack {
		return nil
	}
	return c.apply(ctx, s, b)
}

// kickLoop fetches the kicks the controller has for this edge, more often
// than configuration, since a person is waiting on one.
func (c *Controller) kickLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.KickEvery):
		}
		if c.Credential() == "" {
			continue
		}
		if err := c.kicks(ctx); err != nil && ctx.Err() == nil {
			c.Logger.Warn("edge: kicks", "err", err)
		}
	}
}

// kicks runs each kick that verifies under the controller's key, for this
// edge and not expired, and tells the controller how each went. One that
// doesn't verify is neither run nor answered: it expires at the controller.
func (c *Controller) kicks(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/edge/kicks", nil, true)
	if err != nil || len(resp) == 0 {
		return err
	}
	var all []edgeconf.Signed
	if err := json.Unmarshal(resp, &all); err != nil {
		return fmt.Errorf("edge: kicks: %w", err)
	}
	for _, s := range all {
		k, err := edgeconf.OpenKick(c.Key, s, c.Name, time.Now())
		if err != nil {
			c.Logger.Warn("edge: a kick that doesn't verify", "err", err)
			continue
		}
		result := ""
		if err := c.Kick(k); err != nil {
			result = err.Error()
		}
		c.Logger.Info("edge: kicked a session at the controller's word", "session", k.Session, "result", result)
		body, _ := json.Marshal(map[string]any{"id": k.ID, "error": result})
		if _, err := c.do(ctx, http.MethodPost, "/api/v1/edge/kicks/done", body, true); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) enroll(ctx context.Context) error {
	if c.EnrollTok == "" {
		return errors.New("not enrolled, and no enrollment token: give one with -enroll-token-file")
	}
	body, _ := json.Marshal(map[string]string{"edge": c.Name, "token": c.EnrollTok})
	resp, err := c.do(ctx, http.MethodPost, "/api/v1/edge/enroll", body, false)
	if err != nil {
		return err
	}
	var out struct {
		Credential string `json:"credential"`
	}
	if err := json.Unmarshal(resp, &out); err != nil || out.Credential == "" {
		return fmt.Errorf("edge: enrollment answered without a credential: %v", err)
	}
	if err := writeFileAtomic(filepath.Join(c.StateDir, "credential"), []byte(out.Credential+"\n")); err != nil {
		return err
	}
	c.setCredential(out.Credential)
	c.Logger.Info("edge: enrolled with the controller", "edge", c.Name)
	return nil
}

func (c *Controller) fetch(ctx context.Context) (edgeconf.Signed, bool, error) {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/edge/config", nil, true)
	if err != nil || len(resp) == 0 {
		return edgeconf.Signed{}, false, err
	}
	var s edgeconf.Signed
	if err := json.Unmarshal(resp, &s); err != nil {
		return edgeconf.Signed{}, false, fmt.Errorf("edge: configuration: %w", err)
	}
	return s, true, nil
}

func (c *Controller) confirm(ctx context.Context, version uint64, errs map[string]string) error {
	body, _ := json.Marshal(map[string]any{"version": version, "errors": errs})
	_, err := c.do(ctx, http.MethodPost, "/api/v1/edge/confirm", body, true)
	return err
}

// apply checks a verified bundle against the protocols this edge has, writes
// it as the listener directory, reconciles, and confirms; or, failing to
// confirm in time, puts the previous directory back.
func (c *Controller) apply(ctx context.Context, s edgeconf.Signed, b edgeconf.Bundle) error {
	if err := CheckOptions(b); err != nil {
		// Never applied, so nothing to roll back: tell the controller why.
		_ = c.confirm(ctx, c.applied, map[string]string{"": fmt.Sprintf("version %d refused: %v", b.Version, err)})
		return fmt.Errorf("edge: refusing version %d: %w", b.Version, err)
	}
	dir := c.ListenerDir()
	prev, err := supervisor.LoadDir(dir)
	if err != nil {
		return err
	}
	next, err := c.materialize(b)
	if err != nil {
		return err
	}
	if err := writeListeners(dir, prev, next); err != nil {
		return err
	}
	policy := policyOf(b)
	accessErrs := c.setAccess(policy)
	shareErrs := c.setShares(b.Listeners)
	errs := c.Apply()
	maps.Copy(errs, accessErrs)
	maps.Copy(errs, shareErrs)
	c.Logger.Info("edge: applied configuration", "version", b.Version, "listeners", len(next), "errors", len(errs))

	deadline := time.Now().Add(c.ConfirmWithin)
	for {
		cerr := c.confirm(ctx, b.Version, errs)
		if cerr == nil {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			c.Logger.Error("edge: could not confirm the new configuration with the controller; rolling back",
				"version", b.Version, "back_to", c.applied, "err", cerr)
			if err := writeListeners(dir, next, prev); err != nil {
				return fmt.Errorf("edge: rolling back: %w", err)
			}
			c.setAccess(c.policy)
			c.setShares(c.listeners)
			c.Apply()
			c.rolledBack = b.Version
			c.unreported = map[string]string{"": fmt.Sprintf("version %d rolled back: the edge could not confirm it with the controller within %s", b.Version, c.ConfirmWithin)}
			return fmt.Errorf("edge: version %d rolled back: %w", b.Version, cerr)
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	raw, _ := json.Marshal(s)
	if err := writeFileAtomic(filepath.Join(c.StateDir, "applied.json"), raw); err != nil {
		return err
	}
	c.applied = b.Version
	c.policy = policy
	c.listeners = b.Listeners
	c.prune(b.Version)
	return nil
}

// materialize turns a bundle into listener configs, writing the files it
// carries under files/v<version>/<listener>/ and pointing their options there.
// The paths are the edge's own: the bundle never names one.
func (c *Controller) materialize(b edgeconf.Bundle) (map[string]supervisor.ListenerConfig, error) {
	out := map[string]supervisor.ListenerConfig{}
	for _, l := range b.Listeners {
		opts := maps.Clone(l.Options)
		if opts == nil {
			opts = map[string]string{}
		}
		for _, key := range slices.Sorted(maps.Keys(l.Files)) {
			dir := filepath.Join(c.StateDir, "files", fmt.Sprintf("v%d", b.Version), l.Name)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
			p := filepath.Join(dir, key)
			if err := writeFileAtomic(p, []byte(l.Files[key])); err != nil {
				return nil, err
			}
			opts[key] = p
		}
		out[l.Name] = supervisor.ListenerConfig{Name: l.Name, Protocol: l.Protocol, Options: opts, SetupNAT: l.SetupNAT, WAN: l.WAN, Enabled: true}
	}
	return out, nil
}

// prune removes the files of versions older than the one before keep.
func (c *Controller) prune(keep uint64) {
	entries, _ := os.ReadDir(filepath.Join(c.StateDir, "files"))
	for _, e := range entries {
		var v uint64
		if _, err := fmt.Sscanf(e.Name(), "v%d", &v); err == nil && v+1 < keep {
			_ = os.RemoveAll(filepath.Join(c.StateDir, "files", e.Name()))
		}
	}
}

// writeListeners makes dir hold exactly want, removing what only had was.
func writeListeners(dir string, had, want map[string]supervisor.ListenerConfig) error {
	for name := range had {
		if _, keep := want[name]; !keep {
			if err := supervisor.DeleteListenerFile(dir, name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if err := supervisor.WriteListenerFile(dir, want[name]); err != nil {
			return err
		}
	}
	return nil
}

// CheckOptions checks a bundle against the protocols this edge links: each
// protocol must be one it has, each option one the protocol declares, and an
// option that names a file must come as the file's content, never as a path.
func CheckOptions(b edgeconf.Bundle) error {
	for _, l := range b.Listeners {
		specs, ok := client.ServerOptsFor(l.Protocol)
		if !ok || !supervisor.KnownProtocol(l.Protocol) {
			return fmt.Errorf("listener %q: this edge has no protocol %q", l.Name, l.Protocol)
		}
		kinds := map[string]client.OptKind{}
		for _, sp := range specs {
			kinds[sp.Key] = sp.Kind
		}
		for k := range l.Options {
			kind, ok := kinds[k]
			if !ok {
				return fmt.Errorf("listener %q: %s has no option %q", l.Name, l.Protocol, k)
			}
			if kind == client.OptFilePath {
				return fmt.Errorf("listener %q: option %q names a file; send its content in files", l.Name, k)
			}
		}
		for k := range l.Files {
			if kinds[k] != client.OptFilePath {
				return fmt.Errorf("listener %q: %s has no file option %q", l.Name, l.Protocol, k)
			}
		}
	}
	return nil
}

func (c *Controller) do(ctx context.Context, method, path string, body []byte, auth bool) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.URL, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(wire.HeaderSensor, c.Name)
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.Credential())
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// An http client's error quotes the URL, which holds no secret here:
		// the credential travels in a header.
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, edgeconf.MaxBundleBytes*2))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNoContent:
		return nil, nil
	case resp.StatusCode == http.StatusUnauthorized && auth:
		return nil, fmt.Errorf("edge: the controller refused this edge's credential (re-enroll it): %s", strings.TrimSpace(string(b)))
	case resp.StatusCode/100 != 2:
		return nil, fmt.Errorf("edge: %s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone already once renamed
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
