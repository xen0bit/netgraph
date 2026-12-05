// Package local runs fleet roles inside netgraph serve: the server's own
// machine as a sensor, a host agent or an edge, turned on and off from the
// web UI like any enrolled machine's. Every role is off until a person turns
// it on, needs what the machine gives it (the probe says what's missing), and
// stays under the server's -local-roles.
//
// A role runs the same code its own binary does, and reaches the server the
// same way: over HTTP, with the credential of the server's own client row,
// through an in-memory listener. Ingest, attribution, an edge's signed
// configuration and kicks all take the one path they take for a remote one.
package local

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/store"
)

// BaseURL is the server's address as the in-process roles reach it: the host
// is never resolved, as Dial ignores it.
const BaseURL = "http://netgraph.local"

// settingsKey is where the server's own roles' settings are stored.
const settingsKey = "local"

// Config configures the Runtime.
type Config struct {
	Store *store.Store
	// Name is the server's own machine, its sensor and its edge.
	Name string
	// Ceiling is what -local-roles allows; the UI can turn on less, never more.
	Ceiling []string
	// Dial reaches the server's own handler (Loopback.Dial).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// NoAuth is serve's -no-auth.
	NoAuth bool
	// StateDir holds what a role keeps between runs: the edge's applied
	// configuration. Beside the database.
	StateDir string
	Logger   *slog.Logger
	// EdgeKey is the controller's public key, which the server's own edge
	// checks each version it's signed against; nil runs no edge.
	EdgeKey ed25519.PublicKey
	// Probe checks the machine; RunProbe by default.
	Probe func(noAuth bool) Probe
	// Poll is how often roles and settings are checked without a nudge.
	Poll time.Duration
}

// roleFunc runs a role until ctx ends, or it fails.
type roleFunc func(ctx context.Context, rt *Runtime) error

// implemented are the roles this build runs in-process.
var implemented = map[string]roleFunc{}

// Runtime supervises the roles the server runs itself.
type Runtime struct {
	cfg  Config
	cred string
	log  *slog.Logger

	nudge chan struct{}

	mu      sync.Mutex
	probe   Probe
	probed  time.Time
	running map[string]*run
	health  map[string]store.RoleHealth
}

type run struct {
	cancel   context.CancelFunc
	done     chan struct{}
	settings string // the settings it started with: a change restarts it
	since    time.Time
}

// ParseRoles reads -local-roles: a comma-separated list, "all" or "none".
func ParseRoles(v string) ([]string, error) {
	switch v {
	case "", "all":
		return slices.Clone(AllRoles), nil
	case "none":
		return []string{}, nil
	}
	var out []string
	for _, r := range splitList(v) {
		if !slices.Contains(AllRoles, r) {
			return nil, fmt.Errorf("-local-roles: %q is not one of %v", r, AllRoles)
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// New makes the server's own client row, with a credential minted for this
// run, and returns the Runtime that will run its roles.
func New(ctx context.Context, cfg Config) (*Runtime, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Probe == nil {
		cfg.Probe = RunProbe
	}
	if cfg.Poll <= 0 {
		cfg.Poll = 10 * time.Second
	}
	if cfg.Dial == nil {
		return nil, errors.New("local: no way to reach the server")
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	cred := hex.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(cred))
	if err := cfg.Store.EnsureLocalClient(ctx, cfg.Name, sum[:]); err != nil {
		return nil, err
	}
	rt := &Runtime{cfg: cfg, cred: cred, log: cfg.Logger.With("local", cfg.Name), nudge: make(chan struct{}, 1),
		running: map[string]*run{}, health: map[string]store.RoleHealth{}}
	rt.reprobe()
	return rt, nil
}

// Name is the server's own machine.
func (rt *Runtime) Name() string { return rt.cfg.Name }

// Changed asks the Runtime to look at roles and settings now.
func (rt *Runtime) Changed() {
	select {
	case rt.nudge <- struct{}{}:
	default:
	}
}

// HTTPClient reaches the server in memory.
func (rt *Runtime) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: rt.cfg.Dial, MaxIdleConns: 4}}
}

func (rt *Runtime) reprobe() Probe {
	p := rt.cfg.Probe(rt.cfg.NoAuth)
	rt.mu.Lock()
	rt.probe, rt.probed = p, time.Now()
	rt.mu.Unlock()
	return p
}

func (rt *Runtime) currentProbe() Probe {
	rt.mu.Lock()
	p, at := rt.probe, rt.probed
	rt.mu.Unlock()
	if time.Since(at) > time.Minute {
		return rt.reprobe()
	}
	return p
}

// Allowed are the roles a person may turn on now: under the ceiling, built
// in, and with what they need.
func (rt *Runtime) Allowed() []string {
	return rt.allowed(rt.reprobe())
}

func (rt *Runtime) allowed(p Probe) []string {
	out := []string{}
	for _, r := range AllRoles {
		if _, ok := implemented[r]; ok && slices.Contains(rt.cfg.Ceiling, r) && p.Ready(r) {
			out = append(out, r)
		}
	}
	return out
}

// RoleStatus is one role as the UI shows it.
type RoleStatus struct {
	RoleProbe
	Built    bool              `json:"built"`   // this build runs it in-process
	Allowed  bool              `json:"allowed"` // under -local-roles
	Running  bool              `json:"running"`
	Health   *store.RoleHealth `json:"health,omitempty"`
	Disabled string            `json:"disabled,omitempty"` // why it can't be turned on, when it can't
}

// Status is what GET /api/v1/local answers.
type Status struct {
	Name       string       `json:"name"`
	Ceiling    []string     `json:"ceiling"`
	Roles      []RoleStatus `json:"roles"`
	Interfaces []Interface  `json:"interfaces"`
	Settings   Settings     `json:"settings"`
	// Capturing is what the sensor captures, or would: the interfaces chosen,
	// or the default ones.
	Capturing []string `json:"capturing"`
}

// Status describes the server's own roles now.
func (rt *Runtime) Status(ctx context.Context) (any, error) {
	p := rt.reprobe()
	set, err := rt.Settings(ctx)
	if err != nil {
		return nil, err
	}
	st := Status{Name: rt.cfg.Name, Ceiling: rt.cfg.Ceiling, Interfaces: p.Interfaces, Settings: set,
		Capturing: set.Sensor.Interfaces}
	if len(st.Capturing) == 0 {
		st.Capturing = p.DefaultInterfaces()
	}
	if st.Capturing == nil {
		st.Capturing = []string{}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, r := range AllRoles {
		rs := RoleStatus{RoleProbe: p.Roles[r], Allowed: slices.Contains(rt.cfg.Ceiling, r)}
		_, rs.Built = implemented[r]
		_, rs.Running = rt.running[r]
		if h, ok := rt.health[r]; ok {
			rs.Health = &h
		}
		switch {
		case !rs.Built:
			rs.Disabled = "This build doesn't run the " + r + " role in-process."
		case !rs.Allowed:
			rs.Disabled = hintCeiling
		case !rs.Ready:
			rs.Disabled = "Missing what it needs: see below."
		}
		st.Roles = append(st.Roles, rs)
	}
	return st, nil
}

// Run supervises the roles until ctx ends, and stops them.
func (rt *Runtime) Run(ctx context.Context) {
	t := time.NewTicker(rt.cfg.Poll)
	defer t.Stop()
	for {
		rt.step(ctx)
		select {
		case <-ctx.Done():
			rt.stopAll()
			return
		case <-t.C:
		case <-rt.nudge:
		}
	}
}

// step starts the roles turned on and stops the rest, then reports.
func (rt *Runtime) step(ctx context.Context) {
	c, err := rt.cfg.Store.Client(ctx, rt.cfg.Name)
	if err != nil {
		if ctx.Err() == nil {
			rt.log.Warn("local roles: read the server's own machine", "err", err)
		}
		return
	}
	p := rt.currentProbe()
	allowed := rt.allowed(p)
	set, err := rt.Settings(ctx)
	if err != nil {
		rt.log.Warn("local roles: read settings", "err", err)
		return
	}
	for _, r := range AllRoles {
		want := slices.Contains(c.Roles, r) && slices.Contains(allowed, r)
		rt.mu.Lock()
		cur := rt.running[r]
		rt.mu.Unlock()
		fp := set.fingerprint(r)
		switch {
		case cur != nil && (!want || cur.settings != fp):
			rt.stop(r)
			if want {
				rt.start(ctx, r, fp)
			}
		case cur == nil && want:
			rt.start(ctx, r, fp)
		}
	}
	rt.report(ctx, allowed)
}

// start runs a role, restarting it with backoff when it fails, until stopped.
func (rt *Runtime) start(parent context.Context, role, settings string) {
	ctx, cancel := context.WithCancel(parent)
	r := &run{cancel: cancel, done: make(chan struct{}), settings: settings, since: time.Now()}
	rt.mu.Lock()
	rt.running[role] = r
	h := rt.health[role]
	h.Version = buildinfo.Version
	now := time.Now()
	h.Since = &now
	rt.health[role] = h
	rt.mu.Unlock()
	rt.log.Info("local role starting", "role", role)
	go func() {
		defer close(r.done)
		backoff := time.Second
		for {
			began := time.Now()
			err := rt.once(ctx, role)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				err = errors.New("stopped by itself")
			}
			rt.log.Warn("local role exited", "role", role, "err", err)
			rt.mu.Lock()
			h := rt.health[role]
			h.Restarts++
			h.LastExit = clip(err.Error(), 256)
			at := time.Now()
			h.LastExitAt = &at
			rt.health[role] = h
			rt.mu.Unlock()
			if time.Since(began) > time.Minute {
				backoff = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
		}
	}()
}

// once runs a role once, turning a panic into an error.
func (rt *Runtime) once(ctx context.Context, role string) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return implemented[role](ctx, rt)
}

func (rt *Runtime) stop(role string) {
	rt.mu.Lock()
	r := rt.running[role]
	delete(rt.running, role)
	rt.mu.Unlock()
	if r == nil {
		return
	}
	rt.log.Info("local role stopping", "role", role)
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		rt.log.Warn("local role is slow to stop", "role", role)
	}
}

func (rt *Runtime) stopAll() {
	for _, r := range AllRoles {
		rt.stop(r)
	}
}

// report records what the server's own machine runs, as a client's report
// does, for the Fleet UI.
func (rt *Runtime) report(ctx context.Context, allowed []string) {
	rt.mu.Lock()
	running := map[string]string{}
	health := map[string]store.RoleHealth{}
	for r := range rt.running {
		running[r] = buildinfo.Version
	}
	for r, h := range rt.health {
		health[r] = h
	}
	rt.mu.Unlock()
	err := rt.cfg.Store.ReportClient(ctx, rt.cfg.Name, store.ClientReport{
		Version: buildinfo.Version, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Allowed: allowed, Running: running, Health: health, LastSeen: time.Now(),
	})
	if err != nil && ctx.Err() == nil {
		rt.log.Warn("local roles: report", "err", err)
	}
}

// Running says whether a role runs now.
func (rt *Runtime) Running(role string) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	_, ok := rt.running[role]
	return ok
}

// Settings are the server's own roles' settings, as stored.
func (rt *Runtime) Settings(ctx context.Context) (Settings, error) {
	var s Settings
	if _, err := rt.cfg.Store.ServerSetting(ctx, settingsKey, &s); err != nil {
		return Settings{}, err
	}
	s.normalize()
	return s, nil
}

// SetSettings checks and stores new settings, and applies them.
func (rt *Runtime) SetSettings(ctx context.Context, raw json.RawMessage) error {
	var s Settings
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("%w: %v", store.ErrInvalid, err)
	}
	if err := s.Validate(); err != nil {
		return fmt.Errorf("%w: %v", store.ErrInvalid, err)
	}
	s.normalize()
	if err := rt.cfg.Store.SetServerSetting(ctx, settingsKey, s); err != nil {
		return err
	}
	rt.Changed()
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
