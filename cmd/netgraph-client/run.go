package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/release"
)

var (
	// confirmWindow is how long a new version must stay up before it's kept.
	// One that exits sooner is put back to what ran before, and isn't tried
	// again while this client runs.
	confirmWindow = time.Minute
	// minPoll and maxPoll bound how often the server is asked.
	minPoll, maxPoll = 30 * time.Second, time.Hour
	// restartPause is how long an exited role waits to start again.
	restartPause = 2 * time.Second
)

// proc is one role's binary, running or about to be.
type proc struct {
	role, version string
	archive       release.Archive
	bin           []byte
	cmd           *exec.Cmd
	done          chan error
	started       time.Time
	cleanup       func()
	stopping      bool
	tail          *lineTail
}

type supervisor struct {
	log     *slog.Logger
	conn    *conn
	state   state
	allowed []string
	extra   roleFlags

	procs map[string]*proc // role -> what runs
	prev  map[string]*proc // role -> what ran before an upgrade, until it's confirmed
	badMu sync.Mutex
	bad   map[string]bool // versions that didn't stay up
	vpn   *wgIdentity
	// vpnSum is the digest of what the running vpn role connects with;
	// vpnProto and vpnRoutes are how it's started.
	vpnSum, vpnProto string
	vpnRoutes        []string
	// health is what's known of each role across restarts.
	health map[string]*roleHealth
	// edgeKey is the controller key the last manifest carried, for an edge.
	edgeKey string
	// ranChanged is set when the last poll changed what runs, unreported.
	ranChanged bool
	// gen is the generation the last manifest named (genKnown once there is
	// one); wake is rung by the server's doorbell (waitLoop) to ask now.
	gen      atomic.Uint64
	genKnown atomic.Bool
	wake     chan struct{}

	// exe is the client's own binary, which it updates unless noSelfUpdate;
	// restart is set once it has, to stop what runs and start as the new one.
	exe          string
	noSelfUpdate bool
	restart      bool
	restartErr   error // what putting a previous client back left to say
}

// reportSoon is when a client that changed what it runs reports it, rather
// than at the server's next poll. A variable for tests.
var reportSoon = 5 * time.Second

// wakeSettle is how long a client waits after the server's doorbell before it
// asks: a person's change often comes as a few writes in a row.
var wakeSettle = time.Second

// testPoll, set by tests, replaces the server's poll interval.
var testPoll time.Duration

// platform is this machine's, as release archives name it.
func platform() release.Platform {
	p := release.Platform{OS: runtime.GOOS, Arch: runtime.GOARCH}
	if bi, ok := debug.ReadBuildInfo(); ok && p.Arch == "arm" {
		for _, s := range bi.Settings {
			if s.Key == "GOARM" {
				p.ARM = strings.TrimSuffix(s.Value, ",softfloat")
			}
		}
	}
	return p
}

// supported is whether a role can run here at all.
func supported(role string) bool {
	switch role {
	case "edge":
		return runtime.GOOS == "linux"
	case "vpn":
		return runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	case "sensor":
		return runtime.GOOS == "linux"
	}
	return true
}

func (s *supervisor) run(ctx context.Context) error {
	s.procs, s.prev, s.restart = map[string]*proc{}, map[string]*proc{}, false
	s.badMu.Lock()
	s.bad = map[string]bool{}
	s.badMu.Unlock()
	if slices.Contains(s.allowed, "vpn") {
		id, err := loadWGIdentity(filepath.Join(s.state.Dir, "vpn"))
		if err != nil {
			return err
		}
		s.vpn = id
	}
	for _, r := range s.allowed {
		if !supported(r) {
			s.log.Warn("this role can't run on this platform", "role", r, "os", runtime.GOOS)
		}
	}
	if !s.noSelfUpdate && s.exe != "" && s.selfStart() {
		return s.restartErr
	}
	s.log.Info("netgraph-client running", "server", s.state.Server, "name", s.state.Name, "allowed", strings.Join(s.allowed, ","), "version", buildinfo.Version)
	poll := time.Duration(0)
	tick := time.NewTicker(min(5*time.Second, max(testPoll, 100*time.Millisecond)))
	defer tick.Stop()
	next := time.Now()
	started, answered, settled := time.Now(), false, false
	defer s.stopAll()
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	go s.waitLoop(ctx)
	for {
		if !time.Now().Before(next) {
			d, err := s.once(ctx)
			if s.restart {
				s.stopAll()
				return reexec(s.exe)
			}
			answered = answered || err == nil
			if err != nil {
				s.log.Warn("asking the server what to run", "err", err)
				var he *httpErr
				if errors.As(err, &he) && he.code == http.StatusUnauthorized {
					s.log.Error("the server no longer knows this client's credential: it was forgotten or re-enrolled. Stopping what it ran.")
					s.stopAll()
				}
				d = max(poll, minPoll)
			}
			poll = min(max(d, minPoll), maxPoll)
			if testPoll > 0 {
				poll = testPoll
			}
			next = time.Now().Add(poll)
			if err == nil && s.ranChanged {
				// Say so soon, not at the next poll: a person who just
				// installed this, or changed its roles, is waiting to see it.
				next = time.Now().Add(min(poll, reportSoon))
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
			next = time.Now()
		case <-tick.C:
			s.reap(ctx)
			if !settled && answered && time.Since(started) >= confirmWindow {
				settled = true
				s.selfSettled()
			}
			if !settled && !answered && time.Since(started) >= settleTime {
				settled = true
				if !s.noSelfUpdate && s.selfUnsettled() {
					return s.restartErr
				}
			}
		}
	}
}

// once asks the server what to run, and makes it so.
func (s *supervisor) once(ctx context.Context) (time.Duration, error) {
	p := platform()
	rep := clientproto.Report{Version: buildinfo.Version, OS: p.OS, Arch: p.Arch, ARM: p.ARM, Allowed: s.allowed, Running: s.running()}
	s.ranChanged = false
	if s.vpn != nil {
		rep.VPNKey, rep.VPNCSR, rep.VPNSecretSum = s.vpn.public, s.vpn.csr, clientproto.SecretSum(s.vpn.secret)
	}
	rep.Roles = s.roleStatus()
	m, err := s.conn.manifest(ctx, s.state.Credential, rep)
	if err != nil {
		return 0, err
	}
	s.gen.Store(m.Gen)
	s.genKnown.Store(true)
	poll := time.Duration(m.PollS) * time.Second
	if m.EdgeKey != "" {
		s.edgeKey = m.EdgeKey
	}
	want := map[string]bool{}
	for _, r := range m.Roles {
		if slices.Contains(s.allowed, r) && supported(r) {
			want[r] = true
		} else if !slices.Contains(s.allowed, r) {
			s.log.Debug("the server asks for a role this machine doesn't allow", "role", r)
		}
	}
	for r := range s.procs {
		if !want[r] {
			s.log.Info("the server no longer asks for this role", "role", r)
			s.stop(r)
		}
	}
	if m.Release == "" {
		if len(want) > 0 {
			s.log.Warn("the server offers no release to run: it needs netgraph dist fetch, and serve -dist-dir")
		}
		return poll, nil
	}
	// The server chose the release; the release key says what's in it.
	rel, err := release.Open(m.Signed, m.Signature, release.Keys)
	if err != nil {
		return poll, fmt.Errorf("release %s: %w", m.Release, err)
	}
	if strings.TrimPrefix(rel.Version, "v") != strings.TrimPrefix(m.Release, "v") {
		return poll, fmt.Errorf("the server offered %s with the manifest of %s", m.Release, rel.Version)
	}
	v := strings.TrimPrefix(rel.Version, "v")
	if s.selfUpdate(ctx, rel, p) {
		s.restart = true
		return poll, nil
	}
	for _, r := range allRoles {
		if !want[r] {
			continue
		}
		cur := s.procs[r]
		if cur != nil && cur.version == v {
			if r == "vpn" {
				// What it connects with may have changed: the peer moved, a
				// new secret, a renewed certificate. Then it reconnects.
				if sum := s.vpnConfig(m.VPN); sum != s.vpnSum {
					s.log.Info("the VPN connection changed: reconnecting", "protocol", s.vpnProto)
					s.stop(r)
					s.vpnSum = sum
					if sum != "" {
						np := &proc{role: r, version: cur.version, archive: cur.archive, bin: cur.bin}
						if err := s.start(ctx, np); err != nil {
							s.log.Error("starting", "role", r, "err", err)
						}
					}
				}
			}
			continue
		}
		if s.isBad(v) {
			continue
		}
		// Never back to an older release than runs, unless it's the one
		// this client just fell back from: the server chooses, but can't
		// wind a fleet back to a version with a known hole.
		if cur != nil && buildinfo.Older(v, cur.version) {
			s.log.Warn("refusing an older release than runs", "role", r, "runs", cur.version, "offered", v)
			continue
		}
		if r == "vpn" {
			if s.vpnSum = s.vpnConfig(m.VPN); s.vpnSum == "" {
				continue
			}
		}
		a, ok := rel.For(release.Binaries[r], p)
		if !ok {
			s.log.Warn("the release has no build of this role for this platform", "role", r, "release", v, "os", p.OS, "arch", p.Arch, "arm", p.ARM)
			continue
		}
		b, err := s.conn.archive(ctx, s.state.Credential, v, a)
		if err != nil {
			s.log.Warn("fetching", "role", r, "release", v, "err", err)
			continue
		}
		bin, err := release.Extract(a, b)
		if err != nil {
			s.log.Warn("unpacking", "role", r, "release", v, "err", err)
			continue
		}
		np := &proc{role: r, version: v, archive: a, bin: bin}
		if cur != nil {
			s.log.Info("upgrading", "role", r, "from", cur.version, "to", v)
			s.stop(r)
			s.prev[r] = cur
		}
		if err := s.start(ctx, np); err != nil {
			s.log.Error("starting", "role", r, "release", v, "err", err)
			s.fallBack(ctx, r, v)
		}
	}
	s.ranChanged = !maps.Equal(rep.Running, s.running())
	return poll, nil
}

// waitLoop holds a wait open on the server, and asks for the manifest as soon
// as the server says something this client should run changed. The answer is
// only a doorbell: what to run still comes from the manifest alone. A server
// without it (an older one) answers 404, and the client keeps to its poll.
func (s *supervisor) waitLoop(ctx context.Context) {
	backoff := 5 * time.Second
	pause := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	ring := func() {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	for ctx.Err() == nil {
		if !s.genKnown.Load() {
			if !pause(time.Second) {
				return
			}
			continue
		}
		g, woke, err := s.conn.wait(ctx, s.state.Credential, s.gen.Load())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var he *httpErr
			if errors.As(err, &he) {
				switch he.code {
				case http.StatusNotFound, http.StatusMethodNotAllowed:
					s.log.Debug("the server has no doorbell: asking every poll", "err", err)
					return
				case http.StatusUnauthorized:
					ring() // the manifest says so, and what runs stops
				}
			}
			s.log.Debug("waiting on the server", "err", err)
			if !pause(backoff) {
				return
			}
			backoff = min(2*backoff, time.Minute)
			continue
		}
		backoff = 5 * time.Second
		if woke {
			s.gen.Store(g)
			if !pause(wakeSettle) {
				return
			}
			ring()
		}
	}
}

// running is each role this client runs, and the version.
func (s *supervisor) running() map[string]string {
	out := make(map[string]string, len(s.procs))
	for r, pr := range s.procs {
		out[r] = pr.version
	}
	return out
}

// start runs a role's binary, from memory where the platform allows.
func (s *supervisor) start(ctx context.Context, p *proc) error {
	path, cleanup, err := execPath(p.bin, filepath.Join(s.state.Dir, "bin"), p.archive.Binary+"-"+p.version)
	if err != nil {
		return err
	}
	args, env, err := s.argv(p.role)
	if err != nil {
		cleanup()
		return err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Args[0] = p.archive.Binary
	cmd.Env = append(os.Environ(), env...)
	p.tail = &lineTail{w: os.Stderr}
	cmd.Stdout, cmd.Stderr = os.Stderr, p.tail
	if err := cmd.Start(); err != nil {
		cleanup()
		return err
	}
	p.cmd, p.cleanup, p.started, p.done = cmd, cleanup, time.Now(), make(chan error, 1)
	go func() { p.done <- cmd.Wait() }()
	s.procs[p.role] = p
	s.log.Info("started", "role", p.role, "release", p.version, "pid", cmd.Process.Pid)
	return nil
}

// argv is how each role's binary is started: as this client, with its
// credential in the environment rather than on a command line or in a file.
func (s *supervisor) argv(role string) ([]string, []string, error) {
	common := []string{"-server", s.state.Server, "-name", s.state.Name}
	if s.state.CAFile != "" {
		common = append(common, "-ca-file", s.state.CAFile)
	}
	extra := s.extra.args(role)
	switch role {
	case "sensor":
		if s.state.Insecure {
			common = append(common, "-insecure-skip-verify")
		}
		return append(append([]string{"run"}, common...), extra...), []string{"NETGRAPH_TOKEN=" + s.state.Credential}, nil
	case "agent":
		return append(common, extra...), []string{"NETGRAPH_AGENT_TOKEN=" + s.state.Credential}, nil
	case "edge":
		if s.edgeKey == "" {
			return nil, nil, errors.New("the server sent no controller key: it needs -edge-key-file to run edges")
		}
		dir := filepath.Join(s.state.Dir, "edge")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, err
		}
		// An edge proves itself with its credential, as the client does.
		if err := os.WriteFile(filepath.Join(dir, "credential"), []byte(s.state.Credential), 0o600); err != nil {
			return nil, nil, err
		}
		// netgraph-edge reads the controller's key from a file, as it does
		// when run by hand: the key the manifest carried, written next to it.
		keyFile := filepath.Join(dir, "controller.pub")
		if err := os.WriteFile(keyFile, []byte(s.edgeKey+"\n"), 0o600); err != nil {
			return nil, nil, err
		}
		if s.state.Insecure {
			common = append(common, "-insecure-skip-verify")
		}
		return append(append([]string{"run", "-controller-key", keyFile, "-state-dir", dir}, common...), extra...), nil, nil
	case "vpn":
		if s.vpnProto == "wireguard" {
			return append([]string{"connect", "wireguard", "-config", s.vpn.configPath(), "-full-tunnel=false"}, extra...), nil, nil
		}
		args := []string{"connect", clientproto.ProfileName, "-full-tunnel=false"}
		for _, rt := range s.vpnRoutes {
			args = append(args, "-route", rt)
		}
		return append(args, extra...), []string{"VEEPIN_PROFILE_DIR=" + filepath.Join(s.vpn.profileDir(), "profiles")}, nil
	}
	return nil, nil, fmt.Errorf("no role %q", role)
}

// reap notices what exited: a new version that didn't stay up is put back,
// anything else is restarted, after a pause.
func (s *supervisor) reap(ctx context.Context) {
	for r, p := range s.procs {
		select {
		case err := <-p.done:
			p.cleanup()
			delete(s.procs, r)
			if p.stopping {
				continue
			}
			s.exited(p, err)
			if prev := s.prev[r]; prev != nil && time.Since(p.started) < confirmWindow {
				s.log.Error("the new release didn't stay up: putting the last one back", "role", r, "release", p.version, "err", err)
				s.markBad(p.version)
				delete(s.prev, r)
				prev.cmd, prev.done = nil, nil
				if err := s.start(ctx, prev); err != nil {
					s.log.Error("putting the last release back", "role", r, "err", err)
				}
				continue
			}
			s.log.Warn("exited: restarting", "role", r, "release", p.version, "err", err)
			p.cmd, p.done = nil, nil
			time.Sleep(restartPause)
			if err := s.start(ctx, p); err != nil {
				s.log.Error("restarting", "role", r, "err", err)
			}
		default:
			if s.prev[r] != nil && time.Since(p.started) >= confirmWindow {
				s.log.Info("the new release stayed up: keeping it", "role", r, "release", p.version)
				delete(s.prev, r)
			}
		}
	}
}

// fallBack puts a role's previous release back after the new one failed to start.
func (s *supervisor) fallBack(ctx context.Context, role, version string) {
	s.markBad(version)
	if prev := s.prev[role]; prev != nil {
		delete(s.prev, role)
		prev.cmd, prev.done = nil, nil
		if err := s.start(ctx, prev); err != nil {
			s.log.Error("putting the last release back", "role", role, "err", err)
		}
	}
}

func (s *supervisor) markBad(v string) {
	s.badMu.Lock()
	defer s.badMu.Unlock()
	s.bad[v] = true
}

func (s *supervisor) isBad(v string) bool {
	s.badMu.Lock()
	defer s.badMu.Unlock()
	return s.bad[v]
}

func (s *supervisor) stop(role string) {
	p := s.procs[role]
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	p.stopping = true
	_ = p.cmd.Process.Signal(os.Interrupt)
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
	p.cleanup()
	delete(s.procs, role)
}

func (s *supervisor) stopAll() {
	for r := range s.procs {
		s.stop(r)
	}
}
