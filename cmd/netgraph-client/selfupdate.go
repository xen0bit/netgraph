package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/release"
)

// The client updates itself as it updates a role: only to a release the
// release key signed, checked against the manifest's SHA-256, never to an
// older one than runs, and put back by itself if it doesn't settle.
//
// What it keeps for that, in its state directory, is one record
// (selfUpdateFile), and next to its own binary the one it replaced
// (<binary>.prev) until the new one has stayed up.

const selfUpdateFile = "self-update.json"

var (
	// A new client settles by staying up for confirmWindow with an answer
	// from the server. One started more than settleBoots times without
	// settling, or that's had no answer in settleTime, is put back.
	settleBoots = 3
	settleTime  = 10 * time.Minute
	// reexec replaces this process with the binary at path. Tests stub it.
	reexec = reexecSelf
)

// selfUpdate is the record of a swap in progress, and of the versions that
// didn't settle, which aren't tried again.
type selfUpdate struct {
	From  string    `json:"from,omitempty"`
	To    string    `json:"to,omitempty"`
	At    time.Time `json:"at,omitzero"`
	Boots int       `json:"boots,omitempty"`
	Bad   []string  `json:"bad,omitempty"`
}

func loadSelfUpdate(dir string) selfUpdate {
	var r selfUpdate
	b, err := os.ReadFile(filepath.Join(dir, selfUpdateFile))
	if err == nil {
		_ = json.Unmarshal(b, &r)
	}
	return r
}

func (r selfUpdate) save(dir string) error {
	b, _ := json.MarshalIndent(r, "", "  ")
	tmp := filepath.Join(dir, selfUpdateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, selfUpdateFile))
}

// selfExe is the client's own binary, through any symlink.
func selfExe() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// selfStart runs before anything else: a client started more than
// settleBoots times since a swap it hasn't settled is the new one failing, so
// the previous one is put back and run instead. True if it was (and reexec
// didn't replace the process, as only in tests).
func (s *supervisor) selfStart() bool {
	r := loadSelfUpdate(s.state.Dir)
	if r.To == "" {
		return false
	}
	if r.To != bare(buildinfo.Version) {
		// Not the version swapped to: put back already, or replaced by a
		// package manager. Either way there's nothing to settle.
		r.From, r.To, r.At, r.Boots = "", "", time.Time{}, 0
		_ = r.save(s.state.Dir)
		return false
	}
	r.Boots++
	if r.Boots <= settleBoots {
		_ = r.save(s.state.Dir)
		return false
	}
	return s.selfRollBack(r, "it keeps stopping")
}

// selfUnsettled is called while the client runs: one that's updated itself
// and hasn't had an answer from the server in settleTime can't reach it, as
// the one before it could, so that one is put back.
func (s *supervisor) selfUnsettled() bool {
	r := loadSelfUpdate(s.state.Dir)
	if r.To == "" || r.To != bare(buildinfo.Version) {
		return false
	}
	return s.selfRollBack(r, "it can't reach the server")
}

func (s *supervisor) selfRollBack(r selfUpdate, why string) bool {
	cur := bare(buildinfo.Version)
	s.log.Error("this client didn't settle after updating itself: putting the previous one back", "why", why, "version", cur, "previous", r.From, "starts", r.Boots)
	exe := s.exe
	if err := swapIn(exe+".prev", exe); err != nil {
		s.log.Error("putting the previous client back", "err", err)
		return false
	}
	if !slices.Contains(r.Bad, cur) {
		r.Bad = append(r.Bad, cur)
	}
	r.From, r.To, r.At, r.Boots = "", "", time.Time{}, 0
	_ = r.save(s.state.Dir)
	s.stopAll()
	// On success reexec doesn't return, but under the Windows service
	// manager it does, with the error that has the manager restart it.
	s.restartErr = reexec(exe)
	return true
}

// selfSettled is called once the client has stayed up for confirmWindow and
// the server has answered it: the swap is kept.
func (s *supervisor) selfSettled() {
	r := loadSelfUpdate(s.state.Dir)
	if r.To == "" || r.To != bare(buildinfo.Version) {
		return
	}
	s.log.Info("the updated client settled: keeping it", "version", r.To, "previous", r.From)
	r.From, r.To, r.At, r.Boots = "", "", time.Time{}, 0
	_ = r.save(s.state.Dir)
	_ = os.Remove(s.exe + ".prev")
}

// selfUpdate replaces the client's binary with the release's, if it's newer
// and may be tried. True when it did, and the caller is to stop what it runs
// and restart as the new client.
func (s *supervisor) selfUpdate(ctx context.Context, rel *release.Manifest, p release.Platform) bool {
	v := bare(rel.Version)
	if s.noSelfUpdate || s.exe == "" || !buildinfo.Older(buildinfo.Version, v) {
		return false
	}
	r := loadSelfUpdate(s.state.Dir)
	if slices.Contains(r.Bad, v) || s.isBad("client "+v) {
		return false
	}
	fail := func(what string, err error) bool {
		s.log.Warn("updating the client: "+what, "release", v, "err", err)
		s.markBad("client " + v) // until this client restarts
		return false
	}
	a, ok := rel.For(release.Binaries["client"], p)
	if !ok {
		return fail("the release has no client for this platform", fmt.Errorf("%s/%s%s", p.OS, p.Arch, p.ARM))
	}
	b, err := s.conn.archive(ctx, s.state.Credential, v, a)
	if err != nil {
		return fail("fetching", err)
	}
	bin, err := release.Extract(a, b)
	if err != nil {
		return fail("unpacking", err)
	}
	exe := s.exe
	fi, err := os.Stat(exe)
	if err != nil {
		return fail("reading its own binary", err)
	}
	next := exe + ".next"
	if err := os.WriteFile(next, bin, fi.Mode().Perm()|0o100); err != nil {
		// A read-only install (a package's /usr/bin under ProtectSystem)
		// updates with its package manager instead.
		s.noSelfUpdate = true
		s.log.Warn("can't update the client in place: its binary's directory isn't writable. Update it with its package, or run it from a writable directory", "binary", exe, "err", err)
		return false
	}
	// It has to run here before it replaces anything: the right build for
	// this machine, and the version the manifest says.
	if err := selfTest(ctx, next, v); err != nil {
		_ = os.Remove(next)
		return fail("the new client didn't run here", err)
	}
	if err := os.Remove(exe + ".prev"); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(next)
		return fail("clearing the last previous client", err)
	}
	if err := os.Rename(exe, exe+".prev"); err != nil {
		_ = os.Remove(next)
		return fail("keeping the running client", err)
	}
	if err := os.Rename(next, exe); err != nil {
		_ = os.Rename(exe+".prev", exe)
		_ = os.Remove(next)
		return fail("putting the new client in place", err)
	}
	r.From, r.To, r.At, r.Boots = bare(buildinfo.Version), v, time.Now().UTC(), 0
	if err := r.save(s.state.Dir); err != nil {
		// Without the record nothing could put it back: undo.
		_ = swapIn(exe+".prev", exe)
		return fail("recording the update", err)
	}
	s.log.Info("updated the client: restarting as it", "from", r.From, "to", v)
	return true
}

// selfTest runs a candidate client's version command.
func selfTest(ctx context.Context, path, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return err
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || f[0] != "netgraph-client" || bare(f[1]) != version {
		return fmt.Errorf("it says it's %q, not netgraph-client %s", string(bytes.TrimSpace(out)), version)
	}
	return nil
}

// swapIn moves src over dst. dst may be the running binary, which Windows
// won't replace but will rename, so it's moved aside first.
func swapIn(src, dst string) error {
	old := dst + ".old"
	_ = os.Remove(old)
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	_ = os.Remove(old) // fails on Windows while it runs: the next swap clears it
	return nil
}

// bare is a version as releases name it, with no "v".
func bare(v string) string { return strings.TrimPrefix(strings.TrimSpace(v), "v") }
