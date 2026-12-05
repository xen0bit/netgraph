package local

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "ng.db"), store.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func readyProbe(bool) Probe {
	p := Probe{Roles: map[string]RoleProbe{}}
	for _, r := range AllRoles {
		p.Roles[r] = roleProbe(r)
	}
	return p
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 200 {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never: %s", what)
}

// fakeRole stands in for the sensor while a test runs.
func fakeRole(t *testing.T, f roleFunc) {
	t.Helper()
	old := implemented[RoleSensor]
	implemented[RoleSensor] = f
	t.Cleanup(func() { implemented[RoleSensor] = old })
}

func newRuntime(t *testing.T, st *store.Store, ceiling []string) *Runtime {
	t.Helper()
	loop := NewLoopback()
	t.Cleanup(func() { loop.Close() })
	rt, err := New(context.Background(), Config{Store: st, Name: "server", Ceiling: ceiling, Dial: loop.Dial,
		Probe: readyProbe, Poll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func TestRuntimeStartsAndStopsRoles(t *testing.T) {
	st := openStore(t)
	var starts, live atomic.Int32
	fakeRole(t, func(ctx context.Context, rt *Runtime) error {
		starts.Add(1)
		live.Add(1)
		defer live.Add(-1)
		<-ctx.Done()
		return nil
	})
	rt := newRuntime(t, st, AllRoles)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); rt.Run(ctx) }()

	// Off until a person turns it on.
	time.Sleep(50 * time.Millisecond)
	if live.Load() != 0 {
		t.Fatal("a role ran before anyone turned it on")
	}
	if err := st.SetClientRoles(ctx, "server", []string{"sensor"}); err != nil {
		t.Fatal(err)
	}
	rt.Changed()
	eventually(t, "the sensor runs", func() bool { return live.Load() == 1 && rt.Running(RoleSensor) })
	eventually(t, "it's reported", func() bool {
		c, err := st.Client(ctx, "server")
		return err == nil && c.Local && c.Running["sensor"] != "" && slices.Contains(c.Allowed, "sensor")
	})

	// New settings restart it.
	if err := rt.SetSettings(ctx, []byte(`{"sensor":{"interfaces":["eth9"]}}`)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a restart with the new settings", func() bool { return starts.Load() == 2 && live.Load() == 1 })

	if err := st.SetClientRoles(ctx, "server", nil); err != nil {
		t.Fatal(err)
	}
	rt.Changed()
	eventually(t, "the sensor stops", func() bool { return live.Load() == 0 && !rt.Running(RoleSensor) })

	if err := st.SetClientRoles(ctx, "server", []string{"sensor"}); err != nil {
		t.Fatal(err)
	}
	rt.Changed()
	eventually(t, "it runs again", func() bool { return live.Load() == 1 })
	cancel()
	<-done
	if live.Load() != 0 {
		t.Error("a role outlived the runtime")
	}
}

func TestRuntimeRestartsAFailingRole(t *testing.T) {
	st := openStore(t)
	var n atomic.Int32
	fakeRole(t, func(ctx context.Context, rt *Runtime) error {
		if n.Add(1) == 1 {
			panic("boom")
		}
		<-ctx.Done()
		return nil
	})
	rt := newRuntime(t, st, AllRoles)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := st.SetClientRoles(ctx, "server", []string{"sensor"}); err != nil {
		t.Fatal(err)
	}
	go rt.Run(ctx)
	eventually(t, "a restart after the panic", func() bool { return n.Load() == 2 })
	eventually(t, "the panic is reported", func() bool {
		c, _ := st.Client(ctx, "server")
		h := c.Health["sensor"]
		return h.Restarts == 1 && h.LastExit == "panic: boom"
	})
}

func TestRuntimeKeepsUnderTheCeiling(t *testing.T) {
	st := openStore(t)
	var live atomic.Int32
	fakeRole(t, func(ctx context.Context, rt *Runtime) error {
		live.Add(1)
		<-ctx.Done()
		return nil
	})
	rt := newRuntime(t, st, []string{RoleAgent})
	if slices.Contains(rt.Allowed(), RoleSensor) {
		t.Fatal("sensor allowed above -local-roles agent")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Even if the row says so, as an older server might have left it.
	if err := st.SetClientRoles(ctx, "server", []string{"sensor"}); err != nil {
		t.Fatal(err)
	}
	go rt.Run(ctx)
	time.Sleep(100 * time.Millisecond)
	if live.Load() != 0 {
		t.Error("ran a role above the ceiling")
	}
}

func TestLocalClientRow(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	rt := newRuntime(t, st, AllRoles)
	sum := sha256.Sum256([]byte(rt.cred))
	if name, _, err := st.ClientByCredential(ctx, sum[:]); err != nil || name != "server" {
		t.Fatalf("its credential: %q %v", name, err)
	}
	// A new run takes the old credential back.
	rt2 := newRuntime(t, st, AllRoles)
	if _, _, err := st.ClientByCredential(ctx, sum[:]); !errors.Is(err, store.ErrNoClient) {
		t.Errorf("the last run's credential still works: %v", err)
	}
	if rt2.cred == rt.cred {
		t.Error("the same credential twice")
	}
	// It can't be forgotten or enrolled.
	if err := st.DeleteClient(ctx, "server"); !errors.Is(err, store.ErrLocalClient) {
		t.Errorf("forgetting it: %v", err)
	}
	if err := st.IssueClientEnrollment(ctx, "server", nil, []byte("x")); !errors.Is(err, store.ErrLocalClient) {
		t.Errorf("enrolling it: %v", err)
	}
	// And it never takes over a machine someone enrolled.
	if err := st.IssueClientEnrollment(ctx, "laptop", nil, []byte("y")); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureLocalClient(ctx, "laptop", []byte("z")); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("took over an enrolled machine's name: %v", err)
	}
	// A rename leaves no row under the old name.
	if err := st.EnsureLocalClient(ctx, "server2", []byte("w")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Client(ctx, "server"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the old name stayed: %v", err)
	}
}

func TestSettingsValidate(t *testing.T) {
	for _, bad := range []string{"", "a/b", "has space", "waytoolonginterface", ".."} {
		if (Settings{Sensor: SensorSettings{Interfaces: []string{bad}}}).Validate() == nil {
			t.Errorf("accepted interface %q", bad)
		}
	}
	if err := (Settings{Sensor: SensorSettings{Interfaces: []string{"eth0", "br-lan", "wlan0.1"}}}).Validate(); err != nil {
		t.Error(err)
	}
	if _, err := ParseRoles("sensor,vpn"); err == nil {
		t.Error("vpn is not a role the server runs")
	}
	if r, _ := ParseRoles("none"); len(r) != 0 {
		t.Error("none allows something")
	}
}
