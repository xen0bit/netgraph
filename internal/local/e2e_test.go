package local

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/api"
	"github.com/xen0bit/netgraph/internal/wire"
)

// What a role sends goes through the server's own handler, in memory, under
// the server's own client credential, as a remote sensor's would.
func TestLocalCredentialShipsThroughTheServer(t *testing.T) {
	st := openStore(t)
	loop := NewLoopback()
	defer loop.Close()
	rt, err := New(context.Background(), Config{Store: st, Name: "server", Ceiling: AllRoles, Dial: loop.Dial, Probe: readyProbe})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.SetClientRoles(ctx, "server", []string{"sensor"}); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: api.New(api.Config{Store: st, IngestToken: "ingest", Local: rt})}
	go func() { _ = srv.Serve(loop) }()
	defer srv.Close()

	// A refused batch is dropped, not retried: whether the server took it
	// shows in its sensors.
	ship := func(token, as string) bool {
		sh := wire.NewShipper(wire.ShipperConfig{URL: BaseURL, Token: token, Sensor: as, Dial: loop.Dial})
		sh.Emit(wire.Event{Type: wire.TypeHello, TS: time.Now(), Hello: &wire.Hello{Name: as}})
		fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := sh.Flush(fctx); err != nil {
			t.Fatal(err)
		}
		sensors, err := st.Sensors(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range sensors {
			if x.Name == as {
				return true
			}
		}
		return false
	}
	if !ship(rt.cred, "server") {
		t.Fatal("shipping as itself was refused")
	}
	if ship(rt.cred, "router") {
		t.Error("the server's credential shipped as another sensor")
	}
	if ship("wrong", "router") {
		t.Error("a wrong credential shipped")
	}
}
