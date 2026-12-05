package local

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/api"
)

// The server's own agent registers and reports under the server's own name,
// with no agent token: its credential carries the agent role.
func TestLocalAgentReportsAsTheServer(t *testing.T) {
	st := openStore(t)
	loop := NewLoopback()
	defer loop.Close()
	rt, err := New(context.Background(), Config{Store: st, Name: "server", Ceiling: AllRoles, Dial: loop.Dial, Probe: readyProbe})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := st.SetClientRoles(ctx, "server", []string{"agent"}); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: api.New(api.Config{Store: st, IngestToken: "ingest", Local: rt})}
	go func() { _ = srv.Serve(loop) }()
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, rt) }()
	eventually(t, "the agent at the server", func() bool {
		as, err := st.Agents(ctx)
		if err != nil {
			return false
		}
		for _, a := range as {
			if a.Name == "server" {
				return true
			}
		}
		return false
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("stopped with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the agent didn't stop")
	}
}
