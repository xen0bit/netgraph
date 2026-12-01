package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

// A person's change to what a client should run rings that client's doorbell
// at once, a change to a listener rings every client's, and nothing else's.
// A forgotten client's wait answers, and its next is refused. If this fails,
// a change waits for the client's next poll, minutes away.
func TestAClientHearsOfItsChangesAtOnce(t *testing.T) {
	saved := clientWait
	clientWait = 300 * time.Millisecond
	t.Cleanup(func() { clientWait = saved })
	privText, _, _ := edgeconf.GenerateKey()
	key, _ := edgeconf.ParsePrivateKey(privText)
	srv, _, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin", EdgeKey: key})
	enroll := func(name string) string {
		t.Helper()
		_, body := do(t, srv, call{method: "POST", path: "/api/v1/clients/" + name + "/enrollment", body: `{"roles": ["agent"]}`, token: "admin"})
		var issued struct{ Token string }
		_ = json.Unmarshal([]byte(body), &issued)
		_, body = do(t, srv, call{method: "POST", path: "/api/v1/client/enroll", body: `{"client": "` + name + `", "token": "` + issued.Token + `"}`})
		var cred struct{ Credential string }
		_ = json.Unmarshal([]byte(body), &cred)
		if cred.Credential == "" {
			t.Fatalf("enroll %s: %s", name, body)
		}
		return cred.Credential
	}
	gen := func(cred string) string {
		t.Helper()
		resp, body := do(t, srv, call{method: "POST", path: "/api/v1/client/manifest", body: `{"allowed":["agent"]}`, token: cred})
		var m struct {
			Gen *uint64 `json:"gen"`
		}
		if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &m) != nil || m.Gen == nil {
			t.Fatalf("manifest: %d %s", resp.StatusCode, body)
		}
		return jsonNumber(*m.Gen)
	}
	type answer struct {
		code int
		took time.Duration
	}
	wait := func(cred, g string) <-chan answer {
		out := make(chan answer, 1)
		go func() {
			start := time.Now()
			resp, _ := do(t, srv, call{method: "GET", path: "/api/v1/client/wait?gen=" + g, token: cred})
			out <- answer{resp.StatusCode, time.Since(start)}
		}()
		time.Sleep(50 * time.Millisecond) // let it get there first
		return out
	}
	box, other := enroll("box"), enroll("other")

	// Nothing changed: the wait runs out, and says so.
	if a := <-wait(box, gen(box)); a.code != http.StatusNoContent || a.took < 250*time.Millisecond {
		t.Errorf("an idle wait: %d after %v", a.code, a.took)
	}
	// The box's roles change: its wait answers, the other's doesn't.
	boxW, otherW := wait(box, gen(box)), wait(other, gen(other))
	if resp, body := do(t, srv, call{method: "PUT", path: "/api/v1/clients/box", body: `{"roles": ["agent", "vpn"]}`, token: "admin"}); resp.StatusCode/100 != 2 {
		t.Fatalf("set roles: %d %s", resp.StatusCode, body)
	}
	if a := <-boxW; a.code != http.StatusOK || a.took > 200*time.Millisecond {
		t.Errorf("the box's wait after its roles changed: %d after %v", a.code, a.took)
	}
	if a := <-otherW; a.code != http.StatusNoContent {
		t.Errorf("another client was rung for the box's change: %d", a.code)
	}
	// A change made since the manifest is seen by a wait begun after it.
	g := gen(box)
	do(t, srv, call{method: "PUT", path: "/api/v1/clients/box", body: `{"roles": ["agent"]}`, token: "admin"})
	if a := <-wait(box, g); a.code != http.StatusOK || a.took > 200*time.Millisecond {
		t.Errorf("a change between the manifest and the wait: %d after %v", a.code, a.took)
	}

	// A listener changes: every client asks.
	if resp, body := do(t, srv, call{method: "POST", path: "/api/v1/edges/edge-1/enrollment", token: "admin"}); resp.StatusCode/100 != 2 {
		t.Fatalf("edge: %d %s", resp.StatusCode, body)
	}
	boxW, otherW = wait(box, gen(box)), wait(other, gen(other))
	if resp, body := do(t, srv, call{method: "PUT", path: "/api/v1/edges/edge-1/config", body: `{"listeners": []}`, token: "admin"}); resp.StatusCode/100 != 2 {
		t.Fatalf("edge config: %d %s", resp.StatusCode, body)
	}
	for _, w := range []<-chan answer{boxW, otherW} {
		if a := <-w; a.code != http.StatusOK {
			t.Errorf("a client wasn't rung for an edge's change: %d", a.code)
		}
	}

	// Forgotten: the wait answers now, and the next is refused.
	g = gen(box)
	boxW = wait(box, g)
	do(t, srv, call{method: "DELETE", path: "/api/v1/clients/box", token: "admin"})
	if a := <-boxW; a.code != http.StatusOK || a.took > 200*time.Millisecond {
		t.Errorf("a forgotten client's wait: %d after %v", a.code, a.took)
	}
	if resp, _ := do(t, srv, call{method: "GET", path: "/api/v1/client/wait?gen=" + g, token: box}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a forgotten client waited: %d", resp.StatusCode)
	}
	// It's a client's route only: not a reader's, and not without a generation.
	if resp, _ := do(t, srv, call{method: "GET", path: "/api/v1/client/wait?gen=0", token: "read"}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("the read token waited: %d", resp.StatusCode)
	}
	if resp, _ := do(t, srv, call{method: "GET", path: "/api/v1/client/wait", token: other}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a wait without a generation: %d", resp.StatusCode)
	}
}

func jsonNumber(n uint64) string { b, _ := json.Marshal(n); return string(b) }

// A generation only grows while the server runs, and a restarted server
// starts again: a wait answers on any difference, so a client that waits with
// a generation from before a restart asks at once rather than missing changes.
func TestAWaitAnswersOnAnyDifference(t *testing.T) {
	h := newWakeHub()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if g := h.wait(ctx, "box", 57); g != 0 {
		t.Errorf("a generation from before a restart: %d", g)
	}
	// Forgetting a client that never changed still rings it, and a later
	// client of the same name doesn't start at the old one's generation.
	done := make(chan uint64)
	go func() { done <- h.wait(ctx, "box", 0) }()
	time.Sleep(20 * time.Millisecond)
	h.bump("box")
	h.forget("box")
	if g := <-done; g == 0 {
		t.Error("the forgotten client's wait didn't answer")
	}
	if h.gen("box") == 0 {
		t.Error("a forgotten generation went back to where a waiter could miss it")
	}
}
