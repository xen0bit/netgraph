package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xen0bit/netgraph/internal/clientproto"
)

// A client asks what to run every few minutes. When a person changes what one
// should run (its roles, its VPN, a listener it connects to), the server rings
// a doorbell rather than wait for that: a client holds a request open on
// clientproto.WaitPath, answered as soon as something of its own changed, and
// then asks for its manifest at once. The doorbell carries no data: what to
// run still comes only from the manifest, and a client that never waits misses
// nothing but the hurry.

// clientWait is how long a wait is held open: under the idle timeouts of the
// proxies a server sits behind.
var clientWait = 25 * time.Second

// maxClientWaiters bounds the waits held open at once.
const maxClientWaiters = 1000

// wakeHub numbers the changes to what each client should run. A client's
// generation is the changes made for it plus those made for every client; it
// only grows while the server runs, and a restarted server starts again from
// zero, so a wait answers on any difference, not only on a larger number.
type wakeHub struct {
	mu      sync.Mutex
	all     uint64
	one     map[string]uint64
	changed chan struct{} // closed, and replaced, on every change
	waiters atomic.Int32
}

func newWakeHub() *wakeHub {
	return &wakeHub{one: map[string]uint64{}, changed: make(chan struct{})}
}

// gen is a client's generation.
func (h *wakeHub) gen(name string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.all + h.one[name]
}

// bump marks a change for one client, or for every client when name is "".
func (h *wakeHub) bump(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if name == "" {
		h.all++
	} else {
		h.one[name]++
	}
	close(h.changed)
	h.changed = make(chan struct{})
}

// forget drops a client's count, once it's gone.
func (h *wakeHub) forget(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Its count can't simply go: a client waiting under the same name must
	// still see a difference. Fold it into everyone's.
	if n := h.one[name]; n > 0 {
		h.all += n
		delete(h.one, name)
		close(h.changed)
		h.changed = make(chan struct{})
	}
}

// wait returns a client's generation once it differs from since, or since
// when ctx ends first.
func (h *wakeHub) wait(ctx context.Context, name string, since uint64) uint64 {
	for {
		h.mu.Lock()
		g, ch := h.all+h.one[name], h.changed
		h.mu.Unlock()
		if g != since {
			return g
		}
		select {
		case <-ctx.Done():
			return since
		case <-ch:
		}
	}
}

// clientWaitFor holds a client's request until something it should run
// changed, or clientWait passed. It answers the generation it saw, or 204.
func (s *Server) clientWaitFor(w http.ResponseWriter, r *http.Request) {
	name, _, ok := s.clientAuth(w, r)
	if !ok {
		return
	}
	since, err := strconv.ParseUint(r.URL.Query().Get("gen"), 10, 64)
	if err != nil {
		httpError(w, http.StatusBadRequest, errors.New("gen: a generation from the manifest is required"))
		return
	}
	if n := s.wake.waiters.Add(1); n > maxClientWaiters {
		s.wake.waiters.Add(-1)
		httpError(w, http.StatusServiceUnavailable, errors.New("too many clients waiting"))
		return
	}
	defer s.wake.waiters.Add(-1)
	ctx, cancel := context.WithTimeout(r.Context(), clientWait)
	defer cancel()
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	g := s.wake.wait(ctx, name, since)
	if g == since {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	clientJSON(w, clientproto.Wait{Gen: g})
}
