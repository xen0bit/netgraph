package api

import (
	"context"
	"fmt"
	"time"

	"github.com/xen0bit/netgraph/internal/alert"
	"github.com/xen0bit/netgraph/internal/store"
)

// ClientWatch tells a person, once each way, when an enrolled client goes
// quiet (no report in Quiet, three of its polls) and comes back, and when one
// of its roles keeps stopping (Loop restarts with the last within Recent) and
// settles. What it says of a role's exit is the role's own text, made inert.
type ClientWatch struct {
	Store  *store.Store
	Notify func(string)
	Now    func() time.Time

	quiet   map[string]bool
	looping map[string]bool // client + "/" + role
}

const (
	clientQuiet  = 3 * clientPoll
	clientLoop   = 3
	clientRecent = 10 * time.Minute
)

// Run checks every interval until ctx ends.
func (w *ClientWatch) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		_ = w.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Check looks once.
func (w *ClientWatch) Check(ctx context.Context) error {
	now := time.Now()
	if w.Now != nil {
		now = w.Now()
	}
	if w.quiet == nil {
		w.quiet, w.looping = map[string]bool{}, map[string]bool{}
	}
	clients, err := w.Store.Clients(ctx)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, c := range clients {
		if c.LastSeen == nil {
			continue
		}
		seen[c.Name] = true
		quiet := now.Sub(*c.LastSeen) > clientQuiet
		switch {
		case quiet && !w.quiet[c.Name]:
			w.Notify(fmt.Sprintf("netgraph: client %s has been quiet since %s", c.Name, c.LastSeen.UTC().Format("2006-01-02 15:04 UTC")))
		case !quiet && w.quiet[c.Name]:
			w.Notify(fmt.Sprintf("netgraph: client %s is reporting again", c.Name))
		}
		w.quiet[c.Name] = quiet
		for _, role := range store.ClientRoles {
			h, ok := c.Health[role]
			key := c.Name + "/" + role
			seen[key] = true
			looping := ok && h.Restarts >= clientLoop && h.LastExitAt != nil && now.Sub(*h.LastExitAt) < clientRecent
			switch {
			case looping && !w.looping[key]:
				w.Notify(fmt.Sprintf("netgraph: client %s: its %s role keeps stopping (%d restarts; last: %s)", c.Name, role, h.Restarts, alert.SafeText(h.LastExit)))
			case !looping && w.looping[key]:
				w.Notify(fmt.Sprintf("netgraph: client %s: its %s role has settled", c.Name, role))
			}
			w.looping[key] = looping
		}
	}
	// A forgotten client is forgotten here too.
	for k := range w.quiet {
		if !seen[k] {
			delete(w.quiet, k)
		}
	}
	for k := range w.looping {
		if !seen[k] {
			delete(w.looping, k)
		}
	}
	return nil
}
