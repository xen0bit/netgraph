package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/xen0bit/netgraph/internal/store"
)

// Local is what the server runs itself (internal/local): its own machine, as
// a sensor, a host agent or an edge, turned on and off as any enrolled
// machine's roles are, under PUT /api/v1/clients/{name}. The server's own
// -local-roles and what the machine gives it bound what can be turned on.
type Local interface {
	// Name is the server's own machine, a client row marked local.
	Name() string
	// Allowed are the roles that can be turned on now.
	Allowed() []string
	// Status is what the UI shows: each role's requirements, the
	// interfaces, the settings.
	Status(ctx context.Context) (any, error)
	// SetSettings checks and stores the roles' settings.
	SetSettings(ctx context.Context, raw json.RawMessage) error
	// Changed asks it to look at its roles now.
	Changed()
}

func (s *Server) registerLocalRoutes() {
	s.mux.Handle("GET /api/v1/local", s.require(RoleViewer, s.localStatus))
	s.mux.Handle("PUT /api/v1/local/settings", s.require(RoleAdmin, s.setLocalSettings))
}

func (s *Server) localStatus(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Local == nil {
		writeJSON(w, map[string]any{"available": false})
		return
	}
	st, err := s.cfg.Local.Status(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"available": true, "local": st})
}

func (s *Server) setLocalSettings(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Local == nil {
		httpError(w, http.StatusNotFound, fmt.Errorf("this server runs no roles itself (-local-roles none)"))
		return
	}
	var raw json.RawMessage
	if !jsonBody(w, r, 16<<10, &raw) {
		return
	}
	if err := s.cfg.Local.SetSettings(r.Context(), raw); err != nil {
		s.fail(w, err)
		return
	}
	s.cfg.Store.PublishFleet("client", s.cfg.Local.Name())
	w.WriteHeader(http.StatusNoContent)
}

// localRolesOK refuses to turn on a role the server can't run itself.
func (s *Server) localRolesOK(name string, roles []string) error {
	if s.cfg.Local == nil || name != s.cfg.Local.Name() {
		return nil
	}
	allowed := s.cfg.Local.Allowed()
	for _, r := range roles {
		if !slices.Contains(allowed, r) {
			return fmt.Errorf("%w: the server can't run the %s role itself now: see what it needs under Fleet", store.ErrInvalid, r)
		}
	}
	return nil
}
