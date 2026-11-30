package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
)

// Disconnecting a session: an admin asks for one of an edge's open sessions
// to end, the edge fetches the request signed with the controller's key, and
// ends it as its protocol does. The session's close, reason "kicked", comes
// back the way every close does. The client may connect again if its
// credential still stands: keeping it out is disabling the user or
// forgetting the machine.

func (s *Server) registerKickRoutes() {
	s.mux.Handle("POST /api/v1/vpn/sessions/{id}/disconnect", s.require(RoleAdmin, s.disconnectSession))
	s.mux.HandleFunc("GET /api/v1/edge/kicks", s.edgeKicks)
	s.mux.HandleFunc("POST /api/v1/edge/kicks/done", s.edgeKickDone)
}

func (s *Server) disconnectSession(w http.ResponseWriter, r *http.Request) {
	if s.noEdgeKey(w) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpError(w, http.StatusBadRequest, errors.New("a session id is required"))
		return
	}
	k, err := s.cfg.Store.AddEdgeKick(r.Context(), id, time.Now().Add(edgeconf.KickLife))
	switch {
	case errors.Is(err, store.ErrNotFound):
		httpError(w, http.StatusNotFound, err)
		return
	case errors.Is(err, store.ErrSessionEnded):
		httpError(w, http.StatusConflict, err)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	s.log.Info("asked an edge to end a session", "edge", k.Edge, "session", id)
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]any{"edge": k.Edge, "expires": k.Expires})
}

// edgeKicks is an edge's pending requests, each signed for it.
func (s *Server) edgeKicks(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeAuth(w, r)
	if !ok {
		return
	}
	if s.cfg.EdgeKey == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ks, err := s.cfg.Store.EdgeKicks(r.Context(), name, time.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []edgeconf.Signed{}
	for _, k := range ks {
		signed, err := edgeconf.SignKick(s.cfg.EdgeKey, edgeconf.Kick{Edge: name, ID: k.ID, Boot: k.Boot, Session: k.EdgeID, Opened: k.Opened, Expires: k.Expires})
		if err != nil {
			continue
		}
		out = append(out, signed)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}

// edgeKickDone is the edge's answer to a request: done, or why not (the
// session had already ended, say). Either way the request is spent.
func (s *Server) edgeKickDone(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		ID    int64  `json:"id"`
		Error string `json:"error"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	if err := s.cfg.Store.DoneEdgeKick(r.Context(), name, body.ID); err != nil {
		s.fail(w, err)
		return
	}
	if body.Error != "" {
		if len(body.Error) > 200 {
			body.Error = body.Error[:200]
		}
		s.log.Warn("an edge couldn't end a session", "edge", name, "kick", body.ID, "err", printable(body.Error))
	}
	w.WriteHeader(http.StatusNoContent)
}
