package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
	"github.com/xen0bit/netgraph/internal/wire"
)

// Edges: a person enrolls one, writes its listeners, and the server signs
// each configuration with the controller's key (Config.EdgeKey). The edge
// fetches and confirms with its own credential, which it got by spending a
// one-time enrollment token: not the ingest token every sensor shares, since
// a configuration holds listener keys and passwords.
//
// A person's routes go through require: reading the list is a viewer's, and
// anything that issues a token, reads a configuration (it holds secrets) or
// changes one is an admin's. The edge's own routes check its credential, and
// never run under -no-auth without one.
func (s *Server) registerEdgeRoutes() {
	s.mux.Handle("GET /api/v1/edges", s.require(RoleViewer, s.listEdges))
	s.mux.Handle("POST /api/v1/edges/{id}/enrollment", s.require(RoleAdmin, s.issueEdgeEnrollment))
	s.mux.Handle("GET /api/v1/edges/{id}/config", s.require(RoleAdmin, s.getEdgeConfig))
	s.mux.Handle("PUT /api/v1/edges/{id}/config", s.require(RoleAdmin, s.putEdgeConfig))
	s.mux.Handle("DELETE /api/v1/edges/{id}", s.require(RoleAdmin, s.deleteEdge))

	s.registerVPNUserRoutes()
	s.registerWGPeerRoutes()
	s.registerKickRoutes()

	s.mux.HandleFunc("POST /api/v1/edge/enroll", s.edgeEnroll)
	s.mux.HandleFunc("GET /api/v1/edge/config", s.edgeFetchConfig)
	s.mux.HandleFunc("POST /api/v1/edge/confirm", s.edgeConfirm)
}

func hashSecret(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Server) edgeName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("id")
	if !edgeconf.ValidEdgeName(name) {
		httpError(w, http.StatusBadRequest, fmt.Errorf("%q is not an edge name", name))
		return "", false
	}
	return name, true
}

// noEdgeKey answers for a server that can't manage edges: one with no signing
// key, or one under -no-auth, where nothing would stand between anyone on the
// network and a configuration's secrets.
func (s *Server) noEdgeKey(w http.ResponseWriter) bool {
	if s.ingestToken() == "" {
		httpError(w, http.StatusForbidden, errors.New("edges need authentication: not under -no-auth"))
		return true
	}
	if s.cfg.EdgeKey == nil {
		httpError(w, http.StatusServiceUnavailable, errors.New("no edge signing key: start the server with -edge-key-file, or with an ingest token so it makes one"))
		return true
	}
	return false
}

func (s *Server) listEdges(w http.ResponseWriter, r *http.Request) {
	out, err := s.cfg.Store.Edges(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, out)
}

// issueEdgeEnrollment creates the edge, or re-enrolls it, and returns its
// one-time token: once, here, and never stored but as a hash. Re-enrolling
// revokes the credential the edge had.
func (s *Server) issueEdgeEnrollment(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	tok, err := newSecret()
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.cfg.Store.IssueEdgeEnrollment(r.Context(), name, hashSecret(tok)); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]string{"edge": name, "token": tok, "controller_key": edgeconf.PublicKeyText(s.cfg.EdgeKey)})
}

func (s *Server) putEdgeConfig(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	// The body is a draft: listeners, which may take their users from the
	// server (users_from) and name groups in access rules. The server expands
	// those, fills in the edge, version and time, validates and signs.
	var body edgeDraft
	if !jsonBody(w, r, edgeconf.MaxBundleBytes, &body) {
		return
	}
	if body.Listeners == nil {
		body.Listeners = []draftListener{}
	}
	raw, _ := json.Marshal(body)
	if err := s.ensureVPNCA(r.Context(), raw); err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.cfg.Store.SetEdgeConfig(r.Context(), name, raw, s.signer(r.Context(), name, true))
	var bad badRequest
	switch {
	case errors.Is(err, store.ErrNoEdge):
		httpError(w, http.StatusNotFound, fmt.Errorf("no edge %q: enroll it first", name))
		return
	case errors.As(err, &bad):
		httpError(w, http.StatusBadRequest, bad.error)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	// A listener a client connects to may have changed: every client asks.
	s.wake.bump("")
	writeJSON(w, map[string]uint64{"version": v})
}

// getEdgeConfig returns the configuration as a person wrote it, users_from
// and groups unexpanded, with the version and time of its last signing.
func (s *Server) getEdgeConfig(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	raw, _, err := s.cfg.Store.EdgeConfig(r.Context(), name)
	if errors.Is(err, store.ErrNoEdge) {
		httpError(w, http.StatusNotFound, fmt.Errorf("no edge %q", name))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	out := struct {
		Edge      string          `json:"edge"`
		Version   uint64          `json:"version"`
		Issued    *time.Time      `json:"issued,omitempty"`
		Listeners []draftListener `json:"listeners"`
	}{Edge: name, Listeners: []draftListener{}}
	if raw != nil {
		var signed edgeconf.Signed
		var b edgeconf.Bundle
		if err := json.Unmarshal(raw, &signed); err != nil {
			s.fail(w, err)
			return
		}
		if err := json.Unmarshal(signed.Bundle, &b); err != nil {
			s.fail(w, err)
			return
		}
		out.Version, out.Issued = b.Version, &b.Issued
		for _, l := range b.Listeners {
			out.Listeners = append(out.Listeners, draftListener{Listener: l})
		}
	}
	if draft, err := s.cfg.Store.EdgeDraft(r.Context(), name); err == nil && draft != nil {
		var d edgeDraft
		if err := json.Unmarshal(draft, &d); err == nil {
			out.Listeners = d.Listeners
		}
	}
	writeJSON(w, out)
}

func (s *Server) deleteEdge(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	if err := s.cfg.Store.DeleteEdge(r.Context(), name); errors.Is(err, store.ErrNoEdge) {
		httpError(w, http.StatusNotFound, fmt.Errorf("no edge %q", name))
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// edgeEnroll spends an enrollment token for the edge's lasting credential.
func (s *Server) edgeEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Edge  string `json:"edge"`
		Token string `json:"token"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	if !edgeconf.ValidEdgeName(body.Edge) || body.Token == "" {
		httpError(w, http.StatusBadRequest, errors.New("an edge name and its token are required"))
		return
	}
	secret, err := newSecret()
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.cfg.Store.EnrollEdge(r.Context(), body.Edge, hashSecret(body.Token), hashSecret(secret)); errors.Is(err, store.ErrNoEdge) {
		httpError(w, http.StatusUnauthorized, errors.New("no such edge awaiting enrollment, or the wrong token"))
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("edge enrolled", "edge", body.Edge, "remote", r.RemoteAddr)
	writeJSON(w, map[string]string{"credential": secret})
}

// edgeAuth checks the edge's credential: its name in the sensor header and the
// credential as a bearer token. It answers the request itself on failure.
func (s *Server) edgeAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.Header.Get(wire.HeaderSensor)
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" || !edgeconf.ValidEdgeName(name) {
		httpError(w, http.StatusUnauthorized, errors.New("an edge's name and credential are required"))
		return "", false
	}
	if err := s.cfg.Store.EdgeAuthorized(r.Context(), name, hashSecret(tok)); errors.Is(err, store.ErrNoEdge) {
		httpError(w, http.StatusUnauthorized, errors.New("no such edge, or the wrong credential"))
		return "", false
	} else if err != nil {
		s.fail(w, err)
		return "", false
	}
	return name, true
}

// edgeIngest reports whether an ingest request carries an enrolled edge's
// credential under that edge's own name: a controlled edge ships its events
// without the ingest token every sensor shares, and can only report as itself.
func (s *Server) edgeIngest(r *http.Request) bool {
	name := r.Header.Get(wire.HeaderSensor)
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" || !edgeconf.ValidEdgeName(name) {
		return false
	}
	return s.cfg.Store.EdgeAuthorized(r.Context(), name, hashSecret(tok)) == nil
}

// edgeFetchConfig serves the edge its signed configuration, or 204 if a person
// hasn't written one.
func (s *Server) edgeFetchConfig(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeAuth(w, r)
	if !ok {
		return
	}
	raw, _, err := s.cfg.Store.EdgeConfig(r.Context(), name)
	if err != nil {
		s.fail(w, err)
		return
	}
	if raw == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}

// edgeConfirm records which version the edge runs, and what it said about it:
// listeners that failed to start, by name. It is also how the edge proves it
// can still reach the controller after applying a version; one that can't
// rolls back by itself.
func (s *Server) edgeConfirm(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeAuth(w, r)
	if !ok {
		return
	}
	var body struct {
		Version uint64            `json:"version"`
		Errors  map[string]string `json:"errors,omitempty"`
	}
	if !jsonBody(w, r, 64<<10, &body) {
		return
	}
	report, _ := json.Marshal(map[string]any{"errors": body.Errors})
	if err := s.cfg.Store.ConfirmEdge(r.Context(), name, body.Version, string(report)); err != nil {
		httpError(w, http.StatusConflict, err)
		return
	}
	s.cfg.Store.PublishFleet("edge", name)
	w.WriteHeader(http.StatusNoContent)
}
