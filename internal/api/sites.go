package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/xen0bit/netgraph/internal/store"
)

func (s *Server) registerSiteRoutes() {
	s.mux.Handle("GET /api/v1/sites", s.require(RoleViewer, s.listSites))
	s.mux.Handle("POST /api/v1/sites", s.require(RoleOperator, s.putSite))
	s.mux.Handle("PUT /api/v1/sites/{id}", s.require(RoleOperator, s.putSite))
	s.mux.Handle("DELETE /api/v1/sites/{id}", s.require(RoleOperator, s.deleteSite))
	s.mux.Handle("PUT /api/v1/sites/assign", s.require(RoleOperator, s.assignSite))
}

func (s *Server) listSites(w http.ResponseWriter, r *http.Request) {
	out, err := s.cfg.Store.Sites(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, out)
}

// putSite creates a site (POST) or changes one (PUT /sites/{id}).
func (s *Server) putSite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name     string   `json:"name"`
		Prefixes []string `json:"prefixes"`
		Notes    string   `json:"notes"`
	}
	if !jsonBody(w, r, 16<<10, &body) {
		return
	}
	st := store.Site{Name: body.Name, Notes: body.Notes}
	for _, p := range body.Prefixes {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			httpError(w, http.StatusBadRequest, fmt.Errorf("%q is not a prefix (like 192.168.1.0/24)", p))
			return
		}
		st.Prefixes = append(st.Prefixes, pfx)
	}
	if v := r.PathValue("id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			httpError(w, http.StatusBadRequest, fmt.Errorf("a site's id is a number"))
			return
		}
		st.ID = id
	}
	id, err := s.cfg.Store.PutSite(r.Context(), st)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"id": id})
}

func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		httpError(w, http.StatusBadRequest, fmt.Errorf("a site's id is a number"))
		return
	}
	if err := s.cfg.Store.DeleteSite(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// assignSite places a sensor, agent or client at a site by the site's name;
// an empty site removes the assignment.
func (s *Server) assignSite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Site string `json:"site"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	var id int64
	if body.Site != "" {
		st, err := s.cfg.Store.SiteByName(r.Context(), body.Site)
		if err != nil {
			s.fail(w, err)
			return
		}
		id = st.ID
	}
	if err := s.cfg.Store.AssignSite(r.Context(), body.Kind, body.Name, id); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) registerLinkRoutes() {
	s.mux.Handle("GET /api/v1/links", s.require(RoleViewer, s.listLinks))
	s.mux.Handle("PUT /api/v1/links", s.require(RoleOperator, s.changeLink))
	s.mux.Handle("DELETE /api/v1/links", s.require(RoleOperator, s.changeLink))
}

func (s *Server) listLinks(w http.ResponseWriter, r *http.Request) {
	out, err := s.cfg.Store.Links(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, out)
}

// changeLink links two sensors (PUT) or unlinks them (DELETE): {a, b}.
func (s *Server) changeLink(w http.ResponseWriter, r *http.Request) {
	var body struct {
		A string `json:"a"`
		B string `json:"b"`
	}
	if !jsonBody(w, r, 4<<10, &body) {
		return
	}
	var err error
	if r.Method == http.MethodDelete {
		err = s.cfg.Store.DeleteLink(r.Context(), body.A, body.B)
	} else {
		err = s.cfg.Store.PutLink(r.Context(), body.A, body.B)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
