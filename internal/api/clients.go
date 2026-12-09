package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
	"github.com/xen0bit/netgraph/internal/wire"
)

// Clients: machines a person enrolled to run netgraph-client, which fetches
// and runs the roles the server names for it (a sensor, a host agent, an edge,
// a VPN connection), within the roles the machine itself allows. Each proves
// itself with its own credential, got once for a one-time token: a sensor or
// agent it runs reports under its own name and no other, and forgetting the
// client revokes it.
//
// A person's routes go through require: the list is a viewer's, and issuing a
// token, changing roles or forgetting a client is an admin's. The client's own
// routes check its credential, and never run under -no-auth.
func (s *Server) registerClientRoutes() {
	s.mux.Handle("GET /api/v1/clients", s.require(RoleViewer, s.listClients))
	s.mux.Handle("POST /api/v1/clients/{name}/enrollment", s.require(RoleAdmin, s.issueClientEnrollment))
	s.mux.Handle("PUT /api/v1/clients/{name}", s.require(RoleAdmin, s.setClientRoles))
	s.mux.Handle("DELETE /api/v1/clients/{name}", s.require(RoleAdmin, s.deleteClient))
	s.mux.Handle("PUT /api/v1/clients/{name}/vpn", s.require(RoleAdmin, s.setClientVPN))
	s.mux.Handle("DELETE /api/v1/clients/{name}/vpn", s.require(RoleAdmin, s.clearClientVPN))
	s.mux.Handle("GET /api/v1/dist", s.require(RoleViewer, s.distStatus))
	s.mux.HandleFunc("POST "+clientproto.EnrollPath, s.clientEnroll)
	s.mux.HandleFunc("POST "+clientproto.ManifestPath, s.clientManifest)
	s.mux.HandleFunc("GET "+clientproto.DistPath+"{version}/{file}", s.clientDist)
	s.mux.HandleFunc("GET "+clientproto.WaitPath, s.clientWaitFor)
}

func (s *Server) clientName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if !edgeconf.ValidEdgeName(name) {
		httpError(w, http.StatusBadRequest, fmt.Errorf("%q is not a client name: letters, digits, '.', '_' and '-', up to 64", name))
		return "", false
	}
	return name, true
}

// noClients answers for a server that can't enroll clients: one under
// -no-auth, where a credential would guard nothing.
func (s *Server) noClients(w http.ResponseWriter) bool {
	if s.ingestToken() == "" {
		httpError(w, http.StatusForbidden, errors.New("clients need authentication: not under -no-auth"))
		return true
	}
	return false
}

func (s *Server) listClients(w http.ResponseWriter, r *http.Request) {
	out, err := s.cfg.Store.Clients(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, out)
}

// issueClientEnrollment creates the client, or re-enrolls it with new roles,
// and returns its one-time token: once, here, and never stored but as a hash.
func (s *Server) issueClientEnrollment(w http.ResponseWriter, r *http.Request) {
	name, ok := s.clientName(w, r)
	if !ok || s.noClients(w) {
		return
	}
	var body struct {
		Roles []string `json:"roles"`
		Site  string   `json:"site"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	var site int64
	if body.Site != "" {
		st, err := s.cfg.Store.SiteByName(r.Context(), body.Site)
		if err != nil {
			s.fail(w, err)
			return
		}
		site = st.ID
	}
	tok, err := newSecret()
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.cfg.Store.IssueClientEnrollment(r.Context(), name, body.Roles, hashSecret(tok)); err != nil {
		s.fail(w, err)
		return
	}
	if site != 0 {
		if err := s.cfg.Store.AssignSite(r.Context(), store.SiteClient, name, site); err != nil {
			s.fail(w, err)
			return
		}
	}
	out := map[string]any{"client": name, "token": tok, "expires": time.Now().Add(store.EnrollTTL).UnixMilli()}
	// The one-time onboarding URL: the same token, as a link that installs.
	if base, err := s.publicURL(r); err == nil {
		out["url"] = base + "/e/" + tok
	}
	writeJSON(w, out)
}

func (s *Server) setClientRoles(w http.ResponseWriter, r *http.Request) {
	name, ok := s.clientName(w, r)
	if !ok {
		return
	}
	var body struct {
		Roles []string `json:"roles"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	if err := s.localRolesOK(name, body.Roles); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.cfg.Store.SetClientRoles(r.Context(), name, body.Roles); err != nil {
		s.fail(w, err)
		return
	}
	if s.cfg.Local != nil && name == s.cfg.Local.Name() {
		s.cfg.Local.Changed()
	}
	s.wake.bump(name)
	s.cfg.Store.PublishFleet("client", name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteClient(w http.ResponseWriter, r *http.Request) {
	name, ok := s.clientName(w, r)
	if !ok {
		return
	}
	// Its VPN peer goes with it: the key it holds stops working at the edge.
	if c, err := s.cfg.Store.Client(r.Context(), name); err == nil && c.VPN != nil {
		s.dropClientVPN(r.Context(), name, c.VPN)
	}
	if err := s.cfg.Store.DeleteClient(r.Context(), name); err != nil {
		s.fail(w, err)
		return
	}
	// Ring once more: its wait answers, and its next request learns it was
	// forgotten, so it stops what it runs now rather than at its next poll.
	s.wake.bump(name)
	s.wake.forget(name)
	w.WriteHeader(http.StatusNoContent)
}

// clientEnroll spends an enrollment token for the client's lasting credential.
func (s *Server) clientEnroll(w http.ResponseWriter, r *http.Request) {
	if s.noClients(w) {
		return
	}
	var body struct {
		Client string `json:"client"`
		Token  string `json:"token"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	if !edgeconf.ValidEdgeName(body.Client) || body.Token == "" {
		httpError(w, http.StatusBadRequest, errors.New("a client name and its token are required"))
		return
	}
	secret, err := newSecret()
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.cfg.Store.EnrollClient(r.Context(), body.Client, hashSecret(body.Token), hashSecret(secret)); errors.Is(err, store.ErrNoClient) {
		httpError(w, http.StatusUnauthorized, errors.New("no such client awaiting enrollment, the wrong token, or one past its day"))
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	s.log.Info("client enrolled", "client", body.Client, "remote", r.RemoteAddr)
	writeJSON(w, map[string]string{"credential": secret})
}

// clientCredential is the client a request's bearer token belongs to, if it
// is one, and has the role. It answers nothing itself.
func (s *Server) clientCredential(r *http.Request, role string) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	name, roles, err := s.cfg.Store.ClientByCredential(r.Context(), hashSecret(tok))
	if err != nil || !slices.Contains(roles, role) {
		return "", false
	}
	return name, true
}

// clientIngest reports whether an ingest (or sensor settings) request carries
// a client's credential under that client's own name, for a role that
// reports as a sensor does.
func (s *Server) clientIngest(r *http.Request) bool {
	name := r.Header.Get(wire.HeaderSensor)
	if name == "" {
		return false
	}
	for _, role := range []string{store.RoleSensor, store.RoleEdge} {
		if n, ok := s.clientCredential(r, role); ok && n == name {
			return true
		}
	}
	return false
}

type clientAgentKey struct{}

// agentClient is the client whose credential an agent request carried: it
// may report only under that name. "" for the shared agent token.
func agentClient(ctx context.Context) string {
	n, _ := ctx.Value(clientAgentKey{}).(string)
	return n
}

// agentNameOK refuses an agent that reports under another client's name.
func agentNameOK(w http.ResponseWriter, r *http.Request, name string) bool {
	if c := agentClient(r.Context()); c != "" && c != name {
		httpError(w, http.StatusForbidden, fmt.Errorf("this credential reports as %q, not %q", c, name))
		return false
	}
	return true
}

// clientJSON writes v for a client.
func clientJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// clientAuth checks a client's credential, whatever its roles. It answers the
// request itself on failure.
func (s *Server) clientAuth(w http.ResponseWriter, r *http.Request) (string, []string, bool) {
	if s.noClients(w) {
		return "", nil, false
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		httpError(w, http.StatusUnauthorized, errors.New("a client's credential is required"))
		return "", nil, false
	}
	name, roles, err := s.cfg.Store.ClientByCredential(r.Context(), hashSecret(tok))
	if errors.Is(err, store.ErrNoClient) {
		httpError(w, http.StatusUnauthorized, errors.New("no such client: forgotten, or re-enrolled since"))
		return "", nil, false
	} else if err != nil {
		s.fail(w, err)
		return "", nil, false
	}
	return name, roles, true
}

// clientPoll is how often a client asks what to run.
const clientPoll = 5 * time.Minute

// clientManifest takes a client's report of itself and answers what it should
// run: its roles, and the release they come from, as signed. The server picks
// the release; it can't make one.
func (s *Server) clientManifest(w http.ResponseWriter, r *http.Request) {
	name, roles, ok := s.clientAuth(w, r)
	if !ok {
		return
	}
	var rep clientproto.Report
	if !jsonBody(w, r, 16<<10, &rep) {
		return
	}
	if err := s.cfg.Store.ReportClient(r.Context(), name, store.ClientReport{Version: rep.Version, OS: rep.OS, Arch: rep.Arch,
		Allowed: rep.Allowed, Running: rep.Running, VPNKey: rep.VPNKey, Health: roleHealth(rep.Roles), LastSeen: time.Now()}); err != nil {
		s.fail(w, err)
		return
	}
	s.cfg.Store.PublishFleet("client", name)
	// The generation is taken before anything is read, so a change made while
	// this answer is built is one the client's next wait sees.
	gen := s.wake.gen(name)
	out := clientproto.Manifest{Client: name, Roles: roles, Server: buildinfo.Version, PollS: int(clientPoll.Seconds()), Gen: gen}
	if slices.Contains(roles, store.RoleEdge) && s.cfg.EdgeKey != nil {
		out.EdgeKey = edgeconf.PublicKeyText(s.cfg.EdgeKey)
	}
	if slices.Contains(roles, store.RoleVPN) {
		v, err := s.clientVPN(r.Context(), name, rep)
		if err != nil {
			s.fail(w, err)
			return
		}
		out.VPN = v
	}
	if s.cfg.Dist != nil {
		v, err := s.cfg.Dist.Offer(buildinfo.Version)
		if err != nil {
			s.fail(w, err)
			return
		}
		if v != "" {
			_, raw, sig, err := s.cfg.Dist.Manifest(v)
			if err != nil {
				s.log.Error("release store", "release", v, "err", err)
			} else {
				out.Release, out.Signed, out.Signature = v, raw, sig
			}
		}
	}
	clientJSON(w, out)
}

// clientDist serves a client an archive of the release, checked against its
// signed manifest on the way out.
func (s *Server) clientDist(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.clientAuth(w, r); !ok {
		return
	}
	if s.cfg.Dist == nil {
		httpError(w, http.StatusNotFound, errors.New("this server keeps no releases (serve -dist-dir)"))
		return
	}
	b, err := s.cfg.Dist.Archive(r.PathValue("version"), r.PathValue("file"))
	if errors.Is(err, os.ErrNotExist) {
		httpError(w, http.StatusNotFound, err)
		return
	} else if err != nil {
		s.log.Error("release store", "err", err)
		httpError(w, http.StatusInternalServerError, errors.New("the release store refused that archive"))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	_, _ = w.Write(b)
}

// distStatus says which releases the server keeps, and which it offers.
func (s *Server) distStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"enabled": s.cfg.Dist != nil, "server": buildinfo.Version, "versions": []string{}, "offer": ""}
	if s.cfg.Dist != nil {
		vs, err := s.cfg.Dist.Versions()
		if err != nil {
			s.fail(w, err)
			return
		}
		offer, _ := s.cfg.Dist.Offer(buildinfo.Version)
		if vs != nil {
			out["versions"] = vs
		}
		out["offer"] = offer
	}
	writeJSON(w, out)
}

// clientVPN is what a client's vpn role connects with: the peer a person
// made for it, if it's still for the key the client holds, or the profile
// for a managed listener, with the credential the client needs.
func (s *Server) clientVPN(ctx context.Context, name string, rep clientproto.Report) (*clientproto.VPN, error) {
	c, err := s.cfg.Store.Client(ctx, name)
	if err != nil || c.VPN == nil {
		return nil, err
	}
	if !takesPeers(c.VPN.Protocol) && c.VPN.Protocol != "" {
		cred, err := s.cfg.Store.ClientVPNCredFor(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		before, beforeKey := cred.SecretSum, cred.KeySum
		v, cred, changed, err := s.managedVPN(ctx, c, cred, rep)
		if err != nil || !changed {
			return v, err
		}
		if err := s.cfg.Store.PutClientVPNCred(ctx, keep(cred)); err != nil {
			return nil, err
		}
		rekeyed := beforeKey != "" && cred.KeySum != beforeKey
		if rekeyed {
			// The certificate for its old key was revoked.
			if err := s.ensureVPNCRL(ctx); err != nil {
				return nil, err
			}
		}
		if (cred.SecretSum != before || rekeyed) && s.cfg.EdgeKey != nil {
			// A new secret: the edge learns it before the client uses it; a
			// new key: the edge stops taking the old one.
			if _, err := s.cfg.Store.SetEdgeConfig(ctx, c.VPN.Edge, nil, s.signer(ctx, c.VPN.Edge, false)); err != nil {
				return nil, err
			}
		}
		return v, nil
	}
	peers, err := s.cfg.Store.WGPeers(ctx, c.VPN.Edge)
	if err != nil {
		return nil, err
	}
	for _, p := range peers {
		if p.ID == c.VPN.PeerID && p.PublicKey == rep.VPNKey {
			if c.VPN.Protocol == "amneziawg" {
				return s.awgProfile(ctx, c, p)
			}
			return &clientproto.VPN{Edge: c.VPN.Edge, Listener: c.VPN.Listener, Endpoint: c.VPN.Endpoint, ServerKey: c.VPN.ServerKey,
				Address: p.Address, Routes: c.VPN.Routes, DNS: c.VPN.DNS, PresharedB: p.PSK}, nil
		}
	}
	return nil, nil
}

// dropClientVPN removes what a client's connection made at its edge, its
// peer or its credential, and re-signs the edge without it.
func (s *Server) dropClientVPN(ctx context.Context, name string, v *store.ClientVPN) {
	if v == nil {
		return
	}
	if v.PeerID != 0 {
		_ = s.cfg.Store.DeleteWGPeer(ctx, v.Edge, v.PeerID)
	}
	_ = s.cfg.Store.DeleteClientVPNCred(ctx, name)
	_ = s.ensureVPNCRL(ctx) // its certificate, revoked
	if s.cfg.EdgeKey != nil {
		_, _ = s.cfg.Store.SetEdgeConfig(ctx, v.Edge, nil, s.signer(ctx, v.Edge, false))
	}
}

// awgProfile is what a client connects to an AmneziaWG listener with: its
// peer, as a veepin profile, with the listener's disguise, which the two ends
// must share. The client puts in its own private key.
func (s *Server) awgProfile(ctx context.Context, c store.Client, p store.WGPeer) (*clientproto.VPN, error) {
	l, err := s.draftListenerOf(ctx, c.VPN.Edge, c.VPN.Listener)
	if err != nil || l.Protocol != "amneziawg" {
		return nil, nil // changed under it: a person reconnects it
	}
	v := &clientproto.VPN{Edge: c.VPN.Edge, Listener: c.VPN.Listener, Endpoint: c.VPN.Endpoint, Routes: c.VPN.Routes, DNS: c.VPN.DNS,
		Protocol: "amneziawg", WGKeyOption: "private-key", Options: map[string]string{
			"endpoint": c.VPN.Endpoint, "public-key": c.VPN.ServerKey, "address": p.Address,
			"allowed-ips": strings.Join(c.VPN.Routes, ","), "preshared-key": p.PSK,
		}}
	if len(c.VPN.DNS) > 0 {
		v.Options["dns"] = strings.Join(c.VPN.DNS, ",")
	}
	for _, k := range awgObfuscation {
		if val := l.Options[k]; val != "" {
			v.Options[k] = val
		}
	}
	return v, nil
}

// setClientVPN connects a client's vpn role through an edge's WireGuard
// listener: a peer made for the public key the client reported, so its
// private key never leaves it. Replacing one removes the old peer.
func (s *Server) setClientVPN(w http.ResponseWriter, r *http.Request) {
	name, ok := s.clientName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	var body struct {
		Edge string `json:"edge"`
		wgPeerReq
	}
	if !jsonBody(w, r, 8192, &body) {
		return
	}
	c, err := s.cfg.Store.Client(r.Context(), name)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !slices.Contains(c.Roles, store.RoleVPN) {
		httpError(w, http.StatusBadRequest, fmt.Errorf("%s doesn't have the vpn role", name))
		return
	}
	if !edgeconf.ValidEdgeName(body.Edge) {
		httpError(w, http.StatusBadRequest, errors.New("an edge is required"))
		return
	}
	l, err := s.draftListenerOf(r.Context(), body.Edge, body.Listener)
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if !takesPeers(l.Protocol) {
		s.setManagedClientVPN(w, r, c, body.Edge, l, body.wgPeerReq)
		return
	}
	if c.VPNKey == "" {
		httpError(w, http.StatusConflict, fmt.Errorf("%s hasn't reported a WireGuard key yet: run it with -roles including vpn", name))
		return
	}
	if c.VPN != nil {
		s.dropClientVPN(r.Context(), name, c.VPN)
	}
	body.Name = name
	m, err := s.makeWGPeer(r.Context(), body.Edge, body.wgPeerReq, c.VPNKey)
	if err != nil {
		s.failPeer(w, err)
		return
	}
	v := &store.ClientVPN{Edge: body.Edge, Listener: m.peer.Listener, Endpoint: m.endpoint, ServerKey: m.serverPub, PeerID: m.peer.ID,
		Address: m.peer.Address, Routes: m.routes, DNS: body.DNS}
	if l.Protocol != "wireguard" {
		v.Protocol = l.Protocol
	}
	if err := s.cfg.Store.SetClientVPN(r.Context(), name, v); err != nil {
		s.fail(w, err)
		return
	}
	s.wake.bump(name)
	writeJSON(w, map[string]any{"vpn": v, "version": m.version})
}

func (s *Server) clearClientVPN(w http.ResponseWriter, r *http.Request) {
	name, ok := s.clientName(w, r)
	if !ok {
		return
	}
	c, err := s.cfg.Store.Client(r.Context(), name)
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.cfg.Store.SetClientVPN(r.Context(), name, nil); err != nil {
		s.fail(w, err)
		return
	}
	s.dropClientVPN(r.Context(), name, c.VPN)
	s.wake.bump(name)
	w.WriteHeader(http.StatusNoContent)
}

// roleHealth is what a client said of its roles, as the store keeps it. The
// text is the role binary's own, so it stays text: printable, and bounded.
func roleHealth(in map[string]clientproto.RoleStatus) map[string]store.RoleHealth {
	out := map[string]store.RoleHealth{}
	ms := func(v int64) *time.Time {
		if v <= 0 {
			return nil
		}
		t := time.UnixMilli(v).UTC()
		return &t
	}
	for role, st := range in {
		if !slices.Contains(store.ClientRoles, role) {
			continue
		}
		out[role] = store.RoleHealth{Version: printable(st.Version), Since: ms(st.Since), Restarts: max(st.Restarts, 0),
			LastExit: printable(st.LastExit), LastExitAt: ms(st.LastExitAt)}
	}
	return out
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
}
