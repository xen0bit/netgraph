package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/xen0bit/netgraph/internal/edgeconf"
	"github.com/xen0bit/netgraph/internal/store"
)

// VPN users are people who may log in to an edge's listeners, kept here once
// rather than in each listener. Only a bcrypt verifier is stored. A listener
// takes its users from here with "users_from" (users and group:NAME), and an
// access rule may name group:NAME; the server expands both when it signs, so an
// edge never learns what a group is. Changing a user re-signs every edge whose
// configuration refers to users.
//
// A verifier is enough only for protocols that check a password the client
// sends (verifierProtocols). MS-CHAPv2 computes its response from the password
// itself, so SSTP, L2TP and IKEv2's EAP can't take users from here: that would
// mean keeping passwords.

var (
	vpnUserRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$`)
	vpnGroupRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// verifierProtocols take a users file of bcrypt verifiers (vpn/internal/userdb).
var verifierProtocols = map[string]bool{"anyconnect": true, "gp": true, "fortinet": true, "pulse": true, "cisco": true}

func takesVerifiers(protocol string) bool {
	return verifierProtocols[strings.TrimPrefix(protocol, "pq-")]
}

func (s *Server) registerVPNUserRoutes() {
	s.mux.Handle("GET /api/v1/vpn/users", s.require(RoleViewer, s.listVPNUsers))
	s.mux.Handle("PUT /api/v1/vpn/users/{id}", s.require(RoleAdmin, s.putVPNUser))
	s.mux.Handle("DELETE /api/v1/vpn/users/{id}", s.require(RoleAdmin, s.deleteVPNUser))
}

func (s *Server) listVPNUsers(w http.ResponseWriter, r *http.Request) {
	out, err := s.cfg.Store.VPNUsers(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) putVPNUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("id")
	if strings.HasSuffix(name, managedSuffix) {
		httpError(w, http.StatusBadRequest, fmt.Errorf("%q: names ending %s are netgraph-clients' own", name, managedSuffix))
		return
	}
	if !vpnUserRE.MatchString(name) || s.noEdgeKey(w) {
		if !vpnUserRE.MatchString(name) {
			httpError(w, http.StatusBadRequest, fmt.Errorf("%q: letters, digits and . _ @ + -, at most 64", name))
		}
		return
	}
	var body struct {
		Password *string  `json:"password"`
		Groups   []string `json:"groups"`
		Disabled bool     `json:"disabled"`
	}
	if !jsonBody(w, r, 4096, &body) {
		return
	}
	for _, g := range body.Groups {
		if !vpnGroupRE.MatchString(g) {
			httpError(w, http.StatusBadRequest, fmt.Errorf("group %q: lowercase letters, digits, _ and -, at most 32", g))
			return
		}
	}
	var verifier *string
	if body.Password != nil {
		pw := *body.Password
		if len(pw) < 8 || len(pw) > 72 || !utf8.ValidString(pw) {
			httpError(w, http.StatusBadRequest, errors.New("a password is 8 to 72 bytes"))
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			s.fail(w, err)
			return
		}
		v := string(h)
		verifier = &v
	}
	if err := s.cfg.Store.PutVPNUser(r.Context(), name, verifier, body.Groups, body.Disabled); errors.Is(err, store.ErrNoVPNUser) {
		httpError(w, http.StatusBadRequest, fmt.Errorf("a new user needs a password"))
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	s.answerResigned(w, r)
}

func (s *Server) deleteVPNUser(w http.ResponseWriter, r *http.Request) {
	if s.noEdgeKey(w) {
		return
	}
	if err := s.cfg.Store.DeleteVPNUser(r.Context(), r.PathValue("id")); errors.Is(err, store.ErrNoVPNUser) {
		httpError(w, http.StatusNotFound, err)
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	s.answerResigned(w, r)
}

// answerResigned re-signs the edges whose configuration refers to users, and
// says which. A user change reaches each edge as a new version.
func (s *Server) answerResigned(w http.ResponseWriter, r *http.Request) {
	names, err := s.resignUserEdges(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"resigned": names})
}

func (s *Server) resignUserEdges(ctx context.Context) ([]string, error) {
	edges, err := s.cfg.Store.EdgesWithDrafts(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, name := range edges {
		raw, err := s.cfg.Store.EdgeDraft(ctx, name)
		if err != nil {
			return nil, err
		}
		var d edgeDraft
		if json.Unmarshal(raw, &d) != nil || !d.refersToUsers() {
			continue
		}
		if _, err := s.cfg.Store.SetEdgeConfig(ctx, name, nil, s.signer(ctx, name, false)); err != nil {
			return out, fmt.Errorf("re-signing %s: %w", name, err)
		}
		out = append(out, name)
	}
	return out, nil
}

// draftListener is a listener as a person writes it: what the edge gets, plus
// where its users come from.
type draftListener struct {
	edgeconf.Listener
	UsersFrom []string `json:"users_from,omitempty"`
	// ManagedClients lets netgraph-clients' vpn roles connect through this
	// listener, each with a credential the server makes for it (clientvpn.go).
	ManagedClients bool `json:"managed_clients,omitempty"`
}

type edgeDraft struct {
	Listeners []draftListener `json:"listeners"`
}

func (d edgeDraft) refersToUsers() bool {
	for _, l := range d.Listeners {
		if len(l.UsersFrom) > 0 {
			return true
		}
		if l.Access != nil {
			for _, r := range l.Access.Rules {
				if slices.ContainsFunc(r.Users, isGroupRef) {
					return true
				}
			}
		}
	}
	return false
}

func isGroupRef(u string) bool { return strings.HasPrefix(u, "group:") }

// signer returns what SetEdgeConfig calls to sign a draft: it expands users
// and groups, then signs. strict refuses references to users or groups that
// don't exist (a person typing a configuration); a re-signing after a user
// went away isn't strict, and leaves them out.
func (s *Server) signer(ctx context.Context, edge string, strict bool) func(uint64, []byte) ([]byte, error) {
	return func(version uint64, raw []byte) ([]byte, error) {
		var d edgeDraft
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, err
		}
		creds, err := s.cfg.Store.VPNCredentials(ctx)
		if err != nil {
			return nil, err
		}
		peers, err := s.cfg.Store.WGPeers(ctx, edge)
		if err != nil {
			return nil, err
		}
		// Signing runs inside the edge's write: it only reads. The CA was
		// made before (ensureVPNCA), when a listener first needed it.
		mc := managedSigning{}
		if mc.caCert, err = s.cfg.Store.VPNCACert(ctx); err != nil {
			return nil, err
		}
		if mc.creds, err = s.cfg.Store.ClientVPNCreds(ctx, edge); err != nil {
			return nil, err
		}
		if mc.caCert != "" {
			if mc.crl, err = s.signingCRL(ctx); err != nil {
				return nil, err
			}
		}
		if mc.nebulaCA, err = s.cfg.Store.NebulaCACert(ctx); err != nil {
			return nil, err
		}
		if mc.nebulaCA != "" {
			revoked, err := s.cfg.Store.VPNRevokedNow(ctx)
			if err != nil {
				return nil, err
			}
			_, mc.nebulaBlocked = splitRevoked(revoked)
		}
		b, err := expand(edge, d, creds, peers, mc, strict)
		if err != nil {
			return nil, badRequest{err}
		}
		b.Version, b.Issued = version, time.Now().UTC()
		signed, err := edgeconf.Sign(s.cfg.EdgeKey, b)
		if err != nil {
			return nil, badRequest{err}
		}
		return json.Marshal(signed)
	}
}

// managedSigning is what a bundle's managed listeners add: their clients'
// credentials, and the CA their certificates chain to.
type managedSigning struct {
	creds  []store.ClientVPNCred
	caCert string
	// crl is the CA's revocation list, for the listeners that take its
	// certificates.
	crl string
	// nebulaCA is the server's Nebula CA, and nebulaBlocked the fingerprints
	// of the Nebula certificates it took back.
	nebulaCA      string
	nebulaBlocked []string
}

// badRequest marks an error that is the request's fault.
type badRequest struct{ error }

func (e badRequest) Unwrap() error { return e.error }

// expand turns a draft into the bundle an edge gets: users_from becomes a
// users file of verifiers, and group:NAME in an access rule becomes the
// group's enabled members. A rule left naming nobody matches nothing either
// way, allow or deny, so it is dropped.
func expand(edge string, d edgeDraft, creds []store.VPNCredential, peers []store.WGPeer, mc managedSigning, strict bool) (edgeconf.Bundle, error) {
	users := map[string]store.VPNCredential{}
	groups := map[string][]string{}
	known := map[string]bool{}
	for _, c := range creds {
		users[c.Name] = c
		for _, g := range c.Groups {
			known[g] = true
			if !c.Disabled {
				groups[g] = append(groups[g], c.Name)
			}
		}
	}
	resolve := func(refs []string) ([]string, error) {
		var out []string
		for _, ref := range refs {
			if g, ok := strings.CutPrefix(ref, "group:"); ok {
				if strict && !known[g] {
					return nil, fmt.Errorf("no group %q has members", g)
				}
				out = append(out, groups[g]...)
				continue
			}
			c, ok := users[ref]
			if strict && !ok {
				return nil, fmt.Errorf("no VPN user %q", ref)
			}
			if ok && !c.Disabled {
				out = append(out, ref)
			}
		}
		return slices.Compact(slices.Sorted(slices.Values(out))), nil
	}
	b := edgeconf.Bundle{Edge: edge, Listeners: []edgeconf.Listener{}}
	for _, dl := range d.Listeners {
		l := dl.Listener
		// A WireGuard listener's controller-made peers join its peers option,
		// and an access rule may name one, meaning its key.
		peerKey := map[string]string{}
		if takesPeers(l.Protocol) {
			var mine []store.WGPeer
			for _, p := range peers {
				if p.Listener == l.Name {
					mine = append(mine, p)
					peerKey[p.Name] = p.PublicKey
				}
			}
			if len(mine) > 0 {
				opts, err := wgPeerOptions(l.Options, mine)
				if err != nil {
					return b, fmt.Errorf("listener %q: %w", l.Name, err)
				}
				l.Options = opts
			}
		}
		if len(dl.UsersFrom) > 0 {
			if !takesVerifiers(l.Protocol) {
				return b, fmt.Errorf("listener %q: %s needs each password itself, so it can't take users from the server", l.Name, l.Protocol)
			}
			if _, ok := l.Files["users-file"]; ok {
				return b, fmt.Errorf("listener %q: users_from and a users-file at once", l.Name)
			}
			names, err := resolve(dl.UsersFrom)
			if err != nil {
				return b, fmt.Errorf("listener %q: %w", l.Name, err)
			}
			var file strings.Builder
			for _, n := range names {
				fmt.Fprintf(&file, "%s:%s\n", n, users[n].Verifier)
			}
			l.Files = maps.Clone(l.Files)
			if l.Files == nil {
				l.Files = map[string]string{}
			}
			l.Files["users-file"] = file.String()
		}
		if dl.ManagedClients {
			if err := expandManaged(&l, mc); err != nil {
				return b, fmt.Errorf("listener %q: %w", l.Name, err)
			}
		}
		if l.Access != nil {
			acc := edgeconf.Access{Default: l.Access.Default}
			for _, r := range l.Access.Rules {
				var named []string
				var refs []string
				for _, u := range r.Users {
					switch {
					case isGroupRef(u):
						refs = append(refs, u)
					case peerKey[u] != "":
						named = append(named, peerKey[u])
					default:
						named = append(named, u)
					}
				}
				members, err := resolve(refs)
				if err != nil {
					return b, fmt.Errorf("listener %q: access: %w", l.Name, err)
				}
				r.Users = slices.Compact(slices.Sorted(slices.Values(append(named, members...))))
				if len(r.Users) > 0 {
					acc.Rules = append(acc.Rules, r)
				}
			}
			l.Access = &acc
		}
		b.Listeners = append(b.Listeners, l)
	}
	return b, nil
}
