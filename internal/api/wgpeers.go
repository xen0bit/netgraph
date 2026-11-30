package api

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/xen0bit/netgraph/internal/store"
)

// WireGuard peers the controller makes: an admin names a person's device on a
// WireGuard listener, and the server generates its keys, gives it the next
// free tunnel address, signs it into the edge's configuration, and answers
// with the client config, once. The server keeps the public key, the address
// and the preshared key (the edge needs it too), never the private key. A
// session from the peer is named after it, and an access rule on its listener
// may name it.

var (
	wgPeerRE   = vpnUserRE
	endpointRE = regexp.MustCompile(`^[A-Za-z0-9.\-]{1,253}(:[0-9]{1,5})?$|^\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$`)
)

func (s *Server) registerWGPeerRoutes() {
	s.mux.Handle("GET /api/v1/edges/{id}/peers", s.require(RoleViewer, s.listWGPeers))
	s.mux.Handle("POST /api/v1/edges/{id}/peers", s.require(RoleAdmin, s.addWGPeer))
	s.mux.Handle("DELETE /api/v1/edges/{id}/peers/{peer}", s.require(RoleAdmin, s.deleteWGPeer))
}

func (s *Server) listWGPeers(w http.ResponseWriter, r *http.Request) {
	name, ok := s.edgeName(w, r)
	if !ok {
		return
	}
	peers, err := s.cfg.Store.WGPeers(r.Context(), name)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, peers)
}

// takesPeers is whether a protocol's listener takes peers the server makes:
// WireGuard's, and AmneziaWG's, which is WireGuard with its packets disguised.
func takesPeers(protocol string) bool { return protocol == "wireguard" || protocol == "amneziawg" }

// awgObfuscation are an AmneziaWG listener's options its clients must match.
var awgObfuscation = []string{"type-init", "type-resp", "type-cookie", "type-trans", "pad-init", "pad-resp", "pad-cookie", "pad-trans"}

func wgKey(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// wgPublic is the public key of a base64 WireGuard private key.
func wgPublic(private string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(private))
	if err != nil || len(raw) != 32 {
		return "", errors.New("not a WireGuard private key")
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return wgKey(k.PublicKey().Bytes()), nil
}

// wgPeerReq is a peer to make on an edge's WireGuard listener.
type wgPeerReq struct {
	Listener string   `json:"listener"`
	Name     string   `json:"name"`
	Endpoint string   `json:"endpoint"` // where the peer reaches the edge
	Routes   []string `json:"routes"`   // what the peer sends through the tunnel; default the tunnel's subnet
	DNS      []string `json:"dns"`
}

// madePeer is a peer the server made, and what its client config needs.
type madePeer struct {
	peer      store.WGPeer
	version   uint64
	serverPub string
	endpoint  string
	routes    []string
	private   string // "" when the peer brought its own key
}

// peerErr is a peer that can't be made, and the status that says why.
type peerErr struct {
	code int
	err  error
}

func (e *peerErr) Error() string { return e.err.Error() }

// makeWGPeer makes a peer on edge's listener, signs it into the edge's
// configuration, and returns what its client config needs. With public, the
// peer's own key (a netgraph-client's), the server makes no private key.
func (s *Server) makeWGPeer(ctx context.Context, edge string, body wgPeerReq, public string) (*madePeer, error) {
	bad := func(code int, format string, a ...any) error { return &peerErr{code, fmt.Errorf(format, a...)} }
	if !wgPeerRE.MatchString(body.Name) || !endpointRE.MatchString(body.Endpoint) {
		return nil, bad(http.StatusBadRequest, "a peer needs a name (letters, digits, . _ @ + -) and the endpoint it reaches the edge at (host or host:port)")
	}
	raw, err := s.cfg.Store.EdgeDraft(ctx, edge)
	if errors.Is(err, store.ErrNoEdge) || raw == nil {
		return nil, bad(http.StatusNotFound, "edge %q has no configuration with that listener", edge)
	} else if err != nil {
		return nil, err
	}
	var d edgeDraft
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	var l *draftListener
	for i := range d.Listeners {
		if d.Listeners[i].Name == body.Listener {
			l = &d.Listeners[i]
		}
	}
	if l == nil || !takesPeers(l.Protocol) {
		return nil, bad(http.StatusBadRequest, "edge %q has no WireGuard listener %q", edge, body.Listener)
	}
	if l.Protocol == "amneziawg" && public == "" {
		// A person's device would need the disguise in its config too, which
		// a wg-quick config can't say: AmneziaWG peers are netgraph-clients'.
		return nil, bad(http.StatusBadRequest, "listener %q is AmneziaWG: connect a netgraph-client to it under Fleet instead", body.Listener)
	}
	serverPub, err := wgPublic(l.Options["private-key"])
	if err != nil {
		return nil, bad(http.StatusBadRequest, "listener %q: private-key: %w", l.Name, err)
	}
	subnet, err := netip.ParsePrefix(l.Options["address"])
	if err != nil || !subnet.Addr().Is4() {
		return nil, bad(http.StatusBadRequest, "listener %q needs an IPv4 address option to give peers addresses from", l.Name)
	}
	existing, err := s.cfg.Store.WGPeers(ctx, edge)
	if err != nil {
		return nil, err
	}
	addr, err := nextPeerAddr(subnet, *l, existing)
	if err != nil {
		return nil, &peerErr{http.StatusConflict, err}
	}
	routes := body.Routes
	if len(routes) == 0 {
		routes = []string{subnet.Masked().String()}
	}
	for _, rt := range append(append([]string{}, routes...), body.DNS...) {
		if _, err := netip.ParsePrefix(rt); err != nil {
			if _, err := netip.ParseAddr(rt); err != nil {
				return nil, bad(http.StatusBadRequest, "%q is neither a prefix nor an address", rt)
			}
		}
	}
	out := &madePeer{serverPub: serverPub, routes: routes}
	if public == "" {
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		public, out.private = wgKey(priv.PublicKey().Bytes()), wgKey(priv.Bytes())
	} else if raw, err := base64.StdEncoding.DecodeString(public); err != nil || len(raw) != 32 {
		return nil, bad(http.StatusBadRequest, "not a WireGuard public key")
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return nil, err
	}
	out.peer = store.WGPeer{Edge: edge, Listener: l.Name, Name: body.Name, PublicKey: public, PSK: wgKey(psk), Address: netip.PrefixFrom(addr, 32).String()}
	if out.peer.ID, err = s.cfg.Store.AddWGPeer(ctx, out.peer); errors.Is(err, store.ErrWGPeerTaken) {
		return nil, &peerErr{http.StatusConflict, err}
	} else if err != nil {
		return nil, err
	}
	if out.version, err = s.cfg.Store.SetEdgeConfig(ctx, edge, nil, s.signer(ctx, edge, false)); err != nil {
		_ = s.cfg.Store.DeleteWGPeer(ctx, edge, out.peer.ID)
		return nil, err
	}
	out.endpoint = body.Endpoint
	if !strings.Contains(strings.TrimPrefix(out.endpoint, "["), ":") || strings.HasSuffix(out.endpoint, "]") {
		port := l.Options["listen-port"]
		if port == "" {
			port = "51820"
		}
		out.endpoint += ":" + port
	}
	return out, nil
}

// failPeer answers a makeWGPeer error.
func (s *Server) failPeer(w http.ResponseWriter, err error) {
	var pe *peerErr
	if errors.As(err, &pe) {
		httpError(w, pe.code, pe.err)
		return
	}
	s.fail(w, err)
}

func (s *Server) addWGPeer(w http.ResponseWriter, r *http.Request) {
	edge, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	var body wgPeerReq
	if !jsonBody(w, r, 8192, &body) {
		return
	}
	m, err := s.makeWGPeer(r.Context(), edge, body, "")
	if err != nil {
		s.failPeer(w, err)
		return
	}
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "# %s on %s/%s, made by netgraph. The private key is shown once.\n", m.peer.Name, edge, m.peer.Listener)
	fmt.Fprintf(&cfg, "[Interface]\nPrivateKey = %s\nAddress = %s\n", m.private, m.peer.Address)
	if len(body.DNS) > 0 {
		fmt.Fprintf(&cfg, "DNS = %s\n", strings.Join(body.DNS, ", "))
	}
	fmt.Fprintf(&cfg, "\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		m.serverPub, m.peer.PSK, m.endpoint, strings.Join(m.routes, ", "))
	writeJSON(w, map[string]any{"peer": m.peer, "version": m.version, "config": cfg.String()})
}

func (s *Server) deleteWGPeer(w http.ResponseWriter, r *http.Request) {
	edge, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("peer"), 10, 64)
	if err != nil {
		httpError(w, http.StatusBadRequest, errors.New("a peer is named by its id"))
		return
	}
	if err := s.cfg.Store.DeleteWGPeer(r.Context(), edge, id); errors.Is(err, store.ErrNoEdge) {
		httpError(w, http.StatusNotFound, errors.New("no such peer on that edge"))
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.cfg.Store.SetEdgeConfig(r.Context(), edge, nil, s.signer(r.Context(), edge, false))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, map[string]uint64{"version": v})
}

// nextPeerAddr is the first host in the listener's subnet that isn't the
// server's, a peer's, or one the listener's own peer options name.
func nextPeerAddr(subnet netip.Prefix, l draftListener, existing []store.WGPeer) (netip.Addr, error) {
	used := map[netip.Addr]bool{subnet.Addr(): true}
	mark := func(s string) {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			used[p.Addr()] = true
		} else if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			used[a] = true
		}
	}
	for _, p := range existing {
		if p.Listener == l.Name {
			mark(p.Address)
		}
	}
	for s := range strings.SplitSeq(l.Options["peer-allowed-ips"], ",") {
		mark(s)
	}
	var static []struct {
		AllowedIPs []string `json:"allowed-ips"`
	}
	if json.Unmarshal([]byte(l.Options["peers"]), &static) == nil {
		for _, p := range static {
			for _, a := range p.AllowedIPs {
				mark(a)
			}
		}
	}
	net := subnet.Masked()
	last := net.Addr()
	for a := net.Addr(); net.Contains(a); a = a.Next() {
		last = a
	}
	for a := net.Addr().Next(); net.Contains(a) && a != last; a = a.Next() {
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no free address left in %s", net)
}

// wgPeerOptions merges a WireGuard listener's controller-made peers into its
// peers option, after any it was written with.
func wgPeerOptions(opts map[string]string, peers []store.WGPeer) (map[string]string, error) {
	type serverPeer struct {
		PublicKey    string   `json:"public-key"`
		PresharedKey string   `json:"preshared-key,omitempty"`
		AllowedIPs   []string `json:"allowed-ips"`
	}
	var all []serverPeer
	if v := opts["peers"]; v != "" {
		if err := json.Unmarshal([]byte(v), &all); err != nil {
			return nil, fmt.Errorf("peers option: %w", err)
		}
	}
	for _, p := range peers {
		all = append(all, serverPeer{PublicKey: p.PublicKey, PresharedKey: p.PSK, AllowedIPs: []string{p.Address}})
	}
	b, err := json.Marshal(all)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range opts {
		out[k] = v
	}
	out["peers"] = string(b)
	return out, nil
}
