package api

import (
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

func (s *Server) addWGPeer(w http.ResponseWriter, r *http.Request) {
	edge, ok := s.edgeName(w, r)
	if !ok || s.noEdgeKey(w) {
		return
	}
	var body struct {
		Listener string   `json:"listener"`
		Name     string   `json:"name"`
		Endpoint string   `json:"endpoint"` // where the peer reaches the edge
		Routes   []string `json:"routes"`   // what the peer sends through the tunnel; default the tunnel's subnet
		DNS      []string `json:"dns"`
	}
	if !jsonBody(w, r, 8192, &body) {
		return
	}
	if !wgPeerRE.MatchString(body.Name) || !endpointRE.MatchString(body.Endpoint) {
		httpError(w, http.StatusBadRequest, errors.New("a peer needs a name (letters, digits, . _ @ + -) and the endpoint it reaches the edge at (host or host:port)"))
		return
	}
	raw, err := s.cfg.Store.EdgeDraft(r.Context(), edge)
	if errors.Is(err, store.ErrNoEdge) || raw == nil {
		httpError(w, http.StatusNotFound, fmt.Errorf("edge %q has no configuration with that listener", edge))
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	var d edgeDraft
	if err := json.Unmarshal(raw, &d); err != nil {
		s.fail(w, err)
		return
	}
	var l *draftListener
	for i := range d.Listeners {
		if d.Listeners[i].Name == body.Listener {
			l = &d.Listeners[i]
		}
	}
	if l == nil || l.Protocol != "wireguard" {
		httpError(w, http.StatusBadRequest, fmt.Errorf("edge %q has no WireGuard listener %q", edge, body.Listener))
		return
	}
	serverPub, err := wgPublic(l.Options["private-key"])
	if err != nil {
		httpError(w, http.StatusBadRequest, fmt.Errorf("listener %q: private-key: %w", l.Name, err))
		return
	}
	subnet, err := netip.ParsePrefix(l.Options["address"])
	if err != nil || !subnet.Addr().Is4() {
		httpError(w, http.StatusBadRequest, fmt.Errorf("listener %q needs an IPv4 address option to give peers addresses from", l.Name))
		return
	}
	existing, err := s.cfg.Store.WGPeers(r.Context(), edge)
	if err != nil {
		s.fail(w, err)
		return
	}
	addr, err := nextPeerAddr(subnet, *l, existing)
	if err != nil {
		httpError(w, http.StatusConflict, err)
		return
	}
	routes := body.Routes
	if len(routes) == 0 {
		routes = []string{subnet.Masked().String()}
	}
	for _, rt := range append(append([]string{}, routes...), body.DNS...) {
		if _, err := netip.ParsePrefix(rt); err != nil {
			if _, err := netip.ParseAddr(rt); err != nil {
				httpError(w, http.StatusBadRequest, fmt.Errorf("%q is neither a prefix nor an address", rt))
				return
			}
		}
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		s.fail(w, err)
		return
	}
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		s.fail(w, err)
		return
	}
	peer := store.WGPeer{Edge: edge, Listener: l.Name, Name: body.Name, PublicKey: wgKey(priv.PublicKey().Bytes()), PSK: wgKey(psk), Address: netip.PrefixFrom(addr, 32).String()}
	if peer.ID, err = s.cfg.Store.AddWGPeer(r.Context(), peer); errors.Is(err, store.ErrWGPeerTaken) {
		httpError(w, http.StatusConflict, err)
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	v, err := s.cfg.Store.SetEdgeConfig(r.Context(), edge, nil, s.signer(r.Context(), edge, false))
	if err != nil {
		_ = s.cfg.Store.DeleteWGPeer(r.Context(), edge, peer.ID)
		s.fail(w, err)
		return
	}
	endpoint := body.Endpoint
	if !strings.Contains(strings.TrimPrefix(endpoint, "["), ":") || strings.HasSuffix(endpoint, "]") {
		port := l.Options["listen-port"]
		if port == "" {
			port = "51820"
		}
		endpoint += ":" + port
	}
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "# %s on %s/%s, made by netgraph. The private key is shown once.\n", peer.Name, edge, l.Name)
	fmt.Fprintf(&cfg, "[Interface]\nPrivateKey = %s\nAddress = %s\n", wgKey(priv.Bytes()), peer.Address)
	if len(body.DNS) > 0 {
		fmt.Fprintf(&cfg, "DNS = %s\n", strings.Join(body.DNS, ", "))
	}
	fmt.Fprintf(&cfg, "\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		serverPub, peer.PSK, endpoint, strings.Join(routes, ", "))
	writeJSON(w, map[string]any{"peer": peer, "version": v, "config": cfg.String()})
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
