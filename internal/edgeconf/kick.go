package edgeconf

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Kick asks an edge to end one VPN session: a person disconnecting someone. It
// names a session the edge reported, by the edge's own run (Boot) and number
// for it and when it opened, so it can't end another session that later takes
// that number. It changes no configuration and runs nothing: the edge ends the
// session as the protocol does, and the client may connect again if its
// credential still stands.
//
// It is signed with the controller's key, under a domain of its own so a
// kick can't pass for a bundle or a bundle for a kick, names the edge it is
// for, and expires: a kick the edge sees late is ignored.
type Kick struct {
	Edge    string    `json:"edge"`
	ID      int64     `json:"id"` // the server's, to say it was done
	Boot    string    `json:"boot"`
	Session uint64    `json:"session"`
	Opened  time.Time `json:"opened"`
	Expires time.Time `json:"expires"`
}

// kickDomain separates a kick's signature from a bundle's.
const kickDomain = "netgraph-edge-kick-v1\x00"

// KickLife is how long a kick stands.
const KickLife = 5 * time.Minute

// maxKickBytes bounds what an edge parses.
const maxKickBytes = 1024

// SignKick signs k with the controller's key.
func SignKick(key ed25519.PrivateKey, k Kick) (Signed, error) {
	if !ValidEdgeName(k.Edge) || k.Boot == "" || len(k.Boot) > 64 || k.Session == 0 || k.Expires.IsZero() {
		return Signed{}, errors.New("edgeconf: a kick needs an edge, a boot, a session and an expiry")
	}
	raw, err := json.Marshal(k)
	if err != nil {
		return Signed{}, err
	}
	return Signed{Bundle: raw, Sig: ed25519.Sign(key, append([]byte(kickDomain), raw...))}, nil
}

// ErrKickExpired is OpenKick's answer for a kick past its expiry.
var ErrKickExpired = errors.New("edgeconf: the kick has expired")

// OpenKick verifies s under the controller's key and returns the kick, which
// must be for edge and not yet expired at now.
func OpenKick(key ed25519.PublicKey, s Signed, edge string, now time.Time) (Kick, error) {
	if len(s.Bundle) > maxKickBytes {
		return Kick{}, fmt.Errorf("edgeconf: kick is %d bytes, more than %d", len(s.Bundle), maxKickBytes)
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(kickDomain), s.Bundle...), s.Sig) {
		return Kick{}, ErrSignature
	}
	var k Kick
	if err := json.Unmarshal(s.Bundle, &k); err != nil {
		return Kick{}, fmt.Errorf("edgeconf: %w", err)
	}
	if k.Edge != edge {
		return Kick{}, ErrOtherEdge
	}
	if !now.Before(k.Expires) {
		return Kick{}, ErrKickExpired
	}
	return k, nil
}
