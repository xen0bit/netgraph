package edgeconf

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// A kick opens only under the controller's key, for its edge, before it
// expires; a bundle's signature can't pass for a kick's, nor a kick's for a
// bundle's.
func TestKicks(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	k := Kick{Edge: "branch", ID: 3, Boot: "b1", Session: 7, Opened: now.Add(-time.Hour), Expires: now.Add(KickLife)}
	s, err := SignKick(priv, k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenKick(pub, s, "branch", now)
	if err != nil || got.Session != 7 || got.Boot != "b1" || !got.Opened.Equal(k.Opened) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := OpenKick(other, s, "branch", now); !errors.Is(err, ErrSignature) {
		t.Errorf("another key: %v", err)
	}
	if _, err := OpenKick(pub, s, "other", now); !errors.Is(err, ErrOtherEdge) {
		t.Errorf("another edge: %v", err)
	}
	if _, err := OpenKick(pub, s, "branch", now.Add(KickLife)); !errors.Is(err, ErrKickExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := Open(pub, s, "branch"); !errors.Is(err, ErrSignature) {
		t.Errorf("a kick opened as a bundle: %v", err)
	}
	b, err := Sign(priv, Bundle{Edge: "branch", Version: 1, Listeners: []Listener{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKick(pub, b, "branch", now); !errors.Is(err, ErrSignature) {
		t.Errorf("a bundle opened as a kick: %v", err)
	}
	if _, err := SignKick(priv, Kick{Edge: "branch"}); err == nil {
		t.Error("an empty kick signed")
	}
}
