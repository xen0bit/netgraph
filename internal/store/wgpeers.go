package store

import (
	"context"
	"errors"
	"strings"
	"time"
)

// WGPeer is a WireGuard peer the controller made for a listener. PSK is the
// preshared key, which the edge needs as much as the peer does; it isn't
// served to anyone but the edge it's signed for.
type WGPeer struct {
	ID        int64     `json:"id"`
	Edge      string    `json:"edge"`
	Listener  string    `json:"listener"`
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"`
	PSK       string    `json:"-"`
	Address   string    `json:"address"`
	Created   time.Time `json:"created"`
}

// ErrWGPeerTaken is returned for a name, address or key a listener's peer has.
var ErrWGPeerTaken = errors.New("store: that peer name, address or key is taken on this listener")

// AddWGPeer records a new peer.
func (s *Store) AddWGPeer(ctx context.Context, p WGPeer) (int64, error) {
	res, err := s.w.ExecContext(ctx, `INSERT INTO wg_peers (edge, listener, name, public_key, psk, address, created) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.Edge, p.Listener, p.Name, p.PublicKey, p.PSK, p.Address, time.Now().UnixMilli())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, ErrWGPeerTaken
		}
		return 0, err
	}
	return res.LastInsertId()
}

// WGPeers lists an edge's peers, every listener's, by listener and name.
func (s *Store) WGPeers(ctx context.Context, edge string) ([]WGPeer, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, edge, listener, name, public_key, psk, address, created FROM wg_peers
		WHERE edge = ? ORDER BY listener, name`, edge)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WGPeer{}
	for rows.Next() {
		var p WGPeer
		var c int64
		if err := rows.Scan(&p.ID, &p.Edge, &p.Listener, &p.Name, &p.PublicKey, &p.PSK, &p.Address, &c); err != nil {
			return nil, err
		}
		p.Created = time.UnixMilli(c).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteWGPeer removes one of an edge's peers.
func (s *Store) DeleteWGPeer(ctx context.Context, edge string, id int64) error {
	res, err := s.w.ExecContext(ctx, `DELETE FROM wg_peers WHERE edge = ? AND id = ?`, edge, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNoEdge
	}
	return nil
}
