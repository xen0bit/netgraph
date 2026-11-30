package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// EdgeKick is a person's request that an edge end one open session.
type EdgeKick struct {
	ID      int64
	Edge    string
	Session int64 // vpn_sessions.id
	Boot    string
	EdgeID  uint64 // the edge's number for the session
	Opened  time.Time
	Expires time.Time
}

// ErrSessionEnded is AddEdgeKick's answer for a session that isn't open.
var ErrSessionEnded = errors.New("the session has ended")

// AddEdgeKick records a request to end session (vpn_sessions.id), good until
// expires. The session must be open.
func (s *Store) AddEdgeKick(ctx context.Context, session int64, expires time.Time) (EdgeKick, error) {
	k := EdgeKick{Session: session, Expires: expires}
	var start int64
	var end sql.NullInt64
	err := s.r.QueryRowContext(ctx, `SELECT se.name, v.boot, v.session, v.t_start, v.t_end
		FROM vpn_sessions v JOIN sensors se ON se.id = v.sensor_id WHERE v.id = ?`, session).Scan(&k.Edge, &k.Boot, &k.EdgeID, &start, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return k, fmt.Errorf("%w: no session %d", ErrNotFound, session)
	} else if err != nil {
		return k, err
	}
	if end.Valid {
		return k, ErrSessionEnded
	}
	k.Opened = time.UnixMilli(start).UTC()
	err = s.w.QueryRowContext(ctx, `INSERT INTO edge_kicks (edge, session, boot, edge_id, opened, created, expires)
		VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		k.Edge, session, k.Boot, k.EdgeID, start, ms(s.cfg.Now()), ms(expires)).Scan(&k.ID)
	return k, err
}

// EdgeKicks lists an edge's requests that haven't expired at now, and forgets
// the ones that have.
func (s *Store) EdgeKicks(ctx context.Context, edge string, now time.Time) ([]EdgeKick, error) {
	if _, err := s.w.ExecContext(ctx, `DELETE FROM edge_kicks WHERE expires <= ?`, ms(now)); err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, session, boot, edge_id, opened, expires FROM edge_kicks
		WHERE edge = ? AND expires > ? ORDER BY id`, edge, ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EdgeKick
	for rows.Next() {
		k := EdgeKick{Edge: edge}
		var opened, expires int64
		if err := rows.Scan(&k.ID, &k.Session, &k.Boot, &k.EdgeID, &opened, &expires); err != nil {
			return nil, err
		}
		k.Opened, k.Expires = time.UnixMilli(opened).UTC(), time.UnixMilli(expires).UTC()
		out = append(out, k)
	}
	return out, rows.Err()
}

// DoneEdgeKick forgets a request the edge answered. Only the edge it was for
// can answer it.
func (s *Store) DoneEdgeKick(ctx context.Context, edge string, id int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM edge_kicks WHERE id = ? AND edge = ?`, id, edge)
	return err
}
