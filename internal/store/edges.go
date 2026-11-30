package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Edge is an enrolled (or enrolling) edge as a person sees it: never its
// secrets or its configuration.
type Edge struct {
	Name             string     `json:"name"`
	Created          time.Time  `json:"created"`
	Enrolled         *time.Time `json:"enrolled,omitempty"`
	AwaitingEnroll   bool       `json:"awaiting_enrollment"`
	Version          uint64     `json:"version"`
	Updated          *time.Time `json:"updated,omitempty"`
	ConfirmedVersion uint64     `json:"confirmed_version"`
	ConfirmedAt      *time.Time `json:"confirmed_at,omitempty"`
	Report           string     `json:"report,omitempty"`
}

// ErrNoEdge is returned for an edge that doesn't exist, or a credential that
// doesn't match it: the caller can't tell which.
var ErrNoEdge = errors.New("store: no such edge, or the wrong credential")

func msTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64).UTC()
	return &t
}

// IssueEdgeEnrollment creates the edge, or re-issues its enrollment: the edge
// may now enroll once with the token whose hash this is. Re-issuing revokes
// the credential the edge already had, so a lost or stolen edge is cut off by
// enrolling its replacement.
//
// The token is good for EnrollTTL.
func (s *Store) IssueEdgeEnrollment(ctx context.Context, name string, tokenHash []byte) error {
	now := time.Now()
	_, err := s.w.ExecContext(ctx, `INSERT INTO edges (name, created, enroll_hash, enroll_expires) VALUES (?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET enroll_hash = excluded.enroll_hash, enroll_expires = excluded.enroll_expires, secret_hash = NULL, enrolled = NULL`,
		name, now.UnixMilli(), tokenHash, now.Add(EnrollTTL).UnixMilli())
	return err
}

// EnrollTTL is how long an enrollment token can be spent.
const EnrollTTL = 24 * time.Hour

// EnrollEdge spends the enrollment token whose hash is tokenHash and records
// the hash of the credential the edge will use from now on.
func (s *Store) EnrollEdge(ctx context.Context, name string, tokenHash, secretHash []byte) error {
	res, err := s.w.ExecContext(ctx, `UPDATE edges SET secret_hash = ?, enroll_hash = NULL, enrolled = ?
		WHERE name = ? AND enroll_hash IS NOT NULL AND enroll_hash = ? AND (enroll_expires IS NULL OR enroll_expires > ?)`,
		secretHash, time.Now().UnixMilli(), name, tokenHash, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNoEdge
	}
	return nil
}

// EdgeAuthorized reports whether secretHash is the edge's credential.
func (s *Store) EdgeAuthorized(ctx context.Context, name string, secretHash []byte) error {
	var one int
	// An edge netgraph-client runs proves itself with the client's credential.
	err := s.r.QueryRowContext(ctx, `SELECT 1 FROM edges WHERE name = ? AND secret_hash IS NOT NULL AND secret_hash = ?
		UNION ALL SELECT 1 FROM clients WHERE name = ? AND secret_hash IS NOT NULL AND secret_hash = ? AND EXISTS (SELECT 1 FROM json_each(roles) WHERE value = 'edge')
		LIMIT 1`, name, secretHash, name, secretHash).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoEdge
	}
	return err
}

// SetEdgeConfig stores the edge's next configuration: draft, what a person
// wrote, and the signed bundle sign makes from it for the next version. Both
// happen in one transaction, so versions only go up and each is signed once.
// A nil draft keeps the one stored: a re-signing after users changed.
func (s *Store) SetEdgeConfig(ctx context.Context, name string, draft []byte, sign func(version uint64, draft []byte) ([]byte, error)) (uint64, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit, a no-op
	var v uint64
	var stored []byte
	if err := tx.QueryRowContext(ctx, `SELECT version, draft FROM edges WHERE name = ?`, name).Scan(&v, &stored); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNoEdge
		}
		return 0, err
	}
	if draft == nil {
		draft = stored
	}
	signed, err := sign(v+1, draft)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE edges SET version = ?, config = ?, draft = ?, updated = ? WHERE name = ?`,
		v+1, signed, draft, time.Now().UnixMilli(), name); err != nil {
		return 0, err
	}
	return v + 1, tx.Commit()
}

// EdgeConfig returns the signed configuration the edge should run and its
// version, or a nil config if none was set.
func (s *Store) EdgeConfig(ctx context.Context, name string) ([]byte, uint64, error) {
	var cfg []byte
	var v uint64
	err := s.r.QueryRowContext(ctx, `SELECT config, version FROM edges WHERE name = ?`, name).Scan(&cfg, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNoEdge
	}
	return cfg, v, err
}

// EdgeDraft returns what a person last wrote for the edge, or nil.
func (s *Store) EdgeDraft(ctx context.Context, name string) ([]byte, error) {
	var d []byte
	err := s.r.QueryRowContext(ctx, `SELECT draft FROM edges WHERE name = ?`, name).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoEdge
	}
	return d, err
}

// EdgesWithDrafts names the edges that have a draft to re-sign.
func (s *Store) EdgesWithDrafts(ctx context.Context) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT name FROM edges WHERE draft IS NOT NULL ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ConfirmEdge records that the edge runs version, and what it said about it.
// A confirmation for a version the controller never issued is refused.
func (s *Store) ConfirmEdge(ctx context.Context, name string, version uint64, report string) error {
	res, err := s.w.ExecContext(ctx, `UPDATE edges SET confirmed_version = ?, confirmed_at = ?, report = ?
		WHERE name = ? AND ? <= version`, version, time.Now().UnixMilli(), report, name, version)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("store: edge %q has no version %d", name, version)
	}
	return nil
}

// Edges lists every edge.
func (s *Store) Edges(ctx context.Context) ([]Edge, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT name, created, enrolled, enroll_hash IS NOT NULL, version, updated,
		confirmed_version, confirmed_at, report FROM edges ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Edge{}
	for rows.Next() {
		var e Edge
		var created int64
		var enrolled, updated, confirmed sql.NullInt64
		if err := rows.Scan(&e.Name, &created, &enrolled, &e.AwaitingEnroll, &e.Version, &updated, &e.ConfirmedVersion, &confirmed, &e.Report); err != nil {
			return nil, err
		}
		e.Created = time.UnixMilli(created).UTC()
		e.Enrolled, e.Updated, e.ConfirmedAt = msTime(enrolled), msTime(updated), msTime(confirmed)
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteEdge removes an edge, its credential and its configuration.
//
// It reports to ingest as a sensor of the same name, so that row is forgotten
// too: an edge that keeps running and reporting puts it back.
func (s *Store) DeleteEdge(ctx context.Context, name string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM edges WHERE name = ?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNoEdge
		}
		_, err = tx.ExecContext(ctx, `UPDATE sensors SET forgotten = ? WHERE name = ? AND forgotten = 0`, ms(s.cfg.Now()), name)
		return err
	})
}
