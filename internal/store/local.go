package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrLocalClient refuses what can't be done to the server's own machine:
// enrolling it, or forgetting it. Its roles are turned off instead.
var ErrLocalClient = fmt.Errorf("%w: this is the server's own machine: turn its roles off instead", ErrInvalid)

// EnsureLocalClient makes, or takes up again, the client row for the server's
// own machine, with the hash of the credential minted for this run: the one
// the old run held stops working. It refuses a name a machine was enrolled
// under, and drops a local row left under another name.
func (s *Store) EnsureLocalClient(ctx context.Context, name string, secretHash []byte) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var local int
		err := tx.QueryRowContext(ctx, `SELECT local FROM clients WHERE name = ?`, name).Scan(&local)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case local == 0:
			return fmt.Errorf("%w: a machine named %q is enrolled already: give the server another -local-name", ErrInvalid, name)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM clients WHERE local = 1 AND name != ?`, name); err != nil {
			return err
		}
		now := time.Now().UnixMilli()
		_, err = tx.ExecContext(ctx, `INSERT INTO clients (name, created, local, secret_hash, enrolled) VALUES (?, ?, 1, ?, ?)
			ON CONFLICT (name) DO UPDATE SET secret_hash = excluded.secret_hash, enroll_hash = NULL, enroll_expires = NULL`,
			name, now, secretHash, now)
		return err
	})
}

// isLocalClient reports whether name is the server's own machine.
func (s *Store) isLocalClient(ctx context.Context, name string) (bool, error) {
	var local int
	err := s.r.QueryRowContext(ctx, `SELECT local FROM clients WHERE name = ?`, name).Scan(&local)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return local == 1, err
}

// ServerSetting reads the setting under key into v, and says whether there
// was one.
func (s *Store) ServerSetting(ctx context.Context, key string, v any) (bool, error) {
	var raw string
	err := s.r.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), v)
}

// SetServerSetting stores v under key.
func (s *Store) SetServerSetting(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > 64<<10 {
		return fmt.Errorf("%w: setting %q is too large", ErrInvalid, key)
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO server_settings (key, value, updated) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated = excluded.updated`, key, string(b), time.Now().UnixMilli())
	return err
}
