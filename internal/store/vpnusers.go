package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// VPNUser is a person who may log in to an edge's listeners, as anyone may
// see them: never their verifier.
type VPNUser struct {
	Name     string    `json:"name"`
	Groups   []string  `json:"groups"`
	Disabled bool      `json:"disabled"`
	Created  time.Time `json:"created"`
	Updated  time.Time `json:"updated"`
}

// VPNCredential is a user as the controller signs them into a listener.
type VPNCredential struct {
	Name     string
	Verifier string
	Groups   []string
	Disabled bool
}

// ErrNoVPNUser is returned for a user that doesn't exist.
var ErrNoVPNUser = errors.New("store: no such VPN user")

// PutVPNUser creates or changes a user. A nil verifier keeps the one they
// have, and is an error for a user who has none yet.
func (s *Store) PutVPNUser(ctx context.Context, name string, verifier *string, groups []string, disabled bool) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit, a no-op
	now := time.Now().UnixMilli()
	if verifier != nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO vpn_users (name, verifier, disabled, created, updated) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET verifier = excluded.verifier, disabled = excluded.disabled, updated = excluded.updated`,
			name, *verifier, disabled, now, now)
	} else {
		var res sql.Result
		res, err = tx.ExecContext(ctx, `UPDATE vpn_users SET disabled = ?, updated = ? WHERE name = ?`, disabled, now, name)
		if err == nil {
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrNoVPNUser
			}
		}
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_user_groups WHERE user = ?`, name); err != nil {
		return err
	}
	for _, g := range slices.Compact(slices.Sorted(slices.Values(groups))) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO vpn_user_groups (user, grp) VALUES (?, ?)`, name, g); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteVPNUser removes a user and their group memberships.
func (s *Store) DeleteVPNUser(ctx context.Context, name string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit, a no-op
	res, err := tx.ExecContext(ctx, `DELETE FROM vpn_users WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNoVPNUser
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_user_groups WHERE user = ?`, name); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) userGroups(ctx context.Context) (map[string][]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT user, grp FROM vpn_user_groups ORDER BY user, grp`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var u, g string
		if err := rows.Scan(&u, &g); err != nil {
			return nil, err
		}
		out[u] = append(out[u], g)
	}
	return out, rows.Err()
}

// VPNUsers lists every user, without verifiers.
func (s *Store) VPNUsers(ctx context.Context) ([]VPNUser, error) {
	groups, err := s.userGroups(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT name, disabled, created, updated FROM vpn_users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VPNUser{}
	for rows.Next() {
		var u VPNUser
		var c, up int64
		if err := rows.Scan(&u.Name, &u.Disabled, &c, &up); err != nil {
			return nil, err
		}
		u.Created, u.Updated = time.UnixMilli(c).UTC(), time.UnixMilli(up).UTC()
		u.Groups = groups[u.Name]
		if u.Groups == nil {
			u.Groups = []string{}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// VPNCredentials is every user with their verifier, for signing them into
// listeners. Nothing serves it.
func (s *Store) VPNCredentials(ctx context.Context) ([]VPNCredential, error) {
	groups, err := s.userGroups(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT name, verifier, disabled FROM vpn_users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VPNCredential
	for rows.Next() {
		var c VPNCredential
		if err := rows.Scan(&c.Name, &c.Verifier, &c.Disabled); err != nil {
			return nil, err
		}
		c.Groups = groups[c.Name]
		out = append(out, c)
	}
	return out, rows.Err()
}
