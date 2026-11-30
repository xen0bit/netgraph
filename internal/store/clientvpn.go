package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ClientVPNCred is what a client's vpn role authenticates with on a listener
// that takes managed clients. Secret is held only for a protocol that needs
// it; Verifier otherwise. Neither is ever served to a person.
type ClientVPNCred struct {
	Client    string
	Edge      string
	Listener  string
	Protocol  string
	Secret    string
	Verifier  string
	SecretSum string
	Cert      string
	KeySum    string
	NotAfter  time.Time
}

// PutClientVPNCred records a client's credential, replacing what it had.
func (s *Store) PutClientVPNCred(ctx context.Context, c ClientVPNCred) error {
	var na int64
	if !c.NotAfter.IsZero() {
		na = c.NotAfter.UnixMilli()
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO client_vpn_creds (client, edge, listener, protocol, secret, verifier, secret_sum, cert, key_sum, not_after, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (client) DO UPDATE SET edge = excluded.edge, listener = excluded.listener, protocol = excluded.protocol,
		secret = excluded.secret, verifier = excluded.verifier, secret_sum = excluded.secret_sum, cert = excluded.cert,
		key_sum = excluded.key_sum, not_after = excluded.not_after, updated = excluded.updated`,
		c.Client, c.Edge, c.Listener, c.Protocol, c.Secret, c.Verifier, c.SecretSum, c.Cert, c.KeySum, na, time.Now().UnixMilli())
	return err
}

// DeleteClientVPNCred forgets a client's credential.
func (s *Store) DeleteClientVPNCred(ctx context.Context, client string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM client_vpn_creds WHERE client = ?`, client)
	return err
}

// ClientVPNCredFor is a client's credential, or ErrNotFound.
func (s *Store) ClientVPNCredFor(ctx context.Context, client string) (ClientVPNCred, error) {
	all, err := s.clientVPNCreds(ctx, `WHERE client = ?`, client)
	if err != nil {
		return ClientVPNCred{}, err
	}
	if len(all) == 0 {
		return ClientVPNCred{}, ErrNotFound
	}
	return all[0], nil
}

// ClientVPNCreds lists the credentials of an edge's managed clients, every
// listener's, by client.
func (s *Store) ClientVPNCreds(ctx context.Context, edge string) ([]ClientVPNCred, error) {
	return s.clientVPNCreds(ctx, `WHERE edge = ?`, edge)
}

func (s *Store) clientVPNCreds(ctx context.Context, where string, args ...any) ([]ClientVPNCred, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT client, edge, listener, protocol, secret, verifier, secret_sum, cert, key_sum, not_after
		FROM client_vpn_creds `+where+` ORDER BY client`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientVPNCred
	for rows.Next() {
		var c ClientVPNCred
		var na int64
		if err := rows.Scan(&c.Client, &c.Edge, &c.Listener, &c.Protocol, &c.Secret, &c.Verifier, &c.SecretSum, &c.Cert, &c.KeySum, &na); err != nil {
			return nil, err
		}
		if na > 0 {
			c.NotAfter = time.UnixMilli(na).UTC()
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// VPNCA is the server's VPN certificate authority, made by mk and kept the
// first time one is asked for.
func (s *Store) VPNCA(ctx context.Context, mk func() (cert, key string, err error)) (string, string, error) {
	var cert, key string
	err := s.r.QueryRowContext(ctx, `SELECT cert, key FROM vpn_ca WHERE id = 1`).Scan(&cert, &key)
	if err == nil {
		return cert, key, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	if cert, key, err = mk(); err != nil {
		return "", "", err
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO vpn_ca (id, cert, key, created) VALUES (1, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
		cert, key, time.Now().UnixMilli()); err != nil {
		return "", "", err
	}
	// Another request may have made one first: the kept one is the one.
	err = s.r.QueryRowContext(ctx, `SELECT cert, key FROM vpn_ca WHERE id = 1`).Scan(&cert, &key)
	return cert, key, err
}

// VPNCACert is the CA's certificate, "" when none was made yet.
func (s *Store) VPNCACert(ctx context.Context) (string, error) {
	var cert string
	err := s.r.QueryRowContext(ctx, `SELECT cert FROM vpn_ca WHERE id = 1`).Scan(&cert)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return cert, err
}
