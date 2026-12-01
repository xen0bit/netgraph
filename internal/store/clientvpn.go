package store

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"

	"github.com/xen0bit/netgraph/internal/nebulacert"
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
	// Address is a Nebula client's overlay address, as its certificate names it.
	Address string
}

// PutClientVPNCred records a client's credential, replacing what it had. A
// certificate for another key, or for another listener, is revoked: a
// renewal for the same key isn't, as the machine still holds that key.
func (s *Store) PutClientVPNCred(ctx context.Context, c ClientVPNCred) error {
	var na int64
	if !c.NotAfter.IsZero() {
		na = c.NotAfter.UnixMilli()
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := revokeVPNCertTx(ctx, tx, c.Client, c.Edge+"\x00"+c.Listener+"\x00"+c.KeySum); err != nil {
			return err
		}
		return putClientVPNCredTx(ctx, tx, c, na)
	})
}

func putClientVPNCredTx(ctx context.Context, tx *sql.Tx, c ClientVPNCred, na int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO client_vpn_creds (client, edge, listener, protocol, secret, verifier, secret_sum, cert, key_sum, not_after, address, updated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (client) DO UPDATE SET edge = excluded.edge, listener = excluded.listener, protocol = excluded.protocol,
		secret = excluded.secret, verifier = excluded.verifier, secret_sum = excluded.secret_sum, cert = excluded.cert,
		key_sum = excluded.key_sum, not_after = excluded.not_after, address = excluded.address, updated = excluded.updated`,
		c.Client, c.Edge, c.Listener, c.Protocol, c.Secret, c.Verifier, c.SecretSum, c.Cert, c.KeySum, na, c.Address, time.Now().UnixMilli())
	return err
}

// DeleteClientVPNCred forgets a client's credential, revoking its
// certificate.
func (s *Store) DeleteClientVPNCred(ctx context.Context, client string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if err := revokeVPNCertTx(ctx, tx, client, ""); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM client_vpn_creds WHERE client = ?`, client)
		return err
	})
}

// revokeVPNCertTx records a client's current certificate as revoked, unless
// it's for the same edge, listener and key as keep ("edge\x00listener\x00keysum"),
// or has run out. "" revokes it whatever it is.
func revokeVPNCertTx(ctx context.Context, tx *sql.Tx, client, keep string) error {
	var edge, listener, certPEM, keySum string
	var notAfter int64
	err := tx.QueryRowContext(ctx, `SELECT edge, listener, cert, key_sum, not_after FROM client_vpn_creds WHERE client = ?`, client).Scan(&edge, &listener, &certPEM, &keySum, &notAfter)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && certPEM == "") {
		return nil
	} else if err != nil {
		return err
	}
	if keep != "" && keep == edge+"\x00"+listener+"\x00"+keySum {
		return nil
	}
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return nil
	}
	if b.Type == nebulacert.CertBanner {
		// A Nebula certificate is named by its fingerprint, which a
		// lighthouse's blocklist takes.
		if notAfter <= time.Now().UnixMilli() {
			return nil
		}
		sum := sha256.Sum256(b.Bytes)
		_, err := tx.ExecContext(ctx, `INSERT INTO vpn_revoked (serial, client, not_after, revoked) VALUES (?, ?, ?, ?) ON CONFLICT (serial) DO NOTHING`,
			NebulaRevokedPrefix+hex.EncodeToString(sum[:]), client, notAfter, time.Now().UnixMilli())
		return err
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil || cert.SerialNumber == nil || !time.Now().Before(cert.NotAfter) {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO vpn_revoked (serial, client, not_after, revoked) VALUES (?, ?, ?, ?) ON CONFLICT (serial) DO NOTHING`,
		cert.SerialNumber.Text(16), client, cert.NotAfter.UnixMilli(), time.Now().UnixMilli())
	return err
}

// NebulaRevokedPrefix marks a revoked Nebula certificate in VPNRevoked: its
// fingerprint follows. Every other entry is an X.509 serial, in hex.
const NebulaRevokedPrefix = "nebula:"

// NebulaCA is the server's Nebula CA, made by mk and kept the first time one
// is asked for.
func (s *Store) NebulaCA(ctx context.Context, mk func() (cert, key string, err error)) (string, string, error) {
	var cert, key string
	err := s.r.QueryRowContext(ctx, `SELECT cert, key FROM nebula_ca WHERE id = 1`).Scan(&cert, &key)
	if err == nil {
		return cert, key, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	if cert, key, err = mk(); err != nil {
		return "", "", err
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO nebula_ca (id, cert, key, created) VALUES (1, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
		cert, key, time.Now().UnixMilli()); err != nil {
		return "", "", err
	}
	err = s.r.QueryRowContext(ctx, `SELECT cert, key FROM nebula_ca WHERE id = 1`).Scan(&cert, &key)
	return cert, key, err
}

// NebulaCACert is the Nebula CA's certificate, "" when none was made yet.
func (s *Store) NebulaCACert(ctx context.Context) (string, error) {
	var cert string
	err := s.r.QueryRowContext(ctx, `SELECT cert FROM nebula_ca WHERE id = 1`).Scan(&cert)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return cert, err
}

// VPNRevoked lists the revoked certificates that haven't run out yet, by
// serial (hex), and forgets the rest.
func (s *Store) VPNRevoked(ctx context.Context) (map[string]time.Time, error) {
	now := time.Now().UnixMilli()
	if s.w != nil {
		if _, err := s.w.ExecContext(ctx, `DELETE FROM vpn_revoked WHERE not_after <= ?`, now); err != nil {
			return nil, err
		}
	}
	return s.vpnRevoked(ctx, now)
}

// VPNRevokedNow is VPNRevoked without forgetting anything, for a reader
// inside a write (an edge's signing).
func (s *Store) VPNRevokedNow(ctx context.Context) (map[string]time.Time, error) {
	return s.vpnRevoked(ctx, time.Now().UnixMilli())
}

func (s *Store) vpnRevoked(ctx context.Context, now int64) (map[string]time.Time, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT serial, not_after FROM vpn_revoked WHERE not_after > ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var serial string
		var na int64
		if err := rows.Scan(&serial, &na); err != nil {
			return nil, err
		}
		out[serial] = time.UnixMilli(na).UTC()
	}
	return out, rows.Err()
}

// VPNCRL is the VPN CA's revocation list as last kept, "" if none.
func (s *Store) VPNCRL(ctx context.Context) (string, error) {
	var crl string
	err := s.r.QueryRowContext(ctx, `SELECT crl FROM vpn_ca WHERE id = 1`).Scan(&crl)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return crl, err
}

// SetVPNCRL keeps the VPN CA's revocation list.
func (s *Store) SetVPNCRL(ctx context.Context, crl string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE vpn_ca SET crl = ? WHERE id = 1`, crl)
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
	rows, err := s.r.QueryContext(ctx, `SELECT client, edge, listener, protocol, secret, verifier, secret_sum, cert, key_sum, not_after, address
		FROM client_vpn_creds `+where+` ORDER BY client`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientVPNCred
	for rows.Next() {
		var c ClientVPNCred
		var na int64
		if err := rows.Scan(&c.Client, &c.Edge, &c.Listener, &c.Protocol, &c.Secret, &c.Verifier, &c.SecretSum, &c.Cert, &c.KeySum, &na, &c.Address); err != nil {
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
