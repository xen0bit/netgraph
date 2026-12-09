package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Client roles: what netgraph-client may run on a machine. The server names
// them for each client; the machine's own -roles narrows them.
const (
	RoleSensor = "sensor"
	RoleAgent  = "agent"
	RoleEdge   = "edge"
	RoleVPN    = "vpn"
)

// ClientRoles are the roles there are, in the order they're shown.
var ClientRoles = []string{RoleSensor, RoleAgent, RoleEdge, RoleVPN}

// Client is an enrolled (or enrolling) machine as a person sees it: never its
// credential.
type Client struct {
	Name           string                `json:"name"`
	Created        time.Time             `json:"created"`
	Roles          []string              `json:"roles"`
	AwaitingEnroll bool                  `json:"awaiting_enrollment"`
	EnrollExpires  *time.Time            `json:"enroll_expires,omitempty"`
	Enrolled       *time.Time            `json:"enrolled,omitempty"`
	LastSeen       *time.Time            `json:"last_seen,omitempty"`
	Version        string                `json:"version,omitempty"`
	OS             string                `json:"os,omitempty"`
	Arch           string                `json:"arch,omitempty"`
	Allowed        []string              `json:"allowed"`
	Running        map[string]string     `json:"running"`
	VPNKey         string                `json:"vpn_key,omitempty"`
	VPN            *ClientVPN            `json:"vpn,omitempty"`
	Health         map[string]RoleHealth `json:"health"`
	// Local marks the server's own machine, whose roles run in-process.
	Local bool `json:"local,omitempty"`
	// Site is where a person placed it, and so its roles; empty is the default.
	Site string `json:"site,omitempty"`
}

// RoleHealth is how one of a client's roles is doing, as it last said.
type RoleHealth struct {
	Version    string     `json:"version,omitempty"`
	Since      *time.Time `json:"since,omitempty"`
	Restarts   int        `json:"restarts"`
	LastExit   string     `json:"last_exit,omitempty"`
	LastExitAt *time.Time `json:"last_exit_at,omitempty"`
}

// ClientVPN is the WireGuard peer a person made for a client's vpn role.
type ClientVPN struct {
	Edge      string   `json:"edge"`
	Listener  string   `json:"listener"`
	Protocol  string   `json:"protocol,omitempty"` // "" for a WireGuard peer, as before there were others
	Endpoint  string   `json:"endpoint"`
	ServerKey string   `json:"server_key"`
	PeerID    int64    `json:"peer_id"`
	Address   string   `json:"address"`
	Routes    []string `json:"routes,omitempty"`
	DNS       []string `json:"dns,omitempty"`
}

// ClientReport is what a client says about itself when it asks for its manifest.
type ClientReport struct {
	Version  string            `json:"version"`
	OS       string            `json:"os"`
	Arch     string            `json:"arch"`
	Allowed  []string          `json:"allowed"`
	Running  map[string]string `json:"running"`
	VPNKey   string            `json:"vpn_key,omitempty"`
	Health   map[string]RoleHealth
	LastSeen time.Time `json:"-"`
}

// ErrNoClient is returned for a client that doesn't exist, or a credential
// that doesn't match one: the caller can't tell which.
var ErrNoClient = errors.New("store: no such client, or the wrong credential")

// ValidRoles checks a list of roles, and returns it sorted, without repeats.
func ValidRoles(roles []string) ([]string, error) {
	out := []string{}
	for _, r := range roles {
		if !slices.Contains(ClientRoles, r) {
			return nil, fmt.Errorf("%w: %q is not a role (%v)", ErrInvalid, r, ClientRoles)
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out, nil
}

// IssueClientEnrollment creates the client, or re-issues its enrollment, with
// these roles: it may now enroll once, within EnrollTTL, with the token whose
// hash this is. Re-issuing revokes the credential it had.
func (s *Store) IssueClientEnrollment(ctx context.Context, name string, roles []string, tokenHash []byte) error {
	roles, err := ValidRoles(roles)
	if err != nil {
		return err
	}
	if local, err := s.isLocalClient(ctx, name); err != nil {
		return err
	} else if local {
		return ErrLocalClient
	}
	rj, _ := json.Marshal(roles)
	now := time.Now()
	if err := s.edgeFor(ctx, name, roles); err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO clients (name, created, roles, enroll_hash, enroll_expires) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET roles = excluded.roles, enroll_hash = excluded.enroll_hash,
		enroll_expires = excluded.enroll_expires, secret_hash = NULL, enrolled = NULL`,
		name, now.UnixMilli(), string(rj), tokenHash, now.Add(EnrollTTL).UnixMilli())
	return err
}

// EnrollClient spends the enrollment token whose hash is tokenHash and records
// the hash of the credential the client will use from now on.
func (s *Store) EnrollClient(ctx context.Context, name string, tokenHash, secretHash []byte) error {
	now := time.Now().UnixMilli()
	res, err := s.w.ExecContext(ctx, `UPDATE clients SET secret_hash = ?, enroll_hash = NULL, enroll_expires = NULL, enrolled = ?
		WHERE name = ? AND enroll_hash IS NOT NULL AND enroll_hash = ? AND enroll_expires > ?`, secretHash, now, name, tokenHash, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNoClient
	}
	return nil
}

// ClientByCredential is the client whose credential this is, and its roles.
func (s *Store) ClientByCredential(ctx context.Context, secretHash []byte) (string, []string, error) {
	var name, roles string
	err := s.r.QueryRowContext(ctx, `SELECT name, roles FROM clients WHERE secret_hash IS NOT NULL AND secret_hash = ?`, secretHash).Scan(&name, &roles)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNoClient
	}
	if err != nil {
		return "", nil, err
	}
	var rs []string
	_ = json.Unmarshal([]byte(roles), &rs)
	return name, rs, nil
}

// ReportClient records what a client said about itself.
func (s *Store) ReportClient(ctx context.Context, name string, r ClientReport) error {
	allowed, _ := json.Marshal(r.Allowed)
	running, _ := json.Marshal(r.Running)
	health := map[string]RoleHealth{}
	for role, h := range r.Health {
		if slices.Contains(ClientRoles, role) {
			h.Version, h.LastExit = clip(h.Version, 64), clip(h.LastExit, 256)
			health[role] = h
		}
	}
	hj, _ := json.Marshal(health)
	_, err := s.w.ExecContext(ctx, `UPDATE clients SET last_seen = ?, version = ?, os = ?, arch = ?, allowed = ?, running = ?, vpn_key = ?, health = ? WHERE name = ?`,
		r.LastSeen.UnixMilli(), clip(r.Version, 64), clip(r.OS, 32), clip(r.Arch, 32), string(allowed), string(running), clip(r.VPNKey, 64), string(hj), name)
	return err
}

// SetClientRoles changes what the server may run on a client.
func (s *Store) SetClientRoles(ctx context.Context, name string, roles []string) error {
	roles, err := ValidRoles(roles)
	if err != nil {
		return err
	}
	rj, _ := json.Marshal(roles)
	if err := s.edgeFor(ctx, name, roles); err != nil {
		return err
	}
	res, err := s.w.ExecContext(ctx, `UPDATE clients SET roles = ? WHERE name = ?`, string(rj), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: no client %q", ErrNotFound, name)
	}
	return nil
}

// edgeFor makes the edge a client with the edge role runs, for a person to
// write its listeners under Fleet → Edges; it proves itself with the client's
// credential, so it has none of its own.
func (s *Store) edgeFor(ctx context.Context, name string, roles []string) error {
	if !slices.Contains(roles, RoleEdge) {
		return nil
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO edges (name, created) VALUES (?, ?) ON CONFLICT (name) DO NOTHING`, name, time.Now().UnixMilli())
	return err
}

// DeleteClient revokes a client's credential and forgets it, and forgets the
// sensor and host agent it ran: what they recorded stays.
func (s *Store) DeleteClient(ctx context.Context, name string) error {
	if local, err := s.isLocalClient(ctx, name); err != nil {
		return err
	} else if local {
		return ErrLocalClient
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM clients WHERE name = ?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: no client %q", ErrNotFound, name)
		}
		now := ms(s.cfg.Now())
		if _, err := tx.ExecContext(ctx, `UPDATE sensors SET forgotten = ? WHERE name = ? AND forgotten = 0`, now, name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sensor_config WHERE name = ?`, name); err != nil {
			return err
		}
		if err := revokeVPNCertTx(ctx, tx, name, ""); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM client_vpn_creds WHERE client = ?`, name); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE agents SET forgotten = ? WHERE name = ? AND forgotten = 0`, now, name)
		return err
	})
}

// Clients lists the enrolled and enrolling clients.
func (s *Store) Clients(ctx context.Context) ([]Client, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT name, created, roles, enroll_hash IS NOT NULL, enroll_expires, enrolled, last_seen,
		version, os, arch, allowed, running, vpn_key, vpn, health, local,
		COALESCE((SELECT st.name FROM site_assignments a JOIN sites st ON st.id = a.site_id WHERE a.kind = 'client' AND a.name = clients.name), '')
		FROM clients ORDER BY local DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Client{}
	for rows.Next() {
		var c Client
		var created int64
		var expires, enrolled, seen sql.NullInt64
		var roles, allowed, running, vpn, health string
		if err := rows.Scan(&c.Name, &created, &roles, &c.AwaitingEnroll, &expires, &enrolled, &seen,
			&c.Version, &c.OS, &c.Arch, &allowed, &running, &c.VPNKey, &vpn, &health, &c.Local, &c.Site); err != nil {
			return nil, err
		}
		c.Created = time.UnixMilli(created).UTC()
		c.EnrollExpires, c.Enrolled, c.LastSeen = msTime(expires), msTime(enrolled), msTime(seen)
		_ = json.Unmarshal([]byte(roles), &c.Roles)
		_ = json.Unmarshal([]byte(allowed), &c.Allowed)
		_ = json.Unmarshal([]byte(running), &c.Running)
		if c.Roles == nil {
			c.Roles = []string{}
		}
		if c.Allowed == nil {
			c.Allowed = []string{}
		}
		if vpn != "" {
			c.VPN = &ClientVPN{}
			if json.Unmarshal([]byte(vpn), c.VPN) != nil {
				c.VPN = nil
			}
		}
		if c.Running == nil {
			c.Running = map[string]string{}
		}
		_ = json.Unmarshal([]byte(health), &c.Health)
		if c.Health == nil {
			c.Health = map[string]RoleHealth{}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Client is one client, or ErrNotFound.
func (s *Store) Client(ctx context.Context, name string) (Client, error) {
	all, err := s.Clients(ctx)
	if err != nil {
		return Client{}, err
	}
	for _, c := range all {
		if c.Name == name {
			return c, nil
		}
	}
	return Client{}, fmt.Errorf("%w: no client %q", ErrNotFound, name)
}

// SetClientVPN records the peer a person made for a client's vpn role, or
// clears it (nil).
func (s *Store) SetClientVPN(ctx context.Context, name string, v *ClientVPN) error {
	b := []byte{}
	if v != nil {
		b, _ = json.Marshal(v)
	}
	res, err := s.w.ExecContext(ctx, `UPDATE clients SET vpn = ? WHERE name = ?`, string(b), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: no client %q", ErrNotFound, name)
	}
	return nil
}

// ClientEnrollment is the client awaiting enrollment with the token whose
// hash this is, while it's good: what a one-time onboarding URL shows.
// ErrNoClient otherwise.
func (s *Store) ClientEnrollment(ctx context.Context, tokenHash []byte) (Client, error) {
	var name string
	err := s.r.QueryRowContext(ctx, `SELECT name FROM clients WHERE enroll_hash IS NOT NULL AND enroll_hash = ? AND enroll_expires > ?`,
		tokenHash, time.Now().UnixMilli()).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNoClient
	}
	if err != nil {
		return Client{}, err
	}
	c, err := s.Client(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return Client{}, ErrNoClient
	}
	return c, err
}
