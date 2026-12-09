package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xen0bit/netgraph/internal/model"
)

// A link says two sensors see the same path: a router and the edge behind
// it, both ends of a site-to-site tunnel, a mirror port and an inline
// sensor. A connection both record is kept once, the copy that knows most
// (linkRank); only a person makes a link, so nothing is hidden by a guess.

// Link is two sensors that see the same path, by name, A before B.
type Link struct {
	A       string `json:"a"`
	B       string `json:"b"`
	Created int64  `json:"created"`
}

// linkSkew is how far apart two sensors' first sight of one connection may
// be: their clocks and capture start differ by a little, never minutes.
const linkSkew = 2 * time.Minute

// linkCopyTTL is how long a linked connection's copies are remembered, for
// its later records: longer than any record a sensor holds open.
const linkCopyTTL = 24 * time.Hour

// Links lists the links.
func (s *Store) Links(ctx context.Context) ([]Link, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT sensor_a, sensor_b, created FROM sensor_links ORDER BY sensor_a, sensor_b`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Link{}
	for rows.Next() {
		var l Link
		if err := rows.Scan(&l.A, &l.B, &l.Created); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func linkPair(a, b string) (string, string, error) {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" || len(a) > 128 || len(b) > 128 {
		return "", "", fmt.Errorf("%w: a link names two sensors", ErrInvalid)
	}
	if a == b {
		return "", "", fmt.Errorf("%w: a sensor isn't linked to itself", ErrInvalid)
	}
	if b < a {
		a, b = b, a
	}
	return a, b, nil
}

// PutLink links two sensors, by name, whether or not they have reported. It
// changes what's kept from then on, never what was recorded before.
func (s *Store) PutLink(ctx context.Context, a, b string) error {
	a, b, err := linkPair(a, b)
	if err != nil {
		return err
	}
	if s.w == nil {
		return errors.New("database is open read-only")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.ExecContext(ctx, `INSERT INTO sensor_links (sensor_a, sensor_b, created) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
		a, b, s.cfg.Now().UnixMilli()); err != nil {
		return err
	}
	return s.loadLinks(ctx)
}

// DeleteLink unlinks two sensors: from then on, each keeps its own copy.
func (s *Store) DeleteLink(ctx context.Context, a, b string) error {
	a, b, err := linkPair(a, b)
	if err != nil {
		return err
	}
	if s.w == nil {
		return errors.New("database is open read-only")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.w.ExecContext(ctx, `DELETE FROM sensor_links WHERE sensor_a = ? AND sensor_b = ?`, a, b)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return s.loadLinks(ctx)
}

// loadLinks reads the links into memory: name → the names it's linked to.
func (s *Store) loadLinks(ctx context.Context) error {
	ls, err := s.Links(ctx)
	if err != nil {
		return err
	}
	m := map[string][]string{}
	for _, l := range ls {
		m[l.A] = append(m[l.A], l.B)
		m[l.B] = append(m[l.B], l.A)
	}
	s.links.Store(&m)
	return nil
}

// linkedTo is the sensors linked to one, by name.
func (s *Store) linkedTo(sensor string) []string {
	if m := s.links.Load(); m != nil {
		return (*m)[sensor]
	}
	return nil
}

// linkEnds is a connection's protocol and two ends, in either order, hashed:
// two sensors may each call a different end the client.
func linkEnds(proto uint8, a string, ap uint16, b string, bp uint16) string {
	x, y := a+"|"+strconv.Itoa(int(ap)), b+"|"+strconv.Itoa(int(bp))
	if y < x {
		x, y = y, x
	}
	sum := sha256.Sum256([]byte(strconv.Itoa(int(proto)) + "|" + x + "|" + y))
	return hex.EncodeToString(sum[:12])
}

// linkRank orders the copies of one connection, highest kept: the one that
// saw the client's MAC (it knows the device), then one recorded at the
// client's own site, then the lower sensor id. It doesn't depend on which
// arrived first.
func linkRank(hasMAC, atSite bool, sid int64) int64 {
	r := int64(0)
	if hasMAC {
		r |= 1 << 62
	}
	if atSite {
		r |= 1 << 61
	}
	return r | (1<<40 - 1 - min(sid, 1<<40-1))
}

// linkCopy decides whether a linked sensor's connection is kept, the first
// time it's seen: kept, and the copy it displaced (to take out) if any; or
// not kept, and the one kept instead. A connection already decided keeps its
// decision. Only sensors with a link get here.
func (g *ingester) linkCopy(ctx context.Context, sensor string, sid int64, key, ends string, first, rank int64) (kept bool, other string, err error) {
	var k int64
	switch err := g.tx.QueryRowContext(ctx, `SELECT kept FROM link_copies WHERE flow_key = ?`, key).Scan(&k); {
	case err == nil:
		if k == 1 {
			return true, "", nil
		}
		err = g.tx.QueryRowContext(ctx, `SELECT flow_key FROM link_copies WHERE ends = ? AND kept = 1 AND first_seen BETWEEN ? AND ?`,
			ends, first-linkCopyTTL.Milliseconds(), first+linkCopyTTL.Milliseconds()).Scan(&other)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return false, other, err
	case !errors.Is(err, sql.ErrNoRows):
		return false, "", err
	}
	linked := g.s.linkedTo(sensor)
	rows, err := g.tx.QueryContext(ctx, `SELECT l.flow_key, l.rank, coalesce(s.name, '') FROM link_copies l LEFT JOIN sensors s ON s.id = l.sensor_id
		WHERE l.ends = ? AND l.kept = 1 AND l.first_seen BETWEEN ? AND ?`, ends, first-linkSkew.Milliseconds(), first+linkSkew.Milliseconds())
	if err != nil {
		return false, "", err
	}
	var best string
	bestRank := int64(-1)
	for rows.Next() {
		var fk, name string
		var r int64
		if err := rows.Scan(&fk, &r, &name); err != nil {
			rows.Close()
			return false, "", err
		}
		if slices.Contains(linked, name) && r > bestRank {
			best, bestRank = fk, r
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, "", err
	}
	kept = best == "" || rank > bestRank
	if _, err := g.tx.ExecContext(ctx, `INSERT INTO link_copies (flow_key, sensor_id, ends, first_seen, rank, kept) VALUES (?, ?, ?, ?, ?, ?)`,
		key, sid, ends, first, rank, boolInt(kept)); err != nil {
		return false, "", err
	}
	if kept && best != "" {
		if _, err := g.tx.ExecContext(ctx, `UPDATE link_copies SET kept = 0 WHERE flow_key = ?`, best); err != nil {
			return false, "", err
		}
	}
	return kept, best, nil
}

// dropCopy takes out what a copy that's no longer kept recorded: its records,
// connection, hours and timeline, and its bytes from the minutes. Whatever
// it alone knew (a name, a fingerprint) goes to the copy kept instead.
func (g *ingester) dropCopy(ctx context.Context, key, keep string) error {
	// Its hours and minutes may still be in memory.
	if err := g.flushRollupsTx(ctx); err != nil {
		return err
	}
	rows, err := g.tx.QueryContext(ctx, `SELECT f.t_start, f.t_end, f.first_seen, f.bytes_out, f.bytes_in, f.client_device, f.client_ip, f.remote_ip,
		f.client_port, f.remote_port, f.proto, f.direction, f.app, f.sni, f.http_host, f.qname, f.multicast, f.site_id
		FROM flows f WHERE f.flow_key = ?`, key)
	if err != nil {
		return err
	}
	type rec struct {
		start, end, first, bout, bin, dev int64
		client, remote, dir, app          string
		cport, rport, proto, site         int64
		sni, host, qname                  string
		multicast                         bool
	}
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.start, &r.end, &r.first, &r.bout, &r.bin, &r.dev, &r.client, &r.remote, &r.cport, &r.rport, &r.proto, &r.dir,
			&r.app, &r.sni, &r.host, &r.qname, &r.multicast, &r.site); err != nil {
			rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Each record's minutes, as addMinutes made them, now taken away.
	for _, r := range recs {
		port := r.rport
		if r.dir == "in" {
			port = r.cport
		}
		k := trafficKey{site: r.site, device: r.dev, client: r.client, remote: r.remote, port: int(port), proto: int(r.proto),
			name: firstNonEmpty(r.sni, r.host, r.qname), app: r.app, multicast: r.multicast, dir: r.dir}
		g.addMinutes(k, r.start, r.end, r.first, r.bout, r.bin, nil, "")
	}
	for mk, a := range g.minutes {
		if _, err := g.tx.ExecContext(ctx, `UPDATE traffic_minute SET flows = max(0, flows - ?), bytes_out = max(0, bytes_out - ?), bytes_in = max(0, bytes_in - ?)
			WHERE bucket = ? AND client_device = ? AND client_ip = ? AND remote_ip = ? AND remote_port = ? AND proto = ? AND name = ? AND direction = ? AND app = ?`,
			a.flows, a.bout, a.bin, mk.bucket, mk.device, mk.client, mk.remote, mk.port, mk.proto, mk.name, mk.dir, mk.app); err != nil {
			return err
		}
		if _, err := g.tx.ExecContext(ctx, `DELETE FROM traffic_minute WHERE bucket = ? AND client_device = ? AND client_ip = ? AND remote_ip = ? AND remote_port = ? AND proto = ?
			AND name = ? AND direction = ? AND app = ? AND flows = 0 AND bytes_out = 0 AND bytes_in = 0`,
			mk.bucket, mk.device, mk.client, mk.remote, mk.port, mk.proto, mk.name, mk.dir, mk.app); err != nil {
			return err
		}
	}
	clear(g.minutes)
	if err := g.mergeCopy(ctx, key, keep); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM flows WHERE flow_key = ?`,
		`DELETE FROM traffic_hourly WHERE flow_key = ?`,
		`DELETE FROM connections WHERE flow_key = ?`,
		`DELETE FROM timeline_events WHERE ref_table = 'connections' AND ref_key IN (?1, ?1 || ':close')`,
	} {
		if _, err := g.tx.ExecContext(ctx, q, key); err != nil {
			return err
		}
	}
	delete(g.flowName, key)
	return nil
}

// mergeCopy gives the kept connection what only the other copy knew.
func (g *ingester) mergeCopy(ctx context.Context, from, into string) error {
	if into == "" {
		return nil
	}
	_, err := g.tx.ExecContext(ctx, `UPDATE connections SET
		app = CASE WHEN connections.app = '' THEN o.app ELSE connections.app END,
		sni = CASE WHEN connections.sni = '' THEN o.sni ELSE connections.sni END,
		alpn = CASE WHEN connections.alpn = '' THEN o.alpn ELSE connections.alpn END,
		ja4 = CASE WHEN connections.ja4 = '' THEN o.ja4 ELSE connections.ja4 END,
		http_host = CASE WHEN connections.http_host = '' THEN o.http_host ELSE connections.http_host END,
		user_agent = CASE WHEN connections.user_agent = '' THEN o.user_agent ELSE connections.user_agent END,
		qname = CASE WHEN connections.qname = '' THEN o.qname ELSE connections.qname END,
		vpn_session = CASE WHEN connections.vpn_session = 0 THEN o.vpn_session ELSE connections.vpn_session END
		FROM (SELECT app, sni, alpn, ja4, http_host, user_agent, qname, vpn_session FROM connections WHERE flow_key = ?) AS o
		WHERE connections.flow_key = ?`, from, into)
	return err
}

// mergeRecord gives the kept connection what a record of a copy that isn't
// kept knows and it doesn't.
func (g *ingester) mergeRecord(ctx context.Context, into, app, sni, alpn, ja4, host, ua, qname string, vpn int64) error {
	if into == "" {
		return nil
	}
	_, err := g.tx.ExecContext(ctx, `UPDATE connections SET
		app = CASE WHEN app = '' THEN ? ELSE app END,
		sni = CASE WHEN sni = '' THEN ? ELSE sni END,
		alpn = CASE WHEN alpn = '' THEN ? ELSE alpn END,
		ja4 = CASE WHEN ja4 = '' THEN ? ELSE ja4 END,
		http_host = CASE WHEN http_host = '' THEN ? ELSE http_host END,
		user_agent = CASE WHEN user_agent = '' THEN ? ELSE user_agent END,
		qname = CASE WHEN qname = '' THEN ? ELSE qname END,
		vpn_session = CASE WHEN vpn_session = 0 THEN ? ELSE vpn_session END
		WHERE flow_key = ?`, app, sni, alpn, ja4, host, ua, qname, vpn, into)
	return err
}

// keyAtSite is whether an address key belongs to a site: unless it names
// another site, it does (a public address is at every site).
func keyAtSite(key string, site int64) bool {
	_, s := model.SplitScopedKey(key)
	return s == 0 || s == max(site, DefaultSite)
}
