package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// DefaultSite is where everything recorded before sites existed lives, and
// every reporter no one has placed. Its keys are the keys netgraph always used.
const DefaultSite int64 = 1

// Site is a network a person runs, with its own address space.
type Site struct {
	ID       int64          `json:"id"`
	Name     string         `json:"name"`
	Prefixes []netip.Prefix `json:"prefixes"`
	Notes    string         `json:"notes,omitempty"`
	Created  int64          `json:"created,omitempty"`
	// Who is there now: sensors (edges included), host agents and clients.
	Sensors []string `json:"sensors"`
	Agents  []string `json:"agents"`
	Clients []string `json:"clients"`
}

// SiteMember kinds: what a person can place at a site.
const (
	SiteSensor = "sensor"
	SiteAgent  = "agent"
	SiteClient = "client"
)

const maxSitePrefixes = 64

var siteName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidSiteName reports whether name can be a site's: it is a filter term's
// value, so it holds no spaces or quotes.
func ValidSiteName(name string) bool { return siteName.MatchString(name) }

// siteOf is the SQL for the site a reporter of kind (sensor or agent) is at:
// a person's assignment of it, else of the client of that name (whose roles
// report under its name), else the site it suggested if one has that name,
// else the default. ?1 is its name and ?2 its suggestion.
func siteOf(kind string) string {
	return `COALESCE(
		(SELECT site_id FROM site_assignments WHERE kind = '` + kind + `' AND name = ?1),
		(SELECT site_id FROM site_assignments WHERE kind = 'client' AND name = ?1),
		(SELECT id FROM sites WHERE name = ?2 AND ?2 != ''),
		1)`
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// placeReporter sets where a sensor or agent is now, from what a person said
// and what it suggested. hint is its latest suggestion.
func placeReporter(ctx context.Context, q execer, kind, name, hint string) error {
	table := "sensors"
	if kind == SiteAgent {
		table = "agents"
	}
	_, err := q.ExecContext(ctx, `UPDATE `+table+` SET site_hint = ?2, site_id = `+siteOf(kind)+` WHERE name = ?1`, name, clip(hint, 64))
	return err
}

// replaceAll re-places every sensor and agent a change of assignments may move.
func replaceAll(ctx context.Context, tx *sql.Tx) error {
	for _, t := range []struct{ table, kind string }{{"sensors", SiteSensor}, {"agents", SiteAgent}} {
		rows, err := tx.QueryContext(ctx, `SELECT name, site_hint FROM `+t.table)
		if err != nil {
			return err
		}
		type rh struct{ name, hint string }
		var all []rh
		for rows.Next() {
			var r rh
			if err := rows.Scan(&r.name, &r.hint); err != nil {
				rows.Close()
				return err
			}
			all = append(all, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range all {
			if err := placeReporter(ctx, tx, t.kind, r.name, r.hint); err != nil {
				return err
			}
		}
	}
	return nil
}

// Sites lists every site with who is at it, the default first.
func (s *Store) Sites(ctx context.Context) ([]Site, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, name, prefixes, notes, created FROM sites ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	byID := map[int64]int{}
	for rows.Next() {
		var st Site
		var prefixes string
		if err := rows.Scan(&st.ID, &st.Name, &prefixes, &st.Notes, &st.Created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(prefixes), &st.Prefixes)
		if st.Prefixes == nil {
			st.Prefixes = []netip.Prefix{}
		}
		st.Sensors, st.Agents, st.Clients = []string{}, []string{}, []string{}
		byID[st.ID] = len(out)
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	members, err := s.r.QueryContext(ctx, `SELECT 'sensor', name, site_id FROM sensors WHERE forgotten = 0
		UNION ALL SELECT 'agent', name, site_id FROM agents WHERE forgotten = 0
		UNION ALL SELECT 'client', c.name, COALESCE(a.site_id, 1) FROM clients c
			LEFT JOIN site_assignments a ON a.kind = 'client' AND a.name = c.name
		ORDER BY 2`)
	if err != nil {
		return nil, err
	}
	defer members.Close()
	for members.Next() {
		var kind, name string
		var id int64
		if err := members.Scan(&kind, &name, &id); err != nil {
			return nil, err
		}
		i, ok := byID[id]
		if !ok {
			continue
		}
		switch kind {
		case SiteSensor:
			out[i].Sensors = append(out[i].Sensors, name)
		case SiteAgent:
			out[i].Agents = append(out[i].Agents, name)
		case SiteClient:
			out[i].Clients = append(out[i].Clients, name)
		}
	}
	return out, members.Err()
}

// SiteByName finds a site by its name, or by its id written as a number.
func (s *Store) SiteByName(ctx context.Context, name string) (Site, error) {
	all, err := s.Sites(ctx)
	if err != nil {
		return Site{}, err
	}
	for _, st := range all {
		if st.Name == name || fmt.Sprint(st.ID) == name {
			return st, nil
		}
	}
	return Site{}, fmt.Errorf("%w: no site %q", ErrNotFound, name)
}

// PutSite creates a site (id 0) or changes one's name, prefixes and notes,
// and returns its id. Renaming changes no key: keys carry the id.
func (s *Store) PutSite(ctx context.Context, st Site) (int64, error) {
	st.Name = strings.TrimSpace(st.Name)
	if !ValidSiteName(st.Name) {
		return 0, fmt.Errorf("%w: a site's name is 1 to 64 letters, digits, dots, dashes or underscores", ErrInvalid)
	}
	if len(st.Prefixes) > maxSitePrefixes {
		return 0, fmt.Errorf("%w: at most %d prefixes a site", ErrInvalid, maxSitePrefixes)
	}
	prefixes := make([]netip.Prefix, 0, len(st.Prefixes))
	for _, p := range st.Prefixes {
		if !p.IsValid() {
			return 0, fmt.Errorf("%w: a prefix is not valid", ErrInvalid)
		}
		prefixes = append(prefixes, p.Masked())
	}
	if len(st.Notes) > 2000 {
		return 0, fmt.Errorf("%w: notes are at most 2000 characters", ErrInvalid)
	}
	pj, _ := json.Marshal(prefixes)
	var id int64
	// The ingester's lock: a reporter that suggested this name moves now, between batches.
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if st.ID == 0 {
			if err := tx.QueryRowContext(ctx, `INSERT INTO sites (name, prefixes, notes, created) VALUES (?, ?, ?, ?) RETURNING id`,
				st.Name, string(pj), st.Notes, ms(s.cfg.Now())).Scan(&id); err != nil {
				return err
			}
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE sites SET name = ?, prefixes = ?, notes = ? WHERE id = ?`, st.Name, string(pj), st.Notes, st.ID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return fmt.Errorf("%w: no site %d", ErrNotFound, st.ID)
			}
			id = st.ID
		}
		// A reporter that suggested this name is at it now.
		return replaceAll(ctx, tx)
	})
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return 0, fmt.Errorf("%w: a site is already called %q", ErrInvalid, st.Name)
	}
	if err == nil {
		s.sitesChangedLocked(ctx)
	}
	return id, err
}

// ErrSiteInUse refuses deleting a site something is still at.
var ErrSiteInUse = errors.New("site in use")

// DeleteSite deletes a site no one is at and no one has been placed at. The
// default can't be deleted. Rows already recorded there keep its id, so a
// site that recorded anything can't be deleted either: its keys would name a
// site that no longer exists.
func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	if id == DefaultSite {
		return fmt.Errorf("%w: the default site can't be deleted", ErrInvalid)
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM site_assignments WHERE site_id = ?1) +
			(SELECT count(*) FROM sensors WHERE site_id = ?1) +
			(SELECT count(*) FROM agents WHERE site_id = ?1)`, id).Scan(&used); err != nil {
			return err
		}
		if used > 0 {
			return fmt.Errorf("%w: %w: move what is at it first", ErrInvalid, ErrSiteInUse)
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("%w: no site %d", ErrNotFound, id)
		}
		return nil
	})
	if err == nil {
		s.sitesChanged(ctx)
	}
	return err
}

// AssignSite places a sensor, agent or client at a site, whether or not it
// has reported yet; site 0 removes the assignment, so what it suggests (or
// the default) applies again. What it records from now on is recorded there;
// what it recorded before stays where it was.
func (s *Store) AssignSite(ctx context.Context, kind, name string, site int64) error {
	switch kind {
	case SiteSensor, SiteAgent, SiteClient:
	default:
		return fmt.Errorf("%w: only a sensor, agent or client is placed at a site", ErrInvalid)
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 253 {
		return fmt.Errorf("%w: a name is 1 to 253 characters", ErrInvalid)
	}
	// The ingester's lock: a batch is recorded wholly under the site it began under.
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if site == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM site_assignments WHERE kind = ? AND name = ?`, kind, name)
			if err != nil {
				return err
			}
			return replaceAll(ctx, tx)
		}
		var ok int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sites WHERE id = ?`, site).Scan(&ok); err != nil {
			return err
		}
		if ok == 0 {
			return fmt.Errorf("%w: no site %d", ErrNotFound, site)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO site_assignments (kind, name, site_id) VALUES (?, ?, ?)
			ON CONFLICT (kind, name) DO UPDATE SET site_id = excluded.site_id`, kind, name, site); err != nil {
			return err
		}
		return replaceAll(ctx, tx)
	})
	if err == nil {
		s.sitesChangedLocked(ctx)
	}
	return err
}

// ClientSite is the site a person placed a client at, or the default.
func (s *Store) ClientSite(ctx context.Context, name string) (int64, error) {
	var id int64
	err := s.r.QueryRowContext(ctx, `SELECT site_id FROM site_assignments WHERE kind = 'client' AND name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSite, nil
	}
	return id, err
}

// sitesChanged tells what caches sites that they moved.
func (s *Store) sitesChanged(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sitesChangedLocked(ctx)
}

func (s *Store) sitesChangedLocked(ctx context.Context) {
	s.sitesGen.Add(1)
	s.reloadNets(ctx)
	s.invalidateAnomalies()
}

// siteNames maps site ids to names, for rows that carry an id.
func (s *Store) siteNames(ctx context.Context) (map[int64]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, name FROM sites`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// otherSites lists the ids of the sites past the default, cached until sites change.
func (s *Store) otherSites() []int64 {
	gen := s.sitesGen.Load()
	if c := s.siteIDCache.Load(); c != nil && c.gen == gen {
		return c.ids
	}
	var ids []int64
	rows, err := s.r.Query(`SELECT id FROM sites WHERE id > 1 ORDER BY id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	if rows.Err() == nil {
		s.siteIDCache.Store(&siteIDCacheEntry{gen: gen, ids: ids})
	}
	return ids
}

type siteIDCacheEntry struct {
	gen uint64
	ids []int64
}
