package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xen0bit/netgraph/internal/archive"
	"github.com/xen0bit/netgraph/internal/model"
)

// ForgetOptions controls a device erasure.
type ForgetOptions struct {
	// DryRun performs every count and rolls the transaction back.
	DryRun bool
}

// ForgetResult counts what ForgetDevice removed.
type ForgetResult struct {
	Device       string `json:"device"`
	Flows        int64  `json:"flows"`
	Connections  int64  `json:"connections"`
	DNS          int64  `json:"dns"`
	Observations int64  `json:"observations"`
	Facts        int64  `json:"facts"`
	Rollups      int64  `json:"rollups"`
	Entities     int64  `json:"entities"`
	Handshakes   int64  `json:"handshakes"`
	Groups       int64  `json:"group_keys"`
	Mutes        int64  `json:"mutes"`
	Timeline     int64  `json:"timeline"`
	Notes        int64  `json:"notes"`
	Incidents    int64  `json:"incidents"`
	Archived     int64  `json:"archived"`
	DryRun       bool   `json:"dry_run,omitempty"`
}

// ForgetDevice removes one device and everything attributed to it: its
// connections and interval records, lookups, observations, facts, Wi-Fi
// sync records, rollups, rail events, the notes, bookmarks and incidents
// that name it, and private address entities, then the device entity. It is the privacy control for a phone that was sold or a guest
// that should not remain in the history.
func (s *Store) ForgetDevice(ctx context.Context, mac string) (ForgetResult, error) {
	return s.ForgetDeviceWithOptions(ctx, mac, ForgetOptions{})
}

func (s *Store) ForgetDeviceWithOptions(ctx context.Context, mac string, opts ForgetOptions) (ForgetResult, error) {
	res, err := s.forgetInDatabase(ctx, mac, opts)
	// A device can have aged out of the database and still be in the archive, so "not found"
	// here doesn't end it: that's just when someone would need this.
	if err != nil && !errors.Is(err, ErrNotFound) {
		return res, err
	}
	notFound := err
	// Outside the ingest lock: rewriting a long archive takes a while, and ingest needn't wait.
	match, err := s.archiveMatch(ctx, mac)
	if err != nil {
		return res, err
	}
	var archErr error
	res.Archived, archErr = s.eraseFromArchive(ctx, func(d archive.Dir) (int64, error) { return d.Forget(match, opts.DryRun) })
	if archErr != nil {
		return res, archErr
	}
	if notFound != nil && res.Archived == 0 {
		return res, notFound
	}
	return res, nil
}

// archiveMatch says which archived rows are a device's: see archive.Match.
func (s *Store) archiveMatch(ctx context.Context, device string) (archive.Match, error) {
	key, m, site, ok := normDeviceKey(device)
	if !ok {
		return archive.Match{}, fmt.Errorf("%w: device %q", ErrInvalid, device)
	}
	match := archive.Match{Device: key, MAC: m, Site: archive.DefaultSite, AnySite: !model.LocallyAdministered(m)}
	if site > DefaultSite {
		if err := s.r.QueryRowContext(ctx, `SELECT name FROM sites WHERE id = ?`, site).Scan(&match.Site); err != nil {
			return match, err
		}
	}
	return match, nil
}

// normDeviceKey normalises a device's key as someone typed it: a MAC, or a
// MAC with its site ("02:42:ac:11:00:02@2"). It returns the key, the MAC and
// the site (0 for none).
func normDeviceKey(s string) (key, mac string, site int64, ok bool) {
	base, site := model.SplitScopedKey(strings.TrimSpace(s))
	mac, ok = normMAC(base)
	if !ok {
		return "", "", 0, false
	}
	if !model.LocallyAdministered(mac) {
		site = 0 // a vendor's MAC is the same device at every site
	}
	return model.ScopedKey(mac, site), mac, site, true
}

// deviceKey is a device's key from a MAC, or a MAC with its site (MAC@N).
func deviceKey(s string) (string, bool) {
	key, _, _, ok := normDeviceKey(s)
	return key, ok
}

// siteMACCond is the SQL saying a row's client MAC is this device's: a MAC
// a device made up is only its at its own site, a vendor's anywhere.
func siteMACCond(mac string, site int64) (string, []any) {
	if !model.LocallyAdministered(mac) {
		return "client_mac = ?", []any{mac}
	}
	return "(client_mac = ? AND site_id = ?)", []any{mac, max(site, DefaultSite)}
}

func (s *Store) forgetInDatabase(ctx context.Context, mac string, opts ForgetOptions) (ForgetResult, error) {
	res := ForgetResult{Device: mac, DryRun: opts.DryRun}
	key, m, site, ok := normDeviceKey(mac)
	if !ok {
		return res, fmt.Errorf("%w: MAC %q", ErrInvalid, mac)
	}
	if s.w == nil {
		return res, errors.New("database is open read-only")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM entities WHERE kind = ? AND key = ?`, model.KindDevice, key).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return res, fmt.Errorf("%w: device %s", ErrNotFound, key)
		}
		return res, err
	}
	// Remember the private entities attached to the device before the facts
	// that mention them go away. Only addresses are in Search's result set
	// (and therefore a privacy leak); hostnames and service strings are
	// dropped if no other fact keeps them alive too.
	var related []int64
	rows, err := tx.QueryContext(ctx, `SELECT dst FROM facts WHERE src = ? AND dst != ?
		UNION SELECT src FROM facts WHERE dst = ? AND src != ?`, id, id, id, id)
	if err != nil {
		return res, err
	}
	for rows.Next() {
		var rel int64
		if err := rows.Scan(&rel); err != nil {
			rows.Close()
			return res, err
		}
		related = append(related, rel)
	}
	if err := rows.Close(); err != nil {
		return res, err
	}
	count := func(q string, args ...any) int64 {
		if err != nil {
			return 0 // the first error stands; don't run further deletes
		}
		r, err2 := tx.ExecContext(ctx, q, args...)
		if err2 != nil {
			err = err2
			return 0
		}
		n, _ := r.RowsAffected()
		return n
	}
	// A row sent from its MAC is its even where the device wasn't known; at its
	// own site only, for a MAC another site's device can hold too.
	macCond, macArgs := siteMACCond(m, site)
	res.Flows = count(`DELETE FROM flows WHERE client_device = ? OR `+macCond, append([]any{id}, macArgs...)...)
	// Which copies of its connections linked sensors saw.
	count(`DELETE FROM link_copies WHERE ends IN (SELECT l.ends FROM link_copies l JOIN connections c ON c.flow_key = l.flow_key WHERE c.client_device = ? OR `+
		strings.ReplaceAll(macCond, "client_mac", "c.client_mac")+`)`, append([]any{id}, macArgs...)...)
	res.Connections = count(`DELETE FROM connections WHERE client_device = ? OR `+macCond, append([]any{id}, macArgs...)...)
	res.DNS = count(`DELETE FROM dns WHERE client_device = ?`, id)
	// dns_answers has no device column; remove answers whose lookup rows
	// were just deleted (or were already orphaned by an earlier purge).
	count(`DELETE FROM dns_answers WHERE dns_id NOT IN (SELECT id FROM dns)`)
	res.Observations = count(`DELETE FROM observations WHERE device = ?`, id)
	res.Facts = count(`DELETE FROM facts WHERE src = ? OR dst = ?`, id, id)
	res.Rollups = count(`DELETE FROM traffic_hourly WHERE client_device = ?`, id) +
		count(`DELETE FROM traffic_minute WHERE client_device = ?`, id) +
		count(`DELETE FROM dns_hourly WHERE client_device = ?`, id)
	res.Handshakes = count(`DELETE FROM wifi_handshakes WHERE bssid = ? OR sta = ?`, m, m)
	res.Groups = count(`DELETE FROM wifi_group_keys WHERE bssid = ? OR sta = ?`, m, m)
	devID := model.EntityID(model.KindDevice, key)
	res.Mutes = count(`DELETE FROM anomaly_mutes WHERE device = ?`, devID)
	count(`DELETE FROM findings WHERE device = ? OR instr(lower(entity), ?) > 0 OR instr(lower(summary), ?) > 0 OR instr(lower(evidence), ?) > 0 OR instr(lower(note), ?) > 0`, devID, m, m, m, m)
	count(`DELETE FROM audit_log WHERE instr(lower(target), ?) > 0`, m)
	count(`DELETE FROM policy_decisions WHERE device = ? OR instr(lower(device_name), ?) > 0 OR instr(lower(note), ?) > 0`, devID, m, m)
	// A DNS rule for this device names it by MAC; rules for everyone stay.
	count(`DELETE FROM dns_rules WHERE scope = 'device' AND lower(scope_value) = ?`, m)
	// A pin names the device, or an address only it used, even in its ID.
	count(`DELETE FROM map_pins WHERE instr(lower(id), ?) > 0`, m)
	if len(related) > 0 {
		count(`DELETE FROM map_pins WHERE id IN (SELECT 'ip:' || key FROM entities WHERE kind = 'ip' AND id IN (` + idList(related) + `)
			AND NOT EXISTS (SELECT 1 FROM facts f WHERE f.src = entities.id OR f.dst = entities.id))`)
	}
	res.Notes = count(`DELETE FROM annotations WHERE entity = ? OR instr(lower(text), ?) > 0`, devID, m) +
		count(`DELETE FROM bookmarks WHERE entity = ? OR instr(lower(name), ?) > 0`, devID, m)
	// A rail title can name the device whoever the event is about, and an
	// incident keeps a copy of its anomaly, whose evidence may list MACs.
	res.Timeline = count(`DELETE FROM timeline_events WHERE entity_id = ? OR related_id = ? OR entity_key = ? OR related_key = ? OR instr(lower(title), ?) > 0`, id, id, devID, devID, m)
	res.Incidents = count(`DELETE FROM incidents WHERE instr(lower(anomaly), ?) > 0 OR instr(lower(title), ?) > 0 OR instr(lower(summary), ?) > 0
		OR id IN (SELECT incident_id FROM incident_entities WHERE entity = ?)`, m, m, m, devID)
	deleteOrphanIncidentRows(count)
	if err == nil {
		// Delete addresses that belonged only to this device. Shared
		// addresses (a DNS answer, another device's lease) stay because
		// facts still reference them.
		if len(related) > 0 {
			res.Entities = count(`DELETE FROM entities WHERE id IN (` + idList(related) + `)
				AND kind IN ('ip', 'hostname', 'service', 'fingerprint', 'useragent', 'upnp', 'lldp')
				AND NOT EXISTS (SELECT 1 FROM facts f WHERE f.src = entities.id OR f.dst = entities.id)`)
		}
		res.Entities += count(`DELETE FROM entities WHERE id = ?`, id)
	}
	if err != nil {
		return res, err
	}
	if opts.DryRun {
		return res, nil
	}
	if err := dropDeadLinks(ctx, tx); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	// The cached entity/fact IDs may now point at deleted rows.
	s.ing = newIngester(s)
	if err := s.ing.warm(ctx); err != nil {
		s.log.Error("rewarm ingest caches after forget", "err", err)
	}
	_, _ = s.w.ExecContext(ctx, `PRAGMA incremental_vacuum`)
	s.invalidateAnomalies()
	s.types.forget()
	return res, nil
}

// deleteOrphanIncidentRows removes what hangs off incidents just deleted.
func deleteOrphanIncidentRows(count func(string, ...any) int64) {
	count(`DELETE FROM incident_entities WHERE incident_id NOT IN (SELECT id FROM incidents)`)
	count(`DELETE FROM incident_notes WHERE incident_id NOT IN (SELECT id FROM incidents)`)
	count(`DELETE FROM incident_evidence WHERE incident_id NOT IN (SELECT id FROM incidents)`)
}

// PurgeOptions controls an age-based purge.
type PurgeOptions struct {
	// DryRun performs every count and rolls the transaction back.
	DryRun bool
}

// PurgeResult counts what PurgeBefore removed.
type PurgeResult struct {
	Flows, Connections, DNS, Answers, Observations, Facts, Rollups, Entities, Handshakes, Mutes int64
	Timeline, Notes, Incidents, Archived                                                        int64
	DryRun                                                                                      bool
}

// PurgeBefore deletes data older than before, regardless of the configured
// retention. It is an operator escape hatch for a disk that needs space now
// or a period that must not remain in the history.
func (s *Store) PurgeBefore(ctx context.Context, before time.Time) (PurgeResult, error) {
	return s.PurgeBeforeWithOptions(ctx, before, PurgeOptions{})
}

func (s *Store) PurgeBeforeWithOptions(ctx context.Context, before time.Time, opts PurgeOptions) (PurgeResult, error) {
	r, err := s.purgeInDatabase(ctx, before, opts)
	if err != nil {
		return r, err
	}
	r.Archived, err = s.eraseFromArchive(ctx, func(d archive.Dir) (int64, error) { return d.PurgeBefore(before, opts.DryRun) })
	return r, err
}

func (s *Store) purgeInDatabase(ctx context.Context, before time.Time, opts PurgeOptions) (PurgeResult, error) {
	var r PurgeResult
	r.DryRun = opts.DryRun
	if s.w == nil {
		return r, errors.New("database is open read-only")
	}
	cut := ms(before)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	count := func(q string, args ...any) int64 {
		res, err2 := tx.ExecContext(ctx, q, args...)
		if err2 != nil {
			err = err2
			return 0
		}
		n, _ := res.RowsAffected()
		return n
	}
	r.Flows = count(`DELETE FROM flows WHERE t_end < ?`, cut)
	r.Connections = count(`DELETE FROM connections WHERE last_seen < ?`, cut)
	count(`DELETE FROM link_copies WHERE first_seen < ?`, cut)
	r.DNS = count(`DELETE FROM dns WHERE ts < ?`, cut)
	r.Answers = count(`DELETE FROM dns_answers WHERE expires < ? OR ts < ?`, cut, cut)
	r.Observations = count(`DELETE FROM observations WHERE ts < ?`, cut)
	r.Facts = count(`DELETE FROM facts WHERE last_seen < ?`, cut)
	r.Rollups = count(`DELETE FROM traffic_hourly WHERE bucket < ?`, cut) +
		count(`DELETE FROM traffic_minute WHERE bucket < ?`, cut) +
		count(`DELETE FROM dns_hourly WHERE bucket < ?`, cut)
	r.Handshakes = count(`DELETE FROM wifi_handshakes WHERE ts < ?`, cut) +
		count(`DELETE FROM wifi_group_keys WHERE ts < ?`, cut)
	r.Mutes = count(`DELETE FROM anomaly_mutes WHERE until < ?`, cut)
	count(`DELETE FROM map_pins WHERE updated < ?`, cut)
	count(`DELETE FROM findings WHERE last_seen < ?`, cut)
	count(`DELETE FROM audit_log WHERE ts < ?`, cut)
	count(`DELETE FROM policy_decisions WHERE ts < ?`, cut)
	r.Connections += count(`DELETE FROM agent_connections WHERE last_seen < ?`, cut)
	r.Observations += count(`DELETE FROM agent_processes WHERE last_seen < ?`, cut)
	count(`DELETE FROM vpn_sessions WHERE t_end < ?`, cut)
	// A purge is for a period that must not remain in the history, so unlike
	// retention it takes notes, bookmarks and finished incidents with it.
	r.Timeline = count(`DELETE FROM timeline_events WHERE ts < ?`, cut)
	r.Notes = count(`DELETE FROM annotations WHERE ts < ?`, cut) + count(`DELETE FROM bookmarks WHERE ts < ?`, cut)
	r.Incidents = count(`DELETE FROM incidents WHERE end_ts < ?`, cut)
	deleteOrphanIncidentRows(count)
	if err == nil {
		// An entity may still be named by a raw row that survived the
		// cutoff (a long-running connection, for example). Keep it in
		// that case so queries never show a device ID without a label.
		r.Entities = count(`DELETE FROM entities WHERE id IN (SELECT e.id FROM entities e WHERE e.last_seen < ?
			AND NOT EXISTS (SELECT 1 FROM facts f WHERE f.src = e.id OR f.dst = e.id)
			AND NOT EXISTS (SELECT 1 FROM connections c WHERE c.client_device = e.id)
			AND NOT EXISTS (SELECT 1 FROM dns d WHERE d.client_device = e.id)
			AND NOT EXISTS (SELECT 1 FROM observations o WHERE o.device = e.id)
			AND NOT EXISTS (SELECT 1 FROM traffic_hourly t WHERE t.client_device = e.id)
			AND NOT EXISTS (SELECT 1 FROM traffic_minute m WHERE m.client_device = e.id)
			AND NOT EXISTS (SELECT 1 FROM dns_hourly h WHERE h.client_device = e.id))`, cut)
	}
	if err != nil {
		return r, err
	}
	if opts.DryRun {
		return r, nil
	}
	if err := dropDeadLinks(ctx, tx); err != nil {
		return r, err
	}
	if err := tx.Commit(); err != nil {
		return r, err
	}
	s.ing = newIngester(s)
	if err := s.ing.warm(ctx); err != nil {
		s.log.Error("rewarm ingest caches after purge", "err", err)
	}
	_, _ = s.w.ExecContext(ctx, `PRAGMA incremental_vacuum`)
	s.invalidateAnomalies()
	s.types.forget()
	return r, nil
}
