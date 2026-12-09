package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// retainChunk is how many rows one retention delete removes while it holds
// the ingest lock and the single write connection. A connections row
// updates about eight indexes; at 5000 rows a chunk took seconds on a slow
// machine, and an ingest waited for all of it.
const (
	retainChunk    = 1000
	retainChunkSQL = "1000"
)

// RetentionResult counts what one retention pass deleted.
type RetentionResult struct {
	Flows, DNS, Answers, Observations, Facts, Rollups, Entities, Handshakes, Mutes int64
	Audit, Findings, Decisions                                                     int64
	Timeline                                                                       int64
}

// Retain deletes data past its retention: raw tables after RawRetention,
// facts and hourly rollups after RollupRetention, and entities nothing
// refers to any more. Deletes run in chunks that each hold the ingest lock
// only while they run, so a large backlog does not stall ingest; freed
// pages are returned to the filesystem.
func (s *Store) Retain(ctx context.Context) (RetentionResult, error) {
	if s.w == nil {
		return RetentionResult{}, errors.New("database is open read-only")
	}
	var r RetentionResult
	now := s.cfg.Now()
	raw := ms(now.Add(-s.cfg.RawRetention))
	roll := ms(now.Add(-s.cfg.RollupRetention))
	// With an archive, each table deletes only what's been kept.
	rawConn, rawDNS, rollTraffic, rollDNS := s.archiveCuts(ctx, raw, roll)
	steps := []struct {
		n   *int64
		sql string
		arg int64
		all bool // run until the statement removes nothing
	}{
		{&r.Flows, `DELETE FROM flows WHERE rowid IN (SELECT rowid FROM flows WHERE t_end < ? LIMIT ` + retainChunkSQL + `)`, raw, false},
		{&r.Flows, `DELETE FROM connections WHERE flow_key IN (SELECT flow_key FROM connections WHERE last_seen < ? LIMIT ` + retainChunkSQL + `)`, rawConn, false},
		{&r.DNS, `DELETE FROM dns WHERE rowid IN (SELECT rowid FROM dns WHERE ts < ? LIMIT ` + retainChunkSQL + `)`, rawDNS, false},
		{&r.Answers, `DELETE FROM dns_answers WHERE rowid IN (SELECT rowid FROM dns_answers WHERE expires < ? LIMIT ` + retainChunkSQL + `)`, raw, false},
		{&r.Observations, `DELETE FROM observations WHERE rowid IN (SELECT rowid FROM observations WHERE ts < ? LIMIT ` + retainChunkSQL + `)`, raw, false},
		// Notes and bookmarks are kept until deleted, so their rail events are too.
		{&r.Timeline, `DELETE FROM timeline_events WHERE rowid IN (SELECT rowid FROM timeline_events WHERE ts < ? AND ` + timelineDerived + ` LIMIT ` + retainChunkSQL + `)`, raw, false},
		{&r.Facts, `DELETE FROM facts WHERE rowid IN (SELECT rowid FROM facts WHERE last_seen < ? LIMIT ` + retainChunkSQL + `)`, roll, false},
		// The rollups are WITHOUT ROWID. Delete a few hours at a time:
		// one unbounded DELETE can hold the ingest lock for a long time
		// after a long capture or a missed retention run.
		{&r.Rollups, `DELETE FROM traffic_minute WHERE bucket IN (SELECT bucket FROM traffic_minute WHERE bucket < ? ORDER BY bucket LIMIT 60)`, ms(now.Add(-s.cfg.MinuteRetention)), true},
		{&r.Rollups, `DELETE FROM traffic_hourly WHERE bucket IN (SELECT bucket FROM traffic_hourly WHERE bucket < ? ORDER BY bucket LIMIT 6)`, rollTraffic, true},
		{&r.Rollups, `DELETE FROM dns_hourly WHERE bucket IN (SELECT bucket FROM dns_hourly WHERE bucket < ? ORDER BY bucket LIMIT 24)`, rollDNS, true},
		// A handshake's key stays valid while the client stays associated,
		// which can be months for a fixed device, so these follow the
		// rollups. Without a limit, clients with rotating private MACs
		// would grow the table (and every sensor's key sync) forever.
		{&r.Handshakes, `DELETE FROM wifi_handshakes WHERE rowid IN (SELECT rowid FROM wifi_handshakes WHERE ts < ? LIMIT 5000)`, roll, true},
		// At most four rows per AP, and an AP that never rekeys keeps
		// its GTK for as long as it runs, so these follow the rollups too.
		{&r.Handshakes, `DELETE FROM wifi_group_keys WHERE rowid IN (SELECT rowid FROM wifi_group_keys WHERE ts < ? LIMIT 5000)`, roll, true},
		{&r.Mutes, `DELETE FROM anomaly_mutes WHERE until < ?`, now.UnixMilli(), true},
		// Which copy of a linked connection is kept matters while its sensors still send it.
		{&r.Flows, `DELETE FROM link_copies WHERE flow_key IN (SELECT flow_key FROM link_copies WHERE first_seen < ? LIMIT 5000)`, ms(now.Add(-linkCopyTTL)), true},
		// Closed findings follow the rollups their evidence came from; open ones stay
		// until someone or a quiet week closes them.
		{&r.Audit, `DELETE FROM audit_log WHERE ts < ?`, roll, true},
		{&r.Findings, `DELETE FROM findings WHERE status IN ('resolved', 'dismissed') AND last_seen < ?`, roll, true},
		// A decision names a device and a destination: it follows the raw records it was made from.
		{&r.Decisions, `DELETE FROM policy_decisions WHERE rowid IN (SELECT rowid FROM policy_decisions WHERE ts < ? LIMIT 5000)`, raw, true},
		// A host agent's sockets are new rows for every ephemeral port: without
		// this the table grows for as long as the agent runs.
		{&r.Flows, `DELETE FROM agent_connections WHERE rowid IN (SELECT rowid FROM agent_connections WHERE last_seen < ? LIMIT ` + retainChunkSQL + `)`, raw, false},
		{&r.Observations, `DELETE FROM agent_processes WHERE rowid IN (SELECT rowid FROM agent_processes WHERE last_seen < ? LIMIT 5000)`, raw, true},
		// A session names a user and the addresses it held: it follows the raw
		// flows attributed to it. One still open is kept however old.
		{&r.Flows, `DELETE FROM vpn_sessions WHERE rowid IN (SELECT rowid FROM vpn_sessions WHERE t_end < ? LIMIT 5000)`, raw, true},
	}
	// Each chunk takes the ingest lock for itself, so ingest runs between
	// them. Deleting a fact ingest still has open is harmless: a fact past
	// rollup retention is far beyond -fact-gap, so ingest starts a new
	// period rather than extend it.
	run := func(n *int64, sql string, arg int64, lock bool) error {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			if lock {
				s.mu.Lock()
			}
			res, err := s.w.ExecContext(ctx, sql, arg)
			if lock {
				s.mu.Unlock()
			}
			if err != nil {
				return err
			}
			k, _ := res.RowsAffected()
			*n += k
			if k < retainChunk {
				return nil
			}
		}
	}
	// Rollup and key deletes are grouped by a bucket/row window, so the
	// old `k < retainChunk` stopping rule is wrong: a small window may
	// leave older rows behind. Run until the statement removes nothing.
	runAll := func(n *int64, sql string, arg int64) error {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			s.mu.Lock()
			res, err := s.w.ExecContext(ctx, sql, arg)
			s.mu.Unlock()
			if err != nil {
				return err
			}
			k, _ := res.RowsAffected()
			*n += k
			if k == 0 {
				return nil
			}
		}
	}
	for _, st := range steps {
		if st.all {
			if err := runAll(st.n, st.sql, st.arg); err != nil {
				return r, err
			}
			continue
		}
		if err := run(st.n, st.sql, st.arg, true); err != nil {
			return r, err
		}
	}
	// Entities are another matter: ingest caches their IDs, so it must not
	// run between deleting one and dropping the cache. These deletes are
	// few, since an entity outlives its facts only briefly.
	s.mu.Lock()
	if err := run(&r.Entities, `DELETE FROM entities WHERE rowid IN (SELECT id FROM entities e WHERE e.last_seen < ?
		AND NOT EXISTS (SELECT 1 FROM facts WHERE src = e.id OR dst = e.id) LIMIT `+retainChunkSQL+`)`, roll, false); err != nil {
		s.mu.Unlock()
		return r, err
	}
	if r.Entities > 0 || r.Facts > 0 {
		// Cached IDs may point at deleted rows.
		s.ing = newIngester(s)
		if err := s.ing.warm(ctx); err != nil {
			s.mu.Unlock()
			return r, err
		}
	}
	s.mu.Unlock()
	if err := s.reclaim(ctx); err != nil {
		return r, err
	}
	s.invalidateAnomalies()
	return r, nil
}

// reclaim returns free pages to the filesystem a few at a time. One
// incremental_vacuum over a large freelist can take seconds, and the write
// connection is single: dropping the ingest lock alone is not enough, an
// ingest would still wait for the connection. Short steps let it in.
func (s *Store) reclaim(ctx context.Context) error {
	const step = 256 // pages per statement
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var free int64
		if err := s.w.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
			return err
		}
		if free == 0 {
			return nil
		}
		if _, err := s.w.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, step)); err != nil {
			return err
		}
		var after int64
		if err := s.w.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
			return err
		}
		if after >= free {
			return nil // not in incremental auto_vacuum mode: nothing to do
		}
	}
}

// RunRetention applies retention every interval until ctx ends.
func (s *Store) RunRetention(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		r, err := s.Retain(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Error("retention", "err", err)
		} else if r != (RetentionResult{}) {
			s.log.Info("retention", "flows", r.Flows, "dns", r.DNS, "observations", r.Observations, "facts", r.Facts, "rollups", r.Rollups, "entities", r.Entities,
				"mutes", r.Mutes, "audit", r.Audit, "findings", r.Findings, "decisions", r.Decisions)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
