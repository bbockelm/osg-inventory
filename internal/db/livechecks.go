package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// live_checks holds the latest live check of each probed address. source says what the subject
// is: "endpoint" for an inventory endpoint (subject is its key); other sources may add their own.
// changed_at is when result_hash last changed.
const schemaLiveChecks = `CREATE TABLE live_checks (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  subject TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  probe TEXT NOT NULL,
  status TEXT NOT NULL,
  result_json TEXT NOT NULL,
  result_hash TEXT NOT NULL,
  checked_at TEXT NOT NULL,
  changed_at TEXT NOT NULL,
  UNIQUE (source, subject, host, port)
)`

// Keys of the worker_state table used by the live checks.
const (
	// StateLiveCheckLastRun is the JSON model.LiveCheckRun of the last finished live check run.
	StateLiveCheckLastRun = "livecheck_last_run"
)

// LiveCheckSourceEndpoint is the live_checks source of inventory endpoints.
const LiveCheckSourceEndpoint = "endpoint"

// LiveCheckKey identifies one row of live_checks.
type LiveCheckKey struct {
	Source  string
	Subject string
	Host    string
	Port    int
}

// LiveCheckRecord is one live check result to store.
type LiveCheckRecord struct {
	LiveCheckKey
	Probe  string
	Status string
	// ResultJSON is the model.LiveCheckResult as JSON; Hash identifies its content.
	ResultJSON string
	Hash       string
	// Compare, when set, is called with the stored result's JSON when the new result's hash
	// differs from it. A non-nil change it returns is recorded as a check_changed event of the
	// subject (an endpoint key for LiveCheckSourceEndpoint), atomically with the result.
	Compare func(prevResultJSON string) *LiveCheckChange
}

// LiveCheckChange is how a live check result differs from the previous one.
type LiveCheckChange struct {
	Summary string
	Changes []model.FieldChange
}

// SaveLiveCheck stores the latest check of a key. changed_at moves to now when the row is new or
// its hash differs; it reports whether it did. A first result records no event.
func (d *DB) SaveLiveCheck(ctx context.Context, r LiveCheckRecord, now time.Time) (bool, error) {
	ts := model.FormatTime(now)
	changed := false
	err := d.tx(ctx, func(q querier) error {
		var hash, prev string
		err := q.QueryRowContext(ctx, "SELECT result_hash, result_json FROM live_checks WHERE source=? AND subject=? AND host=? AND port=?",
			r.Source, r.Subject, r.Host, r.Port).Scan(&hash, &prev)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			changed = true
			_, err = q.ExecContext(ctx, `INSERT INTO live_checks
				(source, subject, host, port, probe, status, result_json, result_hash, checked_at, changed_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				r.Source, r.Subject, r.Host, r.Port, r.Probe, r.Status, r.ResultJSON, r.Hash, ts, ts)
			return err
		case err != nil:
			return err
		}
		changed = hash != r.Hash
		_, err = q.ExecContext(ctx, `UPDATE live_checks SET probe=?, status=?, result_json=?, result_hash=?, checked_at=?,
			changed_at = CASE WHEN result_hash = ? THEN changed_at ELSE ? END
			WHERE source=? AND subject=? AND host=? AND port=?`,
			r.Probe, r.Status, r.ResultJSON, r.Hash, ts, r.Hash, ts, r.Source, r.Subject, r.Host, r.Port)
		if err != nil || !changed || r.Compare == nil {
			return err
		}
		return checkChangedEvent(ctx, q, r, r.Compare(prev), now)
	})
	if err != nil {
		return false, fmt.Errorf("save live check %s %s:%d: %w", r.Subject, r.Host, r.Port, err)
	}
	return changed, nil
}

// checkChangedEvent records c (when not nil) as a check_changed event of r's subject.
func checkChangedEvent(ctx context.Context, q querier, r LiveCheckRecord, c *LiveCheckChange, now time.Time) error {
	if c == nil {
		return nil
	}
	e := Event{
		At: now, Kind: model.EventCheckChanged, Source: model.EventSourceLiveCheck, EndpointKey: r.Subject,
		SourceRef: fmt.Sprintf("%s:%d/%s", r.Host, r.Port, r.Probe), Summary: c.Summary, Changes: c.Changes,
	}
	if r.Source == LiveCheckSourceEndpoint {
		var id int64
		err := q.QueryRowContext(ctx, "SELECT id FROM endpoints WHERE key=?", r.Subject).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			e.EndpointID = &id
		}
	}
	return AppendEvent(ctx, q, e)
}

// PruneLiveChecks deletes the rows of source whose key is not in keep, and returns how many it
// deleted.
func (d *DB) PruneLiveChecks(ctx context.Context, source string, keep []LiveCheckKey) (int, error) {
	want := make(map[LiveCheckKey]bool, len(keep))
	for _, k := range keep {
		want[k] = true
	}
	var stale []int64
	err := scanAll(ctx, d.sql, "SELECT id, subject, host, port FROM live_checks WHERE source=?", []any{source}, func(s scanner) error {
		var id int64
		k := LiveCheckKey{Source: source}
		if err := s.Scan(&id, &k.Subject, &k.Host, &k.Port); err != nil {
			return err
		}
		if !want[k] {
			stale = append(stale, id)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("prune live checks: %w", err)
	}
	err = d.tx(ctx, func(q querier) error {
		for _, id := range stale {
			if _, err := q.ExecContext(ctx, "DELETE FROM live_checks WHERE id=?", id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("prune live checks: %w", err)
	}
	return len(stale), nil
}

// LiveCheckRow is a stored live check, with the endpoint it belongs to when its source is
// LiveCheckSourceEndpoint.
type LiveCheckRow struct {
	LiveCheckRecord
	CheckedAt string
	ChangedAt string
	// Endpoint is nil when the subject is not a listed endpoint.
	Endpoint *LiveCheckEndpoint
}

// LiveCheckEndpoint is the part of an endpoint the live check views show.
type LiveCheckEndpoint struct {
	Address   string
	Cluster   string
	Namespace string
	Type      model.EndpointType
}

// ListLiveChecks returns every stored live check except those of endpoints that have been
// removed, ordered by subject, host and port.
func (d *DB) ListLiveChecks(ctx context.Context) ([]LiveCheckRow, error) {
	var out []LiveCheckRow
	err := scanAll(ctx, d.sql, `SELECT c.source, c.subject, c.host, c.port, c.probe, c.status, c.result_json, c.result_hash,
		c.checked_at, c.changed_at, e.address, e.cluster, e.namespace, e.type
		FROM live_checks c
		LEFT JOIN endpoints e ON c.source = ? AND e.key = c.subject
		WHERE NOT (c.source = ? AND (e.id IS NULL OR e.removed_at IS NOT NULL))
		ORDER BY c.source, c.subject, c.host, c.port`, []any{LiveCheckSourceEndpoint, LiveCheckSourceEndpoint},
		func(s scanner) error {
			var (
				r                        LiveCheckRow
				addr, cluster, ns, etype sql.NullString
			)
			if err := s.Scan(&r.Source, &r.Subject, &r.Host, &r.Port, &r.Probe, &r.Status, &r.ResultJSON, &r.Hash,
				&r.CheckedAt, &r.ChangedAt, &addr, &cluster, &ns, &etype); err != nil {
				return err
			}
			if addr.Valid {
				r.Endpoint = &LiveCheckEndpoint{Address: addr.String, Cluster: cluster.String, Namespace: ns.String,
					Type: model.EndpointType(etype.String)}
			}
			out = append(out, r)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("list live checks: %w", err)
	}
	return out, nil
}

// ListedEndpoints returns the endpoints that have not been removed, ordered by key.
func (d *DB) ListedEndpoints(ctx context.Context) ([]model.EndpointRow, error) {
	return queryEndpoints(ctx, d.sql, "SELECT "+endpointColumns+" FROM endpoints WHERE removed_at IS NULL ORDER BY key")
}
