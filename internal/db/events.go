package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// endpoint_events is the change history of endpoints: one row per change a sync, a scan or
// another source recorded. endpoint_key is always set; endpoint_id only when the subject is an
// inventory endpoint (other sources may record events about services the inventory does not
// list, under a key of their choosing).
const schemaEvents = `
CREATE TABLE endpoint_events (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  endpoint_id INTEGER REFERENCES endpoints(id) ON DELETE SET NULL,
  endpoint_key TEXT NOT NULL,
  kind TEXT NOT NULL,
  source TEXT NOT NULL,
  sync_run_id INTEGER,
  commit_sha TEXT,
  scan_id INTEGER,
  source_ref TEXT,
  container TEXT,
  component TEXT,
  summary TEXT NOT NULL,
  changes_json TEXT NOT NULL DEFAULT '[]',
  changes_omitted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX endpoint_events_at ON endpoint_events(at);
CREATE INDEX endpoint_events_key_at ON endpoint_events(endpoint_key, at);
`

// MaxEventChanges is the most field changes an event stores; the rest are counted in
// ChangesOmitted.
const MaxEventChanges = 50

// Event is one change to record with AppendEvent.
type Event struct {
	At time.Time
	// Kind is one of the model.Event* kinds, or a new kind of the recording source.
	Kind string
	// Source is what recorded the event: model.EventSourceSync, model.EventSourceScan, or the
	// name of another source.
	Source string
	// EndpointKey is required. For a subject that is not an inventory endpoint, the source picks
	// a stable key (for example "host:port").
	EndpointKey string
	// EndpointID is the inventory endpoint's id, or nil.
	EndpointID *int64
	// SyncRunID and Commit identify the sync that caused the change; ScanID the scan.
	SyncRunID *int64
	Commit    string
	// Repo is the repository of a multi-repository inventory the endpoint comes from.
	Repo   string
	ScanID *int64
	// SourceRef is another source's own reference for what caused the change.
	SourceRef string
	// Container and Component identify a component, for component events.
	Container string
	Component string
	Summary   string
	// Changes beyond MaxEventChanges are dropped and counted.
	Changes []model.FieldChange
}

// Querier is what AppendEvent writes through: a *sql.DB, *sql.Conn or *sql.Tx. Passing the
// transaction of a write records the event atomically with it.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func nullInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// AppendEvent records an endpoint change event through q.
func AppendEvent(ctx context.Context, q Querier, e Event) error {
	switch {
	case e.EndpointKey == "":
		return errors.New("append event: no endpoint key")
	case e.Kind == "":
		return errors.New("append event: no kind")
	case e.Source == "":
		return errors.New("append event: no source")
	case e.At.IsZero():
		return errors.New("append event: no time")
	}
	changes, omitted := e.Changes, 0
	if len(changes) > MaxEventChanges {
		changes, omitted = changes[:MaxEventChanges], len(changes)-MaxEventChanges
	}
	js, err := marshalString(nonNil(changes))
	if err != nil {
		return fmt.Errorf("append event: changes: %w", err)
	}
	_, err = q.ExecContext(ctx, `INSERT INTO endpoint_events
      (at, endpoint_id, endpoint_key, kind, source, sync_run_id, commit_sha, scan_id, source_ref, container, component,
       summary, changes_json, changes_omitted, repo)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		model.FormatTime(e.At), nullInt(e.EndpointID), e.EndpointKey, e.Kind, e.Source, nullInt(e.SyncRunID),
		nullIfEmpty(e.Commit), nullInt(e.ScanID), nullIfEmpty(e.SourceRef), nullIfEmpty(e.Container),
		nullIfEmpty(e.Component), e.Summary, js, omitted, nullIfEmpty(e.Repo))
	if err != nil {
		return fmt.Errorf("append %s event for %s: %w", e.Kind, e.EndpointKey, err)
	}
	return nil
}

// AppendEvent records an endpoint change event on its own. Writers that change other tables
// call the package's AppendEvent with their transaction instead.
func (d *DB) AppendEvent(ctx context.Context, e Event) error {
	return AppendEvent(ctx, d.sql, e)
}

// PruneEvents deletes events older than before and returns how many it deleted.
func (d *DB) PruneEvents(ctx context.Context, before time.Time) (int64, error) {
	res, err := d.sql.ExecContext(ctx, "DELETE FROM endpoint_events WHERE at < ?", model.FormatTime(before))
	if err != nil {
		return 0, fmt.Errorf("prune endpoint events: %w", err)
	}
	return res.RowsAffected()
}

// ChangeQuery filters the change history. Zero values do not filter.
type ChangeQuery struct {
	// Since is inclusive, Until exclusive.
	Since time.Time
	Until time.Time
	// EndpointKey is an exact endpoint key.
	EndpointKey string
	// Repo keeps events about endpoints of one repository of a multi-repository inventory.
	Repo string
	// Kinds keeps events of any of these kinds.
	Kinds []string
	// Limit caps the events returned; it must be positive.
	Limit int
	// Offset skips that many of the newest matching events.
	Offset int
}

// where is the WHERE clause of q's filters (empty, or with a leading space) and its arguments.
func (q *ChangeQuery) where() (string, []any) {
	var where []string
	var args []any
	if !q.Since.IsZero() {
		where, args = append(where, "ev.at >= ?"), append(args, model.FormatTime(q.Since))
	}
	if !q.Until.IsZero() {
		where, args = append(where, "ev.at < ?"), append(args, model.FormatTime(q.Until))
	}
	if q.EndpointKey != "" {
		where, args = append(where, "ev.endpoint_key = ?"), append(args, q.EndpointKey)
	}
	if q.Repo != "" {
		where, args = append(where, "ev.repo = ?"), append(args, q.Repo)
	}
	if len(q.Kinds) > 0 {
		where = append(where, "ev.kind IN (?"+strings.Repeat(", ?", len(q.Kinds)-1)+")")
		for _, k := range q.Kinds {
			args = append(args, k)
		}
	}
	if len(where) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(where, " AND "), args
}

// CountChanges returns how many events match q's filters, whatever its Limit and Offset.
func (d *DB) CountChanges(ctx context.Context, q ChangeQuery) (int, error) {
	where, args := q.where()
	var n int
	if err := d.sql.QueryRowContext(ctx, "SELECT count(*) FROM endpoint_events ev"+where, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("count changes: %w", err)
	}
	return n, nil
}

// ListChanges returns the events matching q, newest first, and whether more matched than
// q.Limit.
func (d *DB) ListChanges(ctx context.Context, q ChangeQuery) (model.ChangesResult, error) {
	res := model.ChangesResult{Changes: []model.ChangeEvent{}}
	if q.Limit <= 0 {
		return res, errors.New("list changes: limit must be positive")
	}
	where, args := q.where()
	query := `SELECT ev.id, ev.at, ev.kind, ev.source, ev.endpoint_key, ev.endpoint_id, e.address, e.cluster, e.namespace,
        ev.sync_run_id, ev.commit_sha, ev.scan_id, ev.source_ref, ev.container, ev.component, ev.summary,
        ev.changes_json, ev.changes_omitted, ev.repo, sr.url
      FROM endpoint_events ev LEFT JOIN endpoints e ON e.id = ev.endpoint_id
        LEFT JOIN sync_run_repos sr ON sr.sync_run_id = ev.sync_run_id AND sr.name = ev.repo`
	query += where + " ORDER BY ev.at DESC, ev.id DESC LIMIT ? OFFSET ?"
	args = append(args, q.Limit+1, max(q.Offset, 0))
	err := scanAll(ctx, d.sql, query, args, func(s scanner) error {
		var (
			ev                                                 model.ChangeEvent
			endpointID, syncRun, scanID                        sql.NullInt64
			address, cluster, namespace, commit, ref, ctr, cmp sql.NullString
			repo, repoURL                                      sql.NullString
			changes                                            string
		)
		if err := s.Scan(&ev.ID, &ev.At, &ev.Kind, &ev.Source, &ev.EndpointKey, &endpointID, &address, &cluster, &namespace,
			&syncRun, &commit, &scanID, &ref, &ctr, &cmp, &ev.Summary, &changes, &ev.ChangesOmitted, &repo, &repoURL); err != nil {
			return err
		}
		ev.Repo, ev.RepoURL = repo.String, repoURL.String
		ev.EndpointID, ev.SyncRunID, ev.ScanID = int64Ptr(endpointID), int64Ptr(syncRun), int64Ptr(scanID)
		ev.Address, ev.Cluster, ev.Namespace = address.String, cluster.String, namespace.String
		ev.Commit, ev.SourceRef, ev.Container, ev.Component = commit.String, ref.String, ctr.String, cmp.String
		if err := json.Unmarshal([]byte(changes), &ev.Changes); err != nil {
			return fmt.Errorf("event %d changes_json: %w", ev.ID, err)
		}
		ev.Changes = nonNil(ev.Changes)
		res.Changes = append(res.Changes, ev)
		return nil
	})
	if err != nil {
		return model.ChangesResult{}, fmt.Errorf("list changes: %w", err)
	}
	if len(res.Changes) > q.Limit {
		res.Changes, res.Truncated = res.Changes[:q.Limit], true
	}
	return res, nil
}

func int64Ptr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	return &n.Int64
}
