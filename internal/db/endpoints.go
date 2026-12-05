package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// endpointColumns is the column list scanEndpoint reads, in order.
const endpointColumns = `id, key, cluster, namespace, source_kind, source_name, source_path, type, address,
  address_source, detail_json, backend_json, primary_image, notes_json, context_hash, root_chain_json,
  current_scan_id, first_seen, last_seen, removed_at, next_scan_at, needs_rescan, last_scanned_at, scan_failures`

// prefixed returns endpointColumns qualified with a table alias.
func prefixed(alias string) string {
	cols := strings.Split(endpointColumns, ",")
	for i, c := range cols {
		cols[i] = alias + "." + strings.TrimSpace(c)
	}
	return strings.Join(cols, ", ")
}

type scanner interface {
	Scan(dest ...any) error
}

func strPtr(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	return &n.String
}

// scanEndpoint reads the endpointColumns of a row, then any extra destinations.
func scanEndpoint(s scanner, extra ...any) (model.EndpointRow, error) {
	var (
		r                                  model.EndpointRow
		addressSource, primaryImage        sql.NullString
		detail, backend, notes, rootChain  sql.NullString
		currentScan                        sql.NullInt64
		removedAt, nextScanAt, lastScanned sql.NullString
		needsRescan                        int64
	)
	dest := append([]any{
		&r.ID, &r.Key, &r.Cluster, &r.Namespace, &r.SourceKind, &r.SourceName, &r.SourcePath, &r.Type, &r.Address,
		&addressSource, &detail, &backend, &primaryImage, &notes, &r.ContextHash, &rootChain,
		&currentScan, &r.FirstSeen, &r.LastSeen, &removedAt, &nextScanAt, &needsRescan, &lastScanned, &r.ScanFailures,
	}, extra...)
	if err := s.Scan(dest...); err != nil {
		return r, err
	}
	r.AddressSource = addressSource.String
	r.PrimaryImage = primaryImage.String
	if err := json.Unmarshal([]byte(detail.String), &r.Detail); err != nil {
		return r, fmt.Errorf("endpoint %d detail_json: %w", r.ID, err)
	}
	if err := json.Unmarshal([]byte(backend.String), &r.Backend); err != nil {
		return r, fmt.Errorf("endpoint %d backend_json: %w", r.ID, err)
	}
	if err := json.Unmarshal([]byte(notes.String), &r.Notes); err != nil {
		return r, fmt.Errorf("endpoint %d notes_json: %w", r.ID, err)
	}
	r.RootChain = []string{}
	if rootChain.Valid {
		if err := json.Unmarshal([]byte(rootChain.String), &r.RootChain); err != nil {
			return r, fmt.Errorf("endpoint %d root_chain_json: %w", r.ID, err)
		}
	}
	normalizeRecord(&r.EndpointRecord)
	if currentScan.Valid {
		r.CurrentScanID = &currentScan.Int64
	}
	r.RemovedAt = strPtr(removedAt)
	r.NextScanAt = strPtr(nextScanAt)
	r.NeedsRescan = needsRescan != 0
	r.LastScannedAt = strPtr(lastScanned)
	return r, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// normalizeRecord replaces nil slices that are always present in the JSON with empty ones.
func normalizeRecord(r *model.EndpointRecord) {
	r.Notes = nonNil(r.Notes)
	r.Detail.Hosts = nonNil(r.Detail.Hosts)
	r.Detail.Paths = nonNil(r.Detail.Paths)
	r.Detail.Ports = nonNil(r.Detail.Ports)
	r.Backend.Services = nonNil(r.Backend.Services)
	r.Backend.Workloads = nonNil(r.Backend.Workloads)
	for i := range r.Backend.Workloads {
		w := &r.Backend.Workloads[i]
		w.Containers = nonNil(w.Containers)
		for j := range w.Containers {
			c := &w.Containers[j]
			c.Ports = nonNil(c.Ports)
			c.Env = nonNil(c.Env)
			c.Mounts = nonNil(c.Mounts)
		}
	}
}

func queryEndpoints(ctx context.Context, q querier, query string, args ...any) ([]model.EndpointRow, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []model.EndpointRow{}
	for rows.Next() {
		r, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetEndpoint returns the endpoint with the given id, or nil when there is none.
func (d *DB) GetEndpoint(ctx context.Context, id int64) (*model.EndpointRow, error) {
	r, err := scanEndpoint(d.sql.QueryRowContext(ctx, "SELECT "+endpointColumns+" FROM endpoints WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get endpoint %d: %w", id, err)
	}
	return &r, nil
}

// GetEndpointByKey returns the endpoint with the given key, or nil when there is none.
func (d *DB) GetEndpointByKey(ctx context.Context, key string) (*model.EndpointRow, error) {
	r, err := scanEndpoint(d.sql.QueryRowContext(ctx, "SELECT "+endpointColumns+" FROM endpoints WHERE key=?", key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get endpoint %q: %w", key, err)
	}
	return &r, nil
}

// ScannedEndpoints returns the listed endpoints that have a successful scan.
func (d *DB) ScannedEndpoints(ctx context.Context) ([]model.EndpointRow, error) {
	out, err := queryEndpoints(ctx, d.sql,
		"SELECT "+endpointColumns+" FROM endpoints WHERE removed_at IS NULL AND current_scan_id IS NOT NULL")
	if err != nil {
		return nil, fmt.Errorf("list scanned endpoints: %w", err)
	}
	return out, nil
}

// UpsertResult counts what UpsertEndpoints did.
type UpsertResult struct {
	// Added endpoints are new keys.
	Added int
	// Changed endpoints existed with a different context hash; they are queued for a rescan.
	Changed int
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func marshalString(v any) (string, error) {
	b, err := model.MarshalJSON(v)
	return string(b), err
}

const insertEndpointSQL = `INSERT INTO endpoints
    (key, cluster, namespace, source_kind, source_name, source_path, type, address, address_source,
     detail_json, backend_json, primary_image, notes_json, context_hash, root_chain_json, first_seen, last_seen)
    VALUES (@key, @cluster, @namespace, @sourceKind, @sourceName, @sourcePath, @type, @address, @addressSource,
     @detail, @backend, @primaryImage, @notes, @contextHash, @rootChain, @now, @now)`

const updateEndpointSQL = `UPDATE endpoints SET
    cluster=@cluster, namespace=@namespace, source_kind=@sourceKind, source_name=@sourceName,
    source_path=@sourcePath, type=@type, address=@address, address_source=@addressSource,
    detail_json=@detail, backend_json=@backend, primary_image=@primaryImage, notes_json=@notes,
    context_hash=@contextHash, root_chain_json=@rootChain, last_seen=@now, removed_at=NULL,
    needs_rescan = CASE WHEN @changed THEN 1 ELSE needs_rescan END,
    next_scan_at = CASE WHEN @changed THEN @now ELSE next_scan_at END
    WHERE id=@id`

func endpointParams(r model.EndpointRecord, now string) ([]any, error) {
	// Normalize a copy: the caller's nested slices are left alone.
	r.Backend.Workloads = slices.Clone(r.Backend.Workloads)
	for i := range r.Backend.Workloads {
		r.Backend.Workloads[i].Containers = slices.Clone(r.Backend.Workloads[i].Containers)
	}
	normalizeRecord(&r)
	detail, err := marshalString(r.Detail)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s detail: %w", r.Key, err)
	}
	backend, err := marshalString(r.Backend)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s backend: %w", r.Key, err)
	}
	notes, err := marshalString(r.Notes)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s notes: %w", r.Key, err)
	}
	chain := r.RootChain
	if chain == nil {
		chain = []string{r.SourcePath}
	}
	rootChain, err := marshalString(chain)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s root chain: %w", r.Key, err)
	}
	return []any{
		sql.Named("key", r.Key),
		sql.Named("cluster", r.Cluster),
		sql.Named("namespace", r.Namespace),
		sql.Named("sourceKind", r.SourceKind),
		sql.Named("sourceName", r.SourceName),
		sql.Named("sourcePath", r.SourcePath),
		sql.Named("type", string(r.Type)),
		sql.Named("address", r.Address),
		sql.Named("addressSource", nullIfEmpty(r.AddressSource)),
		sql.Named("detail", detail),
		sql.Named("backend", backend),
		sql.Named("primaryImage", nullIfEmpty(r.PrimaryImage)),
		sql.Named("notes", notes),
		sql.Named("contextHash", r.ContextHash),
		sql.Named("rootChain", rootChain),
		sql.Named("now", now),
	}, nil
}

// UpsertEndpoints records the endpoints a sync found, in one transaction. New keys are inserted;
// existing ones are updated, revived if they were removed, and queued for a rescan when their
// context hash changed. A new endpoint is not flagged for rescan: never-scanned endpoints come
// first in the queue anyway.
func (d *DB) UpsertEndpoints(ctx context.Context, recs []model.EndpointRecord, now time.Time) (UpsertResult, error) {
	var res UpsertResult
	ts := model.FormatTime(now)
	err := d.tx(ctx, func(q querier) error {
		for _, r := range recs {
			params, err := endpointParams(r, ts)
			if err != nil {
				return err
			}
			var id int64
			var hash string
			err = q.QueryRowContext(ctx, "SELECT id, context_hash FROM endpoints WHERE key=?", r.Key).Scan(&id, &hash)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				if _, err := q.ExecContext(ctx, insertEndpointSQL, params...); err != nil {
					return fmt.Errorf("insert endpoint %s: %w", r.Key, err)
				}
				res.Added++
			case err != nil:
				return fmt.Errorf("look up endpoint %s: %w", r.Key, err)
			default:
				changed := 0
				if hash != r.ContextHash {
					changed = 1
					res.Changed++
				}
				params = append(params, sql.Named("id", id), sql.Named("changed", changed))
				if _, err := q.ExecContext(ctx, updateEndpointSQL, params...); err != nil {
					return fmt.Errorf("update endpoint %s: %w", r.Key, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return UpsertResult{}, fmt.Errorf("upsert endpoints: %w", err)
	}
	return res, nil
}

type listedEndpoint struct {
	id         int64
	key        string
	sourcePath string
	rootChain  []string
	notes      string
}

func listedEndpoints(ctx context.Context, q querier) ([]listedEndpoint, error) {
	rows, err := q.QueryContext(ctx, "SELECT id, key, source_path, root_chain_json, notes_json FROM endpoints WHERE removed_at IS NULL")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []listedEndpoint
	for rows.Next() {
		var e listedEndpoint
		var chain sql.NullString
		if err := rows.Scan(&e.id, &e.key, &e.sourcePath, &chain, &e.notes); err != nil {
			return nil, err
		}
		if chain.String != "" {
			if err := json.Unmarshal([]byte(chain.String), &e.rootChain); err != nil {
				return nil, fmt.Errorf("endpoint %d root_chain_json: %w", e.id, err)
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// reachedThrough reports whether the endpoint came from (or through) one of the root paths.
func (e listedEndpoint) reachedThrough(paths map[string]bool) bool {
	return paths[e.sourcePath] || slices.ContainsFunc(e.rootChain, func(p string) bool { return paths[p] })
}

func set(xs []string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// MarkRemoved marks listed endpoints a sync did not see as removed, except those reached
// through a root that failed to render (their absence proves nothing). It returns how many it
// marked.
func (d *DB) MarkRemoved(ctx context.Context, seenKeys, failedRootPaths []string, now time.Time) (int, error) {
	seen, failed := set(seenKeys), set(failedRootPaths)
	ts := model.FormatTime(now)
	n := 0
	err := d.tx(ctx, func(q querier) error {
		eps, err := listedEndpoints(ctx, q)
		if err != nil {
			return err
		}
		for _, e := range eps {
			if seen[e.key] || e.reachedThrough(failed) {
				continue
			}
			if _, err := q.ExecContext(ctx, "UPDATE endpoints SET removed_at=? WHERE id=?", ts, e.id); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("mark removed endpoints: %w", err)
	}
	return n, nil
}

// StaleNotePrefix starts the note NoteStale adds; a newer stale note replaces older ones.
const StaleNotePrefix = "stale: "

// NoteStale appends note to listed endpoints reached through rootPaths that the sync did not
// see, replacing earlier notes that start with StaleNotePrefix. It returns how many endpoints it
// noted.
func (d *DB) NoteStale(ctx context.Context, seenKeys, rootPaths []string, note string) (int, error) {
	if len(rootPaths) == 0 {
		return 0, nil
	}
	seen, paths := set(seenKeys), set(rootPaths)
	n := 0
	err := d.tx(ctx, func(q querier) error {
		eps, err := listedEndpoints(ctx, q)
		if err != nil {
			return err
		}
		for _, e := range eps {
			if seen[e.key] || !e.reachedThrough(paths) {
				continue
			}
			var notes []string
			if err := json.Unmarshal([]byte(e.notes), &notes); err != nil {
				return fmt.Errorf("endpoint %d notes_json: %w", e.id, err)
			}
			kept := []string{}
			for _, x := range notes {
				if !strings.HasPrefix(x, StaleNotePrefix) {
					kept = append(kept, x)
				}
			}
			kept = append(kept, note)
			js, err := marshalString(kept)
			if err != nil {
				return err
			}
			if _, err := q.ExecContext(ctx, "UPDATE endpoints SET notes_json=? WHERE id=?", js, e.id); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("note stale endpoints: %w", err)
	}
	return n, nil
}
