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
const endpointColumns = `id, key, origin, cluster, namespace, source_kind, source_name, source_path, type, address,
  address_source, detail_json, backend_json, primary_image, notes_json, context_hash, root_chain_json,
  current_scan_id, first_seen, last_seen, removed_at, next_scan_at, needs_rescan, last_scanned_at, scan_failures, repo`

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
		repo                               sql.NullString
		needsRescan                        int64
	)
	dest := append([]any{
		&r.ID, &r.Key, &r.Origin, &r.Cluster, &r.Namespace, &r.SourceKind, &r.SourceName, &r.SourcePath, &r.Type, &r.Address,
		&addressSource, &detail, &backend, &primaryImage, &notes, &r.ContextHash, &rootChain,
		&currentScan, &r.FirstSeen, &r.LastSeen, &removedAt, &nextScanAt, &needsRescan, &lastScanned, &r.ScanFailures, &repo,
	}, extra...)
	if err := s.Scan(dest...); err != nil {
		return r, err
	}
	r.AddressSource = addressSource.String
	r.PrimaryImage = primaryImage.String
	r.Repo = repo.String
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
    (key, origin, cluster, namespace, source_kind, source_name, source_path, type, address, address_source,
     detail_json, backend_json, primary_image, notes_json, context_hash, root_chain_json, repo, first_seen, last_seen)
    VALUES (@key, @origin, @cluster, @namespace, @sourceKind, @sourceName, @sourcePath, @type, @address, @addressSource,
     @detail, @backend, @primaryImage, @notes, @contextHash, @rootChain, @repo, @now, @now)`

const updateEndpointSQL = `UPDATE endpoints SET
    cluster=@cluster, namespace=@namespace, source_kind=@sourceKind, source_name=@sourceName,
    source_path=@sourcePath, type=@type, address=@address, address_source=@addressSource,
    detail_json=@detail, backend_json=@backend, primary_image=@primaryImage, notes_json=@notes,
    context_hash=@contextHash, root_chain_json=@rootChain, repo=@repo, last_seen=@now, removed_at=NULL,
    needs_rescan = CASE WHEN @changed THEN 1 ELSE needs_rescan END,
    next_scan_at = CASE WHEN @changed THEN @now ELSE next_scan_at END
    WHERE id=@id`

// storedRecord is r as the database stores it: normalized (on a copy: the caller's nested
// slices are left alone), with the root chain defaulting to the source path.
func storedRecord(r model.EndpointRecord) model.EndpointRecord {
	r.Backend.Workloads = slices.Clone(r.Backend.Workloads)
	for i := range r.Backend.Workloads {
		r.Backend.Workloads[i].Containers = slices.Clone(r.Backend.Workloads[i].Containers)
	}
	normalizeRecord(&r)
	if r.RootChain == nil {
		r.RootChain = []string{r.SourcePath}
	}
	if r.Origin == "" {
		r.Origin = model.OriginGitOps
	}
	return r
}

// endpointParams are the named parameters of insertEndpointSQL and updateEndpointSQL for a
// record in its stored form.
func endpointParams(r model.EndpointRecord, now string) ([]any, error) {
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
	rootChain, err := marshalString(r.RootChain)
	if err != nil {
		return nil, fmt.Errorf("endpoint %s root chain: %w", r.Key, err)
	}
	return []any{
		sql.Named("key", r.Key),
		sql.Named("origin", r.Origin),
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
		sql.Named("repo", nullIfEmpty(r.Repo)),
		sql.Named("now", now),
	}, nil
}

// SyncCause identifies the writer of endpoints and the run whose writes are recorded as endpoint
// events. The zero value is the GitOps sync without a recorded run.
type SyncCause struct {
	RunID  int64
	Commit string
	// RepoCommits is set by a multi-repository sync: the commit of each repository it rendered.
	// An event about an endpoint carries its repository's commit (none when the repository was
	// not rendered) instead of Commit.
	RepoCommits map[string]string
	// Origin is the origin of the endpoints the writer owns: it writes them, and its MarkRemoved
	// and NoteStale only touch them. Empty means model.OriginGitOps.
	Origin string
	// Source is the events' source; empty means model.EventSourceSync.
	Source string
}

// ExternalCause is the cause of the external endpoints' reconcile at a Topology commit.
func ExternalCause(topologyCommit string) SyncCause {
	return SyncCause{Commit: topologyCommit, Origin: model.OriginExternal, Source: model.EventSourceExternal}
}

func (c SyncCause) origin() string {
	if c.Origin == "" {
		return model.OriginGitOps
	}
	return c.Origin
}

// event attributes e, about an endpoint of repository repo, to the cause.
func (c SyncCause) event(e Event, repo string) Event {
	e.Source = c.Source
	if e.Source == "" {
		e.Source = model.EventSourceSync
	}
	if c.RunID != 0 {
		id := c.RunID
		e.SyncRunID = &id
	}
	e.Commit = c.Commit
	if c.RepoCommits != nil {
		e.Commit = c.RepoCommits[repo]
	}
	e.Repo = repo
	return e
}

// UpsertEndpoints is UpsertEndpointsFor without a recorded cause.
func (d *DB) UpsertEndpoints(ctx context.Context, recs []model.EndpointRecord, now time.Time) (UpsertResult, error) {
	return d.UpsertEndpointsFor(ctx, SyncCause{}, recs, now)
}

// UpsertEndpointsFor records the endpoints a sync found, in one transaction. New keys are
// inserted; existing ones are updated, revived if they were removed, and queued for a rescan
// when their context hash changed. A new endpoint is not flagged for rescan: never-scanned
// endpoints come first in the queue anyway. Each new, revived or changed endpoint gets an event
// attributed to cause, in the same transaction; an endpoint written unchanged gets none.
// Records take the cause's origin; a record of another origin, or a key that an endpoint of
// another origin holds, is an error.
func (d *DB) UpsertEndpointsFor(ctx context.Context, cause SyncCause, recs []model.EndpointRecord, now time.Time) (UpsertResult, error) {
	var res UpsertResult
	ts := model.FormatTime(now)
	origin := cause.origin()
	err := d.tx(ctx, func(q querier) error {
		for _, in := range recs {
			if in.Origin == "" {
				in.Origin = origin
			}
			if in.Origin != origin {
				return fmt.Errorf("endpoint %s: origin %s written as %s", in.Key, in.Origin, origin)
			}
			r := storedRecord(in)
			params, err := endpointParams(r, ts)
			if err != nil {
				return err
			}
			old, err := scanEndpoint(q.QueryRowContext(ctx, "SELECT "+endpointColumns+" FROM endpoints WHERE key=?", r.Key))
			switch {
			case errors.Is(err, sql.ErrNoRows):
				ins, err := q.ExecContext(ctx, insertEndpointSQL, params...)
				if err != nil {
					return fmt.Errorf("insert endpoint %s: %w", r.Key, err)
				}
				id, err := ins.LastInsertId()
				if err != nil {
					return fmt.Errorf("insert endpoint %s: %w", r.Key, err)
				}
				res.Added++
				err = AppendEvent(ctx, q, cause.event(Event{
					At: now, Kind: model.EventAdded, EndpointKey: r.Key, EndpointID: &id,
					Summary: "added: " + r.Address, Changes: addedChanges(r),
				}, r.Repo))
				if err != nil {
					return err
				}
			case err != nil:
				return fmt.Errorf("look up endpoint %s: %w", r.Key, err)
			case old.Origin != origin:
				return fmt.Errorf("endpoint %s belongs to %s, not %s", r.Key, old.Origin, origin)
			default:
				changed := 0
				if old.ContextHash != r.ContextHash {
					changed = 1
					res.Changed++
				}
				params = append(params, sql.Named("id", old.ID), sql.Named("changed", changed))
				if _, err := q.ExecContext(ctx, updateEndpointSQL, params...); err != nil {
					return fmt.Errorf("update endpoint %s: %w", r.Key, err)
				}
				if err := recordUpdate(ctx, q, cause, old, r, now); err != nil {
					return err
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

// recordUpdate appends the revived or changed event of an endpoint a sync wrote again, if
// anything about it changed.
func recordUpdate(ctx context.Context, q querier, cause SyncCause, old model.EndpointRow, r model.EndpointRecord, now time.Time) error {
	changes, err := diffRecords(old.EndpointRecord, r)
	if err != nil {
		return fmt.Errorf("diff endpoint %s: %w", r.Key, err)
	}
	kind, prefix := model.EventChanged, "changed"
	if old.RemovedAt != nil {
		kind, prefix = model.EventRevived, "revived"
	} else if len(changes) == 0 {
		return nil
	}
	id := old.ID
	return AppendEvent(ctx, q, cause.event(Event{
		At: now, Kind: kind, EndpointKey: r.Key, EndpointID: &id, Summary: changeSummary(prefix, changes), Changes: changes,
	}, r.Repo))
}

type listedEndpoint struct {
	id         int64
	key        string
	repo       string
	address    string
	sourcePath string
	rootChain  []string
	notes      string
}

// listedEndpoints are the listed endpoints of one origin.
func listedEndpoints(ctx context.Context, q querier, origin string) ([]listedEndpoint, error) {
	rows, err := q.QueryContext(ctx,
		"SELECT id, key, coalesce(repo, ''), address, source_path, root_chain_json, notes_json FROM endpoints WHERE removed_at IS NULL AND origin = ?", origin)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []listedEndpoint
	for rows.Next() {
		var e listedEndpoint
		var chain sql.NullString
		if err := rows.Scan(&e.id, &e.key, &e.repo, &e.address, &e.sourcePath, &chain, &e.notes); err != nil {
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

// Kept are the listed endpoints a sync keeps although it did not see them: their absence proves
// nothing.
type Kept struct {
	// Repos are repositories that could not be fetched or rendered: all their endpoints are kept.
	Repos []string
	// Roots are the root paths that failed to render, per repository ("" in the
	// single-repository form): endpoints reached through one of them are kept.
	Roots map[string][]string
}

func (k Kept) matcher() func(listedEndpoint) bool {
	repos := set(k.Repos)
	roots := make(map[string]map[string]bool, len(k.Roots))
	for repo, paths := range k.Roots {
		roots[repo] = set(paths)
	}
	return func(e listedEndpoint) bool {
		return repos[e.repo] || (roots[e.repo] != nil && e.reachedThrough(roots[e.repo]))
	}
}

// MarkRemoved is MarkRemovedFor without a recorded cause.
func (d *DB) MarkRemoved(ctx context.Context, seenKeys, failedRootPaths []string, now time.Time) (int, error) {
	return d.MarkRemovedFor(ctx, SyncCause{}, seenKeys, failedRootPaths, now)
}

// MarkRemovedFor marks listed endpoints of the cause's origin that a sync did not see as
// removed, except those reached through a root that failed to render (their absence proves
// nothing), with a removed event each attributed to cause. It returns how many it marked. The
// root paths are those of the single-repository form; see MarkRemovedKept.
func (d *DB) MarkRemovedFor(ctx context.Context, cause SyncCause, seenKeys, failedRootPaths []string, now time.Time) (int, error) {
	return d.MarkRemovedKept(ctx, cause, seenKeys, Kept{Roots: map[string][]string{"": failedRootPaths}}, now)
}

// MarkRemovedKept marks listed endpoints of the cause's origin that a sync did not see as
// removed, except the kept ones, with a removed event each attributed to cause. It returns how
// many it marked.
func (d *DB) MarkRemovedKept(ctx context.Context, cause SyncCause, seenKeys []string, kept Kept, now time.Time) (int, error) {
	seen, keep := set(seenKeys), kept.matcher()
	ts := model.FormatTime(now)
	n := 0
	err := d.tx(ctx, func(q querier) error {
		eps, err := listedEndpoints(ctx, q, cause.origin())
		if err != nil {
			return err
		}
		for _, e := range eps {
			if seen[e.key] || keep(e) {
				continue
			}
			if _, err := q.ExecContext(ctx, "UPDATE endpoints SET removed_at=? WHERE id=?", ts, e.id); err != nil {
				return err
			}
			id := e.id
			err := AppendEvent(ctx, q, cause.event(Event{
				At: now, Kind: model.EventRemoved, EndpointKey: e.key, EndpointID: &id, Summary: "removed: " + e.address,
			}, e.repo))
			if err != nil {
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

// NoteStale is NoteStaleFor without a recorded cause.
func (d *DB) NoteStale(ctx context.Context, seenKeys, rootPaths []string, note string, now time.Time) (int, error) {
	return d.NoteStaleFor(ctx, SyncCause{}, seenKeys, rootPaths, note, now)
}

// NoteStaleFor appends note to listed endpoints of the cause's origin reached through rootPaths
// (of the single-repository form) that the sync did not see, replacing earlier notes that start
// with StaleNotePrefix. An endpoint whose notes this changes gets a changed event at now,
// attributed to cause. It returns how many endpoints it noted.
func (d *DB) NoteStaleFor(ctx context.Context, cause SyncCause, seenKeys, rootPaths []string, note string, now time.Time) (int, error) {
	if len(rootPaths) == 0 {
		return 0, nil
	}
	return d.NoteStaleKept(ctx, cause, seenKeys, Kept{Roots: map[string][]string{"": rootPaths}}, note, now)
}

// NoteStaleKept is NoteStaleFor for the kept endpoints of a sync (see Kept).
func (d *DB) NoteStaleKept(ctx context.Context, cause SyncCause, seenKeys []string, kept Kept, note string, now time.Time) (int, error) {
	seen, match := set(seenKeys), kept.matcher()
	n := 0
	err := d.tx(ctx, func(q querier) error {
		eps, err := listedEndpoints(ctx, q, cause.origin())
		if err != nil {
			return err
		}
		for _, e := range eps {
			if seen[e.key] || !match(e) {
				continue
			}
			var notes []string
			if err := json.Unmarshal([]byte(e.notes), &notes); err != nil {
				return fmt.Errorf("endpoint %d notes_json: %w", e.id, err)
			}
			updated := []string{}
			for _, x := range notes {
				if !strings.HasPrefix(x, StaleNotePrefix) {
					updated = append(updated, x)
				}
			}
			updated = append(updated, note)
			js, err := marshalString(updated)
			if err != nil {
				return err
			}
			if _, err := q.ExecContext(ctx, "UPDATE endpoints SET notes_json=? WHERE id=?", js, e.id); err != nil {
				return err
			}
			if !slices.Equal(notes, updated) {
				id := e.id
				changes := []model.FieldChange{change("notes", nonNil(notes), updated)}
				err := AppendEvent(ctx, q, cause.event(Event{
					At: now, Kind: model.EventChanged, EndpointKey: e.key, EndpointID: &id,
					Summary: changeSummary("changed", changes), Changes: changes,
				}, e.repo))
				if err != nil {
					return err
				}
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
