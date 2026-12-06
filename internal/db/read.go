package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/search"
)

// latestRunID is the latest finished sync run, or 0 when there is none.
func latestRunID(ctx context.Context, q querier) (int64, error) {
	var id int64
	err := q.QueryRowContext(ctx, "SELECT id FROM sync_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1").Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

func header(ctx context.Context, q querier, now time.Time) (model.InventoryHeader, error) {
	var h model.InventoryHeader
	var err error
	if h.ScanDisabled, err = getState(ctx, q, StateScanDisabled); err != nil {
		return h, err
	}
	var commit, finished sql.NullString
	err = q.QueryRowContext(ctx, "SELECT commit_sha, finished_at FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1").
		Scan(&commit, &finished)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return h, err
	default:
		h.CommitSha, h.SyncedAt = commit.String, finished.String
	}
	var scanned, queued, notScannable, external sql.NullInt64
	err = q.QueryRowContext(ctx, `SELECT count(*) AS total,
              sum(current_scan_id IS NOT NULL) AS scanned,
              sum(primary_image IS NOT NULL AND (next_scan_at IS NULL OR next_scan_at <= ?)) AS queued,
              sum(CASE WHEN origin = 'external' THEN current_scan_id IS NULL ELSE primary_image IS NULL END) AS not_scannable,
              sum(origin = 'external') AS external
       FROM endpoints WHERE removed_at IS NULL`, model.FormatTime(now)).Scan(&h.Total, &scanned, &queued, &notScannable, &external)
	if err != nil {
		return h, err
	}
	h.Scanned, h.Queued, h.NotScannable = int(scanned.Int64), int(queued.Int64), int(notScannable.Int64)
	h.External = int(external.Int64)
	run, err := latestRunID(ctx, q)
	if err != nil {
		return h, err
	}
	if run != 0 {
		if err := q.QueryRowContext(ctx, "SELECT count(*) c FROM render_errors WHERE sync_run_id=?", run).Scan(&h.RenderErrors); err != nil {
			return h, err
		}
	}
	repo, err := getState(ctx, q, StateRepoURL)
	if err != nil {
		return h, err
	}
	if repo != nil {
		h.RepoURL = *repo
	}
	if h.Repos, err = latestRepos(ctx, q); err != nil {
		return h, err
	}
	return h, nil
}

func components(ctx context.Context, q querier) (map[int64][]model.Component, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.endpoint_id, c.container, c.name, c.display_name, c.version, c.role, c.evidence,
         c.confidence, c.unverified
       FROM components c JOIN endpoints e ON e.current_scan_id = c.scan_id
       WHERE e.removed_at IS NULL ORDER BY c.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64][]model.Component{}
	for rows.Next() {
		var (
			epID       int64
			c          model.Component
			version    sql.NullString
			unverified int64
		)
		if err := rows.Scan(&epID, &c.Container, &c.Name, &c.DisplayName, &version, &c.Role, &c.Evidence, &c.Confidence, &unverified); err != nil {
			return nil, err
		}
		c.Version = strPtr(version)
		c.Unverified = unverified != 0
		out[epID] = append(out[epID], c)
	}
	return out, rows.Err()
}

type rootInfo struct {
	origin model.RootOrigin
	parent string
}

// rootKey identifies a root path of a repository ("" in the single-repository form).
func rootKey(repo, path string) string { return repo + "\x00" + path }

// latestRoots are the roots of the latest finished sync run, by rootKey.
func latestRoots(ctx context.Context, q querier) (map[string]rootInfo, error) {
	out := map[string]rootInfo{}
	run, err := latestRunID(ctx, q)
	if err != nil || run == 0 {
		return out, err
	}
	rows, err := q.QueryContext(ctx, "SELECT path, origin, parent, coalesce(repo, '') FROM roots WHERE sync_run_id=?", run)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var path, origin, repo string
		var parent sql.NullString
		if err := rows.Scan(&path, &origin, &parent, &repo); err != nil {
			return nil, err
		}
		if _, ok := out[rootKey(repo, path)]; !ok {
			out[rootKey(repo, path)] = rootInfo{origin: model.RootOrigin(origin), parent: parent.String}
		}
	}
	return out, rows.Err()
}

// ListEndpointViews returns every listed (not removed) endpoint with its current scan, sorted by
// cluster, namespace and address.
func (d *DB) ListEndpointViews(ctx context.Context) ([]model.EndpointView, error) {
	views, err := listEndpointViews(ctx, d.sql)
	if err != nil {
		return nil, fmt.Errorf("list endpoints: %w", err)
	}
	return views, nil
}

func listEndpointViews(ctx context.Context, q querier) ([]model.EndpointView, error) {
	type extra struct {
		summary, finished, model, digests, lastFailed sql.NullString
	}
	rows, err := q.QueryContext(ctx, `SELECT `+prefixed("e")+`, s.summary, s.finished_at, s.model, s.digests_json,
         (SELECT f.error FROM scans f WHERE f.endpoint_id = e.id AND f.status = 'failed' ORDER BY f.id DESC LIMIT 1)
       FROM endpoints e LEFT JOIN scans s ON s.id = e.current_scan_id
       WHERE e.removed_at IS NULL`)
	if err != nil {
		return nil, err
	}
	var views []model.EndpointView
	var extras []extra
	for rows.Next() {
		var x extra
		r, err := scanEndpoint(rows, &x.summary, &x.finished, &x.model, &x.digests, &x.lastFailed)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		views = append(views, model.EndpointView{EndpointRow: r})
		extras = append(extras, x)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	comps, err := components(ctx, q)
	if err != nil {
		return nil, err
	}
	roots, err := latestRoots(ctx, q)
	if err != nil {
		return nil, err
	}
	for i := range views {
		v, x := &views[i], extras[i]
		v.Summary = strPtr(x.summary)
		v.ScannedAt = strPtr(x.finished)
		v.Model = strPtr(x.model)
		v.Digests = map[string]string{}
		if x.digests.String != "" {
			if err := json.Unmarshal([]byte(x.digests.String), &v.Digests); err != nil {
				return nil, fmt.Errorf("endpoint %d digests_json: %w", v.ID, err)
			}
		}
		v.Scanned = v.CurrentScanID != nil
		if v.ScanFailures > 0 {
			v.LastScanError = strPtr(x.lastFailed)
		}
		v.Components = nonNil(comps[v.ID])
		if root, ok := roots[rootKey(v.Repo, v.SourcePath)]; ok {
			v.RootOrigin = root.origin
			v.RootParent = root.parent
		}
	}
	sort.SliceStable(views, func(i, j int) bool {
		a, b := &views[i], &views[j]
		if c := jscompat.LocaleCompare(a.Cluster, b.Cluster); c != 0 {
			return c < 0
		}
		if c := jscompat.LocaleCompare(a.Namespace, b.Namespace); c != 0 {
			return c < 0
		}
		return jscompat.LocaleCompare(a.Address, b.Address) < 0
	})
	return nonNil(views), nil
}

// attachEOLStatuses fills the EOLStatuses of views from the stored end-of-life evaluations.
func attachEOLStatuses(ctx context.Context, q querier, views []model.EndpointView) error {
	byID := map[int64][]string{}
	err := scanAll(ctx, q, "SELECT DISTINCT endpoint_id, status FROM eol_evaluations ORDER BY endpoint_id, status", nil, func(s scanner) error {
		var id int64
		var status string
		if err := s.Scan(&id, &status); err != nil {
			return err
		}
		byID[id] = append(byID[id], status)
		return nil
	})
	if err != nil {
		return fmt.Errorf("eol statuses: %w", err)
	}
	for i := range views {
		views[i].EOLStatuses = byID[views[i].ID]
	}
	return nil
}

// uniqSorted dedupes and sorts in JavaScript's default sort order.
func uniqSorted(xs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	slices.SortFunc(out, jscompat.Compare)
	return out
}

func latestRenderErrors(ctx context.Context, q querier) ([]model.RenderError, error) {
	out := []model.RenderError{}
	run, err := latestRunID(ctx, q)
	if err != nil || run == 0 {
		return out, err
	}
	rows, err := q.QueryContext(ctx,
		"SELECT cluster, namespace, path, stage, object, message, coalesce(repo, '') FROM render_errors WHERE sync_run_id=? ORDER BY id", run)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var e model.RenderError
		var object sql.NullString
		if err := rows.Scan(&e.Cluster, &e.Namespace, &e.Path, &e.Stage, &object, &e.Message, &e.Repo); err != nil {
			return nil, err
		}
		e.Object = object.String
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetInventory answers an inventory query: the filtered, searched endpoints in three verdicts,
// the coverage header (queued counts endpoints due at now), the facets of all listed endpoints
// and the sources missing from the latest sync.
func (d *DB) GetInventory(ctx context.Context, p model.InventoryParams, now time.Time) (model.InventoryResult, error) {
	var res model.InventoryResult
	all, err := listEndpointViews(ctx, d.sql)
	if err != nil {
		return res, fmt.Errorf("inventory: %w", err)
	}
	var clusters, namespaces, types, software, repos []string
	filtered := []model.EndpointView{}
	for i := range all {
		r := &all[i]
		clusters = append(clusters, r.Cluster)
		namespaces = append(namespaces, r.Namespace)
		types = append(types, string(r.Type))
		if r.Repo != "" {
			repos = append(repos, r.Repo)
		}
		for _, c := range r.Components {
			software = append(software, c.Name)
		}
		if (p.Cluster == "" || r.Cluster == p.Cluster) && (p.Namespace == "" || r.Namespace == p.Namespace) &&
			(p.Type == "" || string(r.Type) == p.Type) && (p.Origin == "" || r.Origin == p.Origin) && (p.Repo == "" || r.Repo == p.Repo) {
			filtered = append(filtered, *r)
		}
	}
	res.Facets = model.Facets{
		Clusters:   uniqSorted(clusters),
		Namespaces: uniqSorted(namespaces),
		Types:      uniqSorted(types),
		Software:   uniqSorted(software),
	}
	if len(repos) > 0 {
		res.Facets.Repos = uniqSorted(repos)
	}
	parsed := search.ParseQueryFor(p.Q, len(repos) > 0)
	if search.HasFilter(parsed, search.FilterEOL) {
		if err := attachEOLStatuses(ctx, d.sql, filtered); err != nil {
			return res, fmt.Errorf("inventory: %w", err)
		}
	}
	found := search.FilterViews(filtered, parsed)
	res.Query = model.QueryView{Text: parsed.Text, Components: parsed.Components, Filters: parsed.Filters, Unidentified: found.Unidentified}
	res.Rows, res.VersionUnknown, res.NotChecked = found.Matches, found.VersionUnknown, found.NotChecked
	if res.Header, err = header(ctx, d.sql, now); err != nil {
		return res, fmt.Errorf("inventory header: %w", err)
	}
	if res.Missing, err = latestRenderErrors(ctx, d.sql); err != nil {
		return res, fmt.Errorf("inventory render errors: %w", err)
	}
	return res, nil
}

// GetStatus returns the status page: the last 20 sync runs, the latest finished run's roots and
// render errors, failing scans, the first 20 queued endpoints at now and the worker state.
func (d *DB) GetStatus(ctx context.Context, now time.Time) (model.StatusView, error) {
	st, err := d.status(ctx, now)
	if err != nil {
		return st, fmt.Errorf("status: %w", err)
	}
	return st, nil
}

func (d *DB) status(ctx context.Context, now time.Time) (model.StatusView, error) {
	q := d.sql
	st := model.StatusView{
		SyncRuns: []model.SyncRunView{}, Roots: []model.RootSummary{}, FailedScans: []model.FailedScan{}, Queue: []model.QueueEntry{},
	}
	if err := scanAll(ctx, q, "SELECT id, commit_sha, started_at, finished_at, status, roots_ok, roots_failed, error FROM sync_runs ORDER BY id DESC LIMIT 20",
		nil, func(s scanner) error {
			var r model.SyncRunView
			var finished, errMsg sql.NullString
			if err := s.Scan(&r.ID, &r.CommitSha, &r.StartedAt, &finished, &r.Status, &r.RootsOK, &r.RootsFailed, &errMsg); err != nil {
				return err
			}
			r.FinishedAt, r.Error = strPtr(finished), strPtr(errMsg)
			st.SyncRuns = append(st.SyncRuns, r)
			return nil
		}); err != nil {
		return st, err
	}
	for i := range st.SyncRuns {
		repos, err := syncRunRepos(ctx, q, st.SyncRuns[i].ID)
		if err != nil {
			return st, err
		}
		st.SyncRuns[i].Repos = repos
	}
	run, err := latestRunID(ctx, q)
	if err != nil {
		return st, err
	}
	if run != 0 {
		if err := scanAll(ctx, q, "SELECT cluster, namespace, path, origin, parent, status, coalesce(repo, '') FROM roots WHERE sync_run_id=? ORDER BY id",
			[]any{run}, func(s scanner) error {
				var r model.RootSummary
				var parent sql.NullString
				if err := s.Scan(&r.Cluster, &r.Namespace, &r.Path, &r.Origin, &parent, &r.Status, &r.Repo); err != nil {
					return err
				}
				r.Parent = parent.String
				st.Roots = append(st.Roots, r)
				return nil
			}); err != nil {
			return st, err
		}
	}
	if st.RenderErrors, err = latestRenderErrors(ctx, q); err != nil {
		return st, err
	}
	if err := scanAll(ctx, q, `SELECT e.key, e.scan_failures, s.error, s.finished_at FROM endpoints e
         JOIN scans s ON s.id = (SELECT max(id) FROM scans WHERE endpoint_id = e.id AND status = 'failed')
         WHERE e.removed_at IS NULL AND e.scan_failures > 0 ORDER BY s.finished_at DESC`,
		nil, func(s scanner) error {
			var f model.FailedScan
			var errMsg, at sql.NullString
			if err := s.Scan(&f.Key, &f.Failures, &errMsg, &at); err != nil {
				return err
			}
			f.Error, f.At = errMsg.String, at.String
			st.FailedScans = append(st.FailedScans, f)
			return nil
		}); err != nil {
		return st, err
	}
	queue, err := d.PeekQueue(ctx, now, 20)
	if err != nil {
		return st, err
	}
	for _, e := range queue {
		reason := model.QueueStale
		switch {
		case e.CurrentScanID == nil:
			reason = model.QueueNever
		case e.NeedsRescan:
			reason = model.QueueChanged
		}
		st.Queue = append(st.Queue, model.QueueEntry{Key: e.Key, Reason: reason})
	}
	for key, dst := range map[string]**string{
		StateScanDisabled:     &st.ScanDisabled,
		StateRateLimitedUntil: &st.RateLimitedUntil,
		StateLastSyncError:    &st.LastSyncError,
	} {
		if *dst, err = getState(ctx, q, key); err != nil {
			return st, err
		}
	}
	target, err := getState(ctx, q, StateBackupTarget)
	if err != nil {
		return st, err
	}
	if target != nil && *target != "" {
		b := &model.BackupStatus{Target: *target}
		if b.LastOK, err = getState(ctx, q, StateBackupLastOK); err != nil {
			return st, err
		}
		if b.LastError, err = getState(ctx, q, StateBackupLastError); err != nil {
			return st, err
		}
		st.Backup = b
	}
	if st.External, err = externalLastRun(ctx, q); err != nil {
		return st, err
	}
	return st, nil
}

// scanAll runs a query and calls fn for each row.
func scanAll(ctx context.Context, q querier, query string, args []any, fn func(scanner) error) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
