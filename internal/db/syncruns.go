package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Keys of the worker_state table.
const (
	// StateRepoURL is the GitOps repository URL of the latest sync (for source links), in the
	// single-repository form; a multi-repository sync records its repositories with the run
	// (RecordSyncRunRepos) and clears it.
	StateRepoURL = "repo_url"
	// StateScanDisabled says why scanning is off (no NRP key or model), when it is.
	StateScanDisabled = "scan_disabled"
	// StateRateLimitedUntil is when the model API's rate limit ends, while it lasts.
	StateRateLimitedUntil = "rate_limited_until"
	// StateLastSyncError is "<time> <message>" of a failure before a sync run was recorded.
	StateLastSyncError = "last_sync_error"
	// StateBackupTarget describes where backups go; set while backups are configured.
	StateBackupTarget = "backup_target"
	// StateBackupLastOK is the time of the last good backup.
	StateBackupLastOK = "backup_last_ok"
	// StateBackupLastError is "<time> <message>" of the last failed backup.
	StateBackupLastError = "backup_last_error"
)

// Sync run statuses.
const (
	SyncRunning = "running"
	SyncOK      = "ok"
	SyncFailed  = "failed"
)

// StartSyncRun records the start of a sync and returns its id.
func (d *DB) StartSyncRun(ctx context.Context, commitSha, configHash string, now time.Time) (int64, error) {
	res, err := d.sql.ExecContext(ctx, "INSERT INTO sync_runs (commit_sha, config_hash, started_at) VALUES (?, ?, ?)",
		commitSha, configHash, model.FormatTime(now))
	if err != nil {
		return 0, fmt.Errorf("start sync run: %w", err)
	}
	return res.LastInsertId()
}

// SyncRunResult is how a sync run ended.
type SyncRunResult struct {
	// Status is SyncOK or SyncFailed.
	Status      string
	RootsOK     int
	RootsFailed int
	// Error is empty when there is none (stored as NULL).
	Error string
}

// FinishSyncRun records the end of a sync run.
func (d *DB) FinishSyncRun(ctx context.Context, id int64, r SyncRunResult, now time.Time) error {
	_, err := d.sql.ExecContext(ctx, "UPDATE sync_runs SET status=?, roots_ok=?, roots_failed=?, error=?, finished_at=? WHERE id=?",
		r.Status, r.RootsOK, r.RootsFailed, nullIfEmpty(r.Error), model.FormatTime(now), id)
	if err != nil {
		return fmt.Errorf("finish sync run %d: %w", id, err)
	}
	return nil
}

// LastSync is the latest successful sync run.
type LastSync struct {
	ID          int64
	CommitSha   string
	ConfigHash  string
	RootsFailed int
	FinishedAt  string
	// Unrendered counts the repositories of a multi-repository run that were fetched but could
	// not be staged or rendered: the next sync renders again whatever the commits.
	Unrendered int
}

// LastSuccessfulSync returns the latest sync run with status ok, or nil when there is none.
func (d *DB) LastSuccessfulSync(ctx context.Context) (*LastSync, error) {
	var s LastSync
	var finished sql.NullString
	err := d.sql.QueryRowContext(ctx,
		`SELECT id, commit_sha, config_hash, roots_failed, finished_at,
           (SELECT count(*) FROM sync_run_repos r WHERE r.sync_run_id = sync_runs.id AND r.commit_sha IS NOT NULL AND r.rendered = 0)
         FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1`).
		Scan(&s.ID, &s.CommitSha, &s.ConfigHash, &s.RootsFailed, &finished, &s.Unrendered)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("last successful sync: %w", err)
	}
	s.FinishedAt = finished.String
	return &s, nil
}

// RecordRoots stores the render roots of a sync run.
func (d *DB) RecordRoots(ctx context.Context, runID int64, roots []model.RootSummary) error {
	err := d.tx(ctx, func(q querier) error {
		for _, r := range roots {
			_, err := q.ExecContext(ctx,
				"INSERT INTO roots (sync_run_id, cluster, namespace, path, origin, parent, status, repo) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
				runID, r.Cluster, r.Namespace, r.Path, string(r.Origin), nullIfEmpty(r.Parent), r.Status, nullIfEmpty(r.Repo))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("record roots of sync run %d: %w", runID, err)
	}
	return nil
}

// RecordRenderErrors stores the render errors of a sync run.
func (d *DB) RecordRenderErrors(ctx context.Context, runID int64, errs []model.RenderError) error {
	err := d.tx(ctx, func(q querier) error {
		for _, e := range errs {
			_, err := q.ExecContext(ctx,
				"INSERT INTO render_errors (sync_run_id, cluster, namespace, path, stage, object, message, repo) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
				runID, e.Cluster, e.Namespace, e.Path, e.Stage, nullIfEmpty(e.Object), e.Message, nullIfEmpty(e.Repo))
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("record render errors of sync run %d: %w", runID, err)
	}
	return nil
}

// RecordSyncRunRepos stores the repositories a multi-repository sync run fetched, in config
// order, replacing what was recorded for the run. A repository's Commit is empty when it could
// not be fetched.
func (d *DB) RecordSyncRunRepos(ctx context.Context, runID int64, repos []model.RepoState) error {
	err := d.tx(ctx, func(q querier) error {
		if _, err := q.ExecContext(ctx, "DELETE FROM sync_run_repos WHERE sync_run_id=?", runID); err != nil {
			return err
		}
		for i, r := range repos {
			var includes any
			if len(r.Includes) > 0 {
				js, err := marshalString(r.Includes)
				if err != nil {
					return err
				}
				includes = js
			}
			_, err := q.ExecContext(ctx,
				"INSERT INTO sync_run_repos (sync_run_id, position, name, url, branch, commit_sha, error, includes_json, rendered) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
				runID, i, r.Name, r.URL, r.Branch, nullIfEmpty(r.Commit), nullIfEmpty(r.Error), includes, r.Rendered)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("record repositories of sync run %d: %w", runID, err)
	}
	return nil
}

// syncRunRepos returns the repositories of a sync run as recorded: Commit is empty for one that
// could not be fetched. Nil for a single-repository run.
func syncRunRepos(ctx context.Context, q querier, runID int64) ([]model.RepoState, error) {
	var out []model.RepoState
	err := scanAll(ctx, q, "SELECT name, url, branch, commit_sha, error, includes_json, rendered FROM sync_run_repos WHERE sync_run_id=? ORDER BY position",
		[]any{runID}, func(s scanner) error {
			var r model.RepoState
			var commit, errMsg, includes sql.NullString
			if err := s.Scan(&r.Name, &r.URL, &r.Branch, &commit, &errMsg, &includes, &r.Rendered); err != nil {
				return err
			}
			r.Commit, r.Error = commit.String, errMsg.String
			if includes.Valid {
				if err := json.Unmarshal([]byte(includes.String), &r.Includes); err != nil {
					return fmt.Errorf("sync run %d repository %s includes_json: %w", runID, r.Name, err)
				}
			}
			out = append(out, r)
			return nil
		})
	return out, err
}

// latestRepos are the repositories of the latest successful sync run, each with the commit its
// endpoints come from: for a repository that run did not render, the commit of the latest
// successful run that rendered it. Nil when that run is of the single-repository form.
func latestRepos(ctx context.Context, q querier) ([]model.RepoState, error) {
	var run int64
	err := q.QueryRowContext(ctx, "SELECT id FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1").Scan(&run)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	repos, err := syncRunRepos(ctx, q, run)
	if err != nil {
		return nil, err
	}
	for i := range repos {
		if repos[i].Rendered {
			continue
		}
		var commit sql.NullString
		err := q.QueryRowContext(ctx, `SELECT r.commit_sha FROM sync_run_repos r JOIN sync_runs s ON s.id = r.sync_run_id
            WHERE r.name = ? AND r.rendered = 1 AND s.status = 'ok' ORDER BY r.sync_run_id DESC LIMIT 1`, repos[i].Name).Scan(&commit)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		repos[i].Commit = commit.String
	}
	return repos, nil
}

// LatestRepos returns the repositories of the latest successful multi-repository sync (nil for
// the single-repository form), with the commits their endpoints come from.
func (d *DB) LatestRepos(ctx context.Context) ([]model.RepoState, error) {
	repos, err := latestRepos(ctx, d.sql)
	if err != nil {
		return nil, fmt.Errorf("latest repositories: %w", err)
	}
	return repos, nil
}

// LastRepoSources returns the roots and render errors a repository had in the latest
// successful sync run, for a run that keeps the repository's endpoints without rendering it.
func (d *DB) LastRepoSources(ctx context.Context, repo string) ([]model.RootSummary, []model.RenderError, error) {
	var run int64
	err := d.sql.QueryRowContext(ctx, "SELECT id FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1").Scan(&run)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("last sources of %s: %w", repo, err)
	}
	var roots []model.RootSummary
	err = scanAll(ctx, d.sql, "SELECT cluster, namespace, path, origin, parent, status FROM roots WHERE sync_run_id=? AND repo=? ORDER BY id",
		[]any{run, repo}, func(s scanner) error {
			r := model.RootSummary{Repo: repo}
			var parent sql.NullString
			if err := s.Scan(&r.Cluster, &r.Namespace, &r.Path, &r.Origin, &parent, &r.Status); err != nil {
				return err
			}
			r.Parent = parent.String
			roots = append(roots, r)
			return nil
		})
	if err != nil {
		return nil, nil, fmt.Errorf("last roots of %s: %w", repo, err)
	}
	var errs []model.RenderError
	err = scanAll(ctx, d.sql, "SELECT cluster, namespace, path, stage, object, message FROM render_errors WHERE sync_run_id=? AND repo=? ORDER BY id",
		[]any{run, repo}, func(s scanner) error {
			e := model.RenderError{Repo: repo}
			var object sql.NullString
			if err := s.Scan(&e.Cluster, &e.Namespace, &e.Path, &e.Stage, &object, &e.Message); err != nil {
				return err
			}
			e.Object = object.String
			errs = append(errs, e)
			return nil
		})
	if err != nil {
		return nil, nil, fmt.Errorf("last render errors of %s: %w", repo, err)
	}
	return roots, errs, nil
}

// SetState sets a worker_state key.
func (d *DB) SetState(ctx context.Context, key, value string) error {
	_, err := d.sql.ExecContext(ctx,
		"INSERT INTO worker_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	if err != nil {
		return fmt.Errorf("set state %s: %w", key, err)
	}
	return nil
}

// DeleteState clears a worker_state key.
func (d *DB) DeleteState(ctx context.Context, key string) error {
	if _, err := d.sql.ExecContext(ctx, "DELETE FROM worker_state WHERE key=?", key); err != nil {
		return fmt.Errorf("clear state %s: %w", key, err)
	}
	return nil
}

// GetState returns a worker_state value, or nil when the key is unset.
func (d *DB) GetState(ctx context.Context, key string) (*string, error) {
	return getState(ctx, d.sql, key)
}

func getState(ctx context.Context, q querier, key string) (*string, error) {
	var v sql.NullString
	err := q.QueryRowContext(ctx, "SELECT value FROM worker_state WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get state %s: %w", key, err)
	}
	return strPtr(v), nil
}

// DTProject is what the worker last wrote to Dependency-Track for one endpoint project.
type DTProject struct {
	Name     string
	Version  string
	UUID     string
	Hash     string
	PushedAt string
}

// GetDTProject returns the stored Dependency-Track project of that name, or nil.
func (d *DB) GetDTProject(ctx context.Context, name string) (*DTProject, error) {
	p := DTProject{Name: name}
	err := d.sql.QueryRowContext(ctx, "SELECT version, uuid, hash, pushed_at FROM dt_projects WHERE name=?", name).
		Scan(&p.Version, &p.UUID, &p.Hash, &p.PushedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get dt project %s: %w", name, err)
	}
	return &p, nil
}

// SaveDTProject records what was pushed to Dependency-Track for a project (PushedAt is
// ignored: now is stored).
func (d *DB) SaveDTProject(ctx context.Context, p DTProject, now time.Time) error {
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO dt_projects (name, version, uuid, hash, pushed_at) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(name) DO UPDATE SET version=excluded.version, uuid=excluded.uuid, hash=excluded.hash, pushed_at=excluded.pushed_at`,
		p.Name, p.Version, p.UUID, p.Hash, model.FormatTime(now))
	if err != nil {
		return fmt.Errorf("save dt project %s: %w", p.Name, err)
	}
	return nil
}
