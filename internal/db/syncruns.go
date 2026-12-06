package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Keys of the worker_state table.
const (
	// StateRepoURL is the GitOps repository URL of the latest sync (for source links).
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
	CommitSha   string
	ConfigHash  string
	RootsFailed int
	FinishedAt  string
}

// LastSuccessfulSync returns the latest sync run with status ok, or nil when there is none.
func (d *DB) LastSuccessfulSync(ctx context.Context) (*LastSync, error) {
	var s LastSync
	var finished sql.NullString
	err := d.sql.QueryRowContext(ctx,
		"SELECT commit_sha, config_hash, roots_failed, finished_at FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1").
		Scan(&s.CommitSha, &s.ConfigHash, &s.RootsFailed, &finished)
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
				"INSERT INTO roots (sync_run_id, cluster, namespace, path, origin, parent, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
				runID, r.Cluster, r.Namespace, r.Path, string(r.Origin), nullIfEmpty(r.Parent), r.Status)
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
				"INSERT INTO render_errors (sync_run_id, cluster, namespace, path, stage, object, message) VALUES (?, ?, ?, ?, ?, ?, ?)",
				runID, e.Cluster, e.Namespace, e.Path, e.Stage, nullIfEmpty(e.Object), e.Message)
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
