// Package worker runs the inventory's background work against the database: syncing the GitOps
// repository, scanning endpoints, loading the inventory into Dependency-Track and uploading
// backups, each in its own loop until the context ends.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/djw8605/osg-inventory/internal/backup"
	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dtrack"
	"github.com/djw8605/osg-inventory/internal/eol"
	"github.com/djw8605/osg-inventory/internal/external"
	"github.com/djw8605/osg-inventory/internal/livecheck"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/observe"
	"github.com/djw8605/osg-inventory/internal/scan"
)

const (
	digestRefreshEvery = 30 * time.Minute
	digestRefreshLimit = 20
	dtRetryNoSync      = time.Minute
)

// SyncResult is what one sync reports.
type SyncResult struct {
	Skipped bool
	// Fields are logged with sync.done or sync.skipped, as slog key-value pairs.
	Fields []any
}

// SyncFunc runs one sync of the GitOps repository into the database.
type SyncFunc func(ctx context.Context, d *db.DB) (SyncResult, error)

// Worker is the worker process.
type Worker struct {
	Env config.WorkerEnv
	// Sync is the sync step; without it the sync loop does not run.
	Sync SyncFunc
	// Images defaults to registry tools with REGISTRY_AUTH.
	Images scan.ImageTools
	// NewChat builds the model client for a scan; it defaults to the OpenAI-compatible client.
	NewChat func(baseURL, apiKey string) scan.ChatCreate
	// HTTP is used for Dependency-Track and backups.
	HTTP *http.Client
	Log  *slog.Logger
	Now  func() time.Time

	// ObserveCollector queries HTCondor collectors for observe (which uses HTTP for the Pelican
	// directors); it defaults to anonymous golang-htcondor queries.
	ObserveCollector observe.Collector
}

func errMsg(err error) string { return err.Error() }

// Loop calls step until ctx ends, waiting interval between calls, or the delay step returns
// when that is positive. Errors (and panics) go to onError and never stop the loop.
func Loop(ctx context.Context, interval time.Duration, step func(ctx context.Context) (time.Duration, error), onError func(error)) {
	for ctx.Err() == nil {
		delay := interval
		next, err := safeStep(ctx, step)
		if err != nil {
			onError(err)
		} else if next > 0 {
			delay = next
		}
		if ctx.Err() != nil {
			return
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

func safeStep(ctx context.Context, step func(ctx context.Context) (time.Duration, error)) (next time.Duration, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return step(ctx)
}

// PrepareWorkerState is startup housekeeping: it empties the scratch directory (image layouts
// a killed scan left; it may be a mount point, so it is emptied rather than removed) and marks
// sync runs a restart interrupted as failed.
func PrepareWorkerState(ctx context.Context, d *db.DB, tmpDir string, now time.Time) error {
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return fmt.Errorf("scratch directory: %w", err)
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return fmt.Errorf("scratch directory: %w", err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(tmpDir, e.Name())); err != nil {
			return fmt.Errorf("clear scratch directory: %w", err)
		}
	}
	return d.InterruptRunningSyncRuns(ctx, now)
}

// RecordSyncError keeps a failure that happened before a sync run was recorded (git fetch,
// config parse) visible on /status; nil clears it.
func RecordSyncError(ctx context.Context, d *db.DB, err error, now time.Time) error {
	if err == nil {
		return d.DeleteState(ctx, db.StateLastSyncError)
	}
	return d.SetState(ctx, db.StateLastSyncError, model.FormatTime(now)+" "+errMsg(err))
}

func (w *Worker) defaults() {
	if w.Log == nil {
		w.Log = slog.Default()
	}
	if w.Now == nil {
		w.Now = time.Now
	}
	if w.HTTP == nil {
		w.HTTP = &http.Client{}
	}
	if w.Images == nil {
		w.Images = scan.NewRegistryTools(scan.RegistryOptions{AuthFile: w.Env.RegistryAuth, Log: w.Log})
	}
	if w.NewChat == nil {
		w.NewChat = func(base, key string) scan.ChatCreate { return scan.NewChatCreate(base, key, nil) }
	}
}

// Run opens the database, does the startup housekeeping and runs the loops until ctx ends;
// then it waits for the loops to finish and closes the database.
func (w *Worker) Run(ctx context.Context) error {
	w.defaults()
	if err := os.MkdirAll(w.Env.WorkDir, 0o750); err != nil {
		return fmt.Errorf("work directory: %w", err)
	}
	d, err := db.Open(ctx, w.Env.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := PrepareWorkerState(ctx, d, w.Env.TmpDir, w.Now()); err != nil {
		return err
	}
	if w.Env.Backup == nil {
		for _, k := range []string{db.StateBackupTarget, db.StateBackupLastOK, db.StateBackupLastError} {
			if err := d.DeleteState(ctx, k); err != nil {
				return err
			}
		}
	}
	if w.Env.External == nil {
		n, err := external.RemoveAll(ctx, d, w.Now())
		if err != nil {
			return err
		}
		if n > 0 {
			w.Log.Info("external.disabled", "removed", n)
		}
	}

	var wg sync.WaitGroup
	start := func(f func()) {
		wg.Go(f)
	}
	if w.Sync != nil {
		start(func() { Loop(ctx, w.Env.SyncInterval, w.syncStep(d), w.onSyncError(ctx, d)) })
	} else {
		w.Log.Warn("sync.disabled", "reason", "no sync step configured")
	}
	scanStep := w.scanStep(d)
	start(func() {
		Loop(ctx, w.Env.ScanInterval, scanStep, func(err error) { w.Log.Error("scan.error", "error", errMsg(err)) })
	})
	if dt := w.Env.DependencyTrack; dt != nil {
		start(func() {
			Loop(ctx, dt.Interval, w.dtStep(d, dt), func(err error) { w.Log.Error("dt.error", "url", dt.URL, "error", errMsg(err)) })
		})
	}
	if keep := w.Env.EventRetention; keep > 0 {
		start(func() {
			Loop(ctx, eventPruneInterval(keep), w.eventPruneStep(d, keep), func(err error) { w.Log.Error("events.error", "error", errMsg(err)) })
		})
	}
	if lc := w.Env.LiveCheck; lc != nil {
		step := livecheck.Step(d, lc.Interval, livecheck.Deps{
			Prober: &livecheck.Prober{Timeout: lc.Timeout}, Concurrency: lc.Concurrency,
			External: lc.Scope == config.LiveCheckScopeAll, Now: w.Now, Log: w.Log,
		})
		start(func() {
			Loop(ctx, lc.Interval, step, func(err error) {
				if ctx.Err() == nil {
					w.Log.Error("livecheck.error", "error", errMsg(err))
				}
			})
		})
	} else if err := d.DeleteState(ctx, db.StateLiveCheckLastRun); err != nil {
		return err
	}
	if ec := w.Env.EOL; ec != nil {
		deps := eol.Deps{API: ec.API, RefreshEvery: ec.RefreshInterval, HTTP: w.HTTP, Now: w.Now, Log: w.Log}
		start(func() {
			Loop(ctx, eol.StepInterval, func(ctx context.Context) (time.Duration, error) { return 0, eol.Step(ctx, d, deps) },
				func(err error) { w.Log.Error("eol.error", "error", errMsg(err)) })
		})
	}
	if bk := w.Env.Backup; bk != nil {
		deps := backup.Deps{Target: backup.TargetFrom(bk), Interval: bk.Interval, ScratchDir: w.Env.TmpDir, Now: w.Now, HTTP: w.HTTP, Log: w.Log}
		start(func() {
			Loop(ctx, bk.Interval, func(ctx context.Context) (time.Duration, error) { return backup.Once(ctx, d, deps) },
				func(err error) { w.Log.Error("loop.error", "error", errMsg(err)) })
		})
	}
	if tc := w.Env.Topology; tc != nil {
		start(func() { Loop(ctx, tc.Interval, w.topologyStep(d, tc), w.onTopologyError(ctx, d)) })
	}
	if ex := w.Env.External; ex != nil {
		start(func() {
			Loop(ctx, ex.Interval, w.externalStep(d), func(err error) {
				if ctx.Err() == nil {
					w.Log.Error("external.error", "error", errMsg(err))
				}
			})
		})
	}
	if ob := w.Env.Observe; ob != nil {
		runner := observe.New(ob, observe.Deps{Collector: w.ObserveCollector, HTTP: w.HTTP, Now: w.Now, Log: w.Log})
		start(func() {
			Loop(ctx, ob.Interval, func(ctx context.Context) (time.Duration, error) { return 0, runner.Once(ctx, d) },
				func(err error) { w.Log.Error("observe.error", "error", errMsg(err)) })
		})
	}
	wg.Wait()
	return nil
}

func (w *Worker) syncStep(d *db.DB) func(ctx context.Context) (time.Duration, error) {
	return func(ctx context.Context) (time.Duration, error) {
		r, err := w.Sync(ctx, d)
		if err != nil {
			return 0, err
		}
		if err := RecordSyncError(ctx, d, nil, w.Now()); err != nil {
			return 0, err
		}
		event := "sync.done"
		if r.Skipped {
			event = "sync.skipped"
		}
		w.Log.Info(event, r.Fields...)
		return 0, nil
	}
}

func (w *Worker) onSyncError(ctx context.Context, d *db.DB) func(error) {
	return func(err error) {
		if ctx.Err() != nil {
			return // shutting down: not a sync failure
		}
		if rerr := RecordSyncError(ctx, d, err, w.Now()); rerr != nil {
			w.Log.Error("loop.error", "error", errMsg(rerr))
		}
		w.Log.Error("sync.error", "error", errMsg(err))
	}
}

// scanStep scans the next due endpoint; it pauses for the model API's rate limit and refreshes
// image digests every 30 minutes.
func (w *Worker) scanStep(d *db.DB) func(ctx context.Context) (time.Duration, error) {
	var lastRefresh time.Time
	return func(ctx context.Context) (time.Duration, error) {
		env := w.Env
		if env.NRPModel == "" || env.NRPAPIKey == "" {
			reason := "NRP_API_KEY is not set"
			if env.NRPModel == "" {
				reason = "NRP_MODEL is not set"
			}
			cur, err := d.GetState(ctx, db.StateScanDisabled)
			if err != nil {
				return 0, err
			}
			if cur == nil || *cur != reason {
				w.Log.Info("scan.disabled", "reason", reason)
			}
			return 0, d.SetState(ctx, db.StateScanDisabled, reason)
		}
		if err := d.DeleteState(ctx, db.StateScanDisabled); err != nil {
			return 0, err
		}
		until, err := d.GetState(ctx, db.StateRateLimitedUntil)
		if err != nil {
			return 0, err
		}
		if until != nil {
			if t, perr := model.ParseTime(*until); perr == nil {
				if wait := t.Sub(w.Now()); wait > 0 {
					return wait, nil
				}
			}
			if err := d.DeleteState(ctx, db.StateRateLimitedUntil); err != nil {
				return 0, err
			}
		}
		if now := w.Now(); now.Sub(lastRefresh) >= digestRefreshEvery {
			lastRefresh = now
			changed, err := scan.RefreshDigests(ctx, d, w.Images, digestRefreshLimit, now)
			if err != nil {
				return 0, err
			}
			if changed > 0 {
				w.Log.Info("scan.digests_changed", "changed", changed)
			}
		}
		ep, err := d.PickNextEndpoint(ctx, w.Now())
		if err != nil || ep == nil {
			return 0, err
		}
		w.Log.Info("scan.start", "key", ep.Key)
		sbomDir := ""
		if env.DependencyTrack != nil {
			// CycloneDX SBOMs are only for Dependency-Track: without it, scans don't write them.
			sbomDir = env.SbomDir
		}
		status, err := scan.RunScan(ctx, d, ep, &scan.Deps{
			Images: w.Images, Create: w.NewChat(env.NRPAPIBase, env.NRPAPIKey), Model: env.NRPModel,
			WorkDir: env.WorkDir, TmpDir: env.TmpDir, SbomDir: sbomDir, Now: w.Now, RescanAfter: env.RescanAfter, Log: w.Log,
		})
		var rl *scan.RateLimitedError
		if errors.As(err, &rl) {
			if err := d.SetState(ctx, db.StateRateLimitedUntil, model.FormatTime(w.Now().Add(rl.RetryAfter))); err != nil {
				return 0, err
			}
			w.Log.Info("scan.rate_limited", "key", ep.Key, "retryAfterMs", rl.RetryAfter.Milliseconds())
			return rl.RetryAfter, nil
		}
		if err != nil {
			return 0, err
		}
		w.Log.Info("scan.done", "key", ep.Key, "status", status)
		return 0, nil
	}
}

func (w *Worker) dtStep(d *db.DB, dt *config.DependencyTrackConfig) func(ctx context.Context) (time.Duration, error) {
	api := dtrack.NewAPI(dt.URL, dt.APIKey, w.HTTP)
	return func(ctx context.Context) (time.Duration, error) {
		started := time.Now()
		r, err := dtrack.Push(ctx, d, dtrack.PushDeps{DT: api, SbomDir: w.Env.SbomDir, Now: w.Now, Log: w.Log})
		if err != nil {
			return 0, err
		}
		if r == nil {
			w.Log.Info("dt.skipped", "reason", "no finished sync yet")
			return dtRetryNoSync, nil
		}
		w.Log.Info("dt.done", "url", dt.URL, "endpoints", r.Endpoints, "pushed", r.Pushed, "unchanged", r.Unchanged,
			"failed", r.Failed, "retired", r.Retired, "aborted", r.Aborted, "seconds", int(time.Since(started).Round(time.Second).Seconds()))
		return 0, nil
	}
}
