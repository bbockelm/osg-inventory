package worker

import (
	"context"
	"path/filepath"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/topology"
)

// topologyStep fetches the OSG Topology repository and stores a new commit when there is one.
func (w *Worker) topologyStep(d *db.DB, tc *config.TopologyConfig) func(ctx context.Context) (time.Duration, error) {
	o := topology.Options{
		RepoURL: tc.RepoURL, Branch: tc.Branch, RepoPath: tc.RepoPath,
		Dir: filepath.Join(w.Env.WorkDir, "topology"), Now: w.Now, Log: w.Log,
	}
	return func(ctx context.Context) (time.Duration, error) {
		started := time.Now()
		r, err := topology.Sync(ctx, d, o)
		if err != nil {
			return 0, err
		}
		if r.Skipped {
			w.Log.Info("topology.unchanged", "commit", r.Commit)
			return 0, nil
		}
		w.Log.Info("topology.done", "commit", r.Commit, "resources", r.Resources, "services", r.Services,
			"downtimes", r.Downtimes, "warnings", r.Warnings, "seconds", int(time.Since(started).Round(time.Second).Seconds()))
		return 0, nil
	}
}

// onTopologyError keeps a failed fetch or ingest visible in the topology status.
func (w *Worker) onTopologyError(ctx context.Context, d *db.DB) func(error) {
	return func(err error) {
		if ctx.Err() != nil {
			return
		}
		if rerr := d.RecordTopologyError(ctx, err, w.Now()); rerr != nil {
			w.Log.Error("loop.error", "error", errMsg(rerr))
		}
		w.Log.Error("topology.error", "error", errMsg(err))
	}
}
