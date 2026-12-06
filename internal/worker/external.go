package worker

import (
	"context"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/external"
)

// externalStep reconciles the external endpoints when the Topology commit or the observations
// changed since the last reconcile.
func (w *Worker) externalStep(d *db.DB) func(ctx context.Context) (time.Duration, error) {
	o := external.Options{WaitForTopology: w.Env.Topology != nil, Now: w.Now}
	return func(ctx context.Context) (time.Duration, error) {
		run, err := external.Reconcile(ctx, d, o)
		if err != nil || run == nil {
			return 0, err
		}
		w.Log.Info("external.done", "endpoints", run.Endpoints, "registered", run.Registered, "observed", run.Observed,
			"unregistered", run.Unregistered, "added", run.Added, "changed", run.Changed, "removed", run.Removed,
			"versionScans", run.VersionScans, "topologyCommit", run.TopologyCommit)
		return 0, nil
	}
}
