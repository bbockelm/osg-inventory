package worker

import (
	"context"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
)

// eventPruneEvery is how often old endpoint events are deleted, for retentions of a day or more.
const eventPruneEvery = 24 * time.Hour

// eventPruneInterval is how often to prune events kept for keep: daily, or every keep when that
// is shorter.
func eventPruneInterval(keep time.Duration) time.Duration {
	return min(keep, eventPruneEvery)
}

// eventPruneStep deletes endpoint events older than keep.
func (w *Worker) eventPruneStep(d *db.DB, keep time.Duration) func(ctx context.Context) (time.Duration, error) {
	return func(ctx context.Context) (time.Duration, error) {
		n, err := d.PruneEvents(ctx, w.Now().Add(-keep))
		if err != nil {
			return 0, err
		}
		if n > 0 {
			w.Log.Info("events.pruned", "deleted", n)
		}
		return 0, nil
	}
}
