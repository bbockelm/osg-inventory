package main

import (
	"context"
	"io"
	"os"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/sync"
	"github.com/djw8605/osg-inventory/internal/worker"
)

// runWorker syncs the GitOps repo and scans endpoints until the context ends. It is the only
// writer of the inventory database.
func runWorker(ctx context.Context, _ []string, stdout, _ io.Writer) error {
	env, err := config.LoadWorkerEnv(os.Getenv)
	if err != nil {
		return err
	}
	log := worker.NewLogger(stdout)
	w := &worker.Worker{Env: env, Log: log, Sync: workerSync(env)}
	log.Info("worker.start")
	if err := w.Run(ctx); err != nil {
		return err
	}
	stop := "stopped"
	if cause := context.Cause(ctx); cause != nil {
		stop = cause.Error()
	}
	log.Info("worker.stop", "signal", stop)
	return nil
}

// workerSync renders the GitOps repo and records its endpoints, with the same log fields as
// the sync.done / sync.skipped events have always carried.
func workerSync(env config.WorkerEnv) worker.SyncFunc {
	deps := sync.NewDeps(env)
	return func(ctx context.Context, d *db.DB) (worker.SyncResult, error) {
		r, err := sync.Run(ctx, d, deps)
		return worker.SyncResult{Skipped: r.Skipped, Fields: []any{
			"skipped", r.Skipped, "commit", r.Commit,
			"endpoints", r.Endpoints, "errors", r.Errors, "removed", r.Removed,
		}}, err
	}
}
