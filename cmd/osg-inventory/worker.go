package main

import (
	"context"
	"io"
	"os"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/observe"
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
	// The kustomize library runs git to fetch remote bases, and children inherit the
	// environment: drop the secrets now that they are in env.
	for _, k := range secretEnv {
		_ = os.Unsetenv(k)
	}
	if env.Observe != nil {
		// Library logs (CEDAR's per-connection handshake) go to stderr, below warning dropped.
		observe.QuietLibraryLogs(os.Stderr)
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

// secretEnv lists the worker's credentials, removed from the process environment once loaded.
var secretEnv = []string{"NRP_API_KEY", "DT_API_KEY", "BACKUP_S3_ACCESS_KEY_ID", "BACKUP_S3_SECRET_ACCESS_KEY"}

// workerSync renders the GitOps repo and records its endpoints, with the same log fields as
// the sync.done / sync.skipped events have always carried.
func workerSync(env config.WorkerEnv) worker.SyncFunc {
	deps := sync.NewDeps(env)
	return func(ctx context.Context, d *db.DB) (worker.SyncResult, error) {
		r, err := sync.Run(ctx, d, deps)
		fields := []any{
			"skipped", r.Skipped, "commit", r.Commit,
			"endpoints", r.Endpoints, "errors", r.Errors, "removed", r.Removed,
		}
		if len(r.Repos) > 0 {
			fields = append(fields, "repos", repoSummary(r.Repos))
		}
		return worker.SyncResult{Skipped: r.Skipped, Fields: fields}, err
	}
}

// repoSummary is the repositories of a multi-repository sync for the log: "name@commit" each,
// or "name: error" for one that could not be synced.
func repoSummary(repos []model.RepoState) []string {
	out := make([]string, len(repos))
	for i, r := range repos {
		if r.Error != "" {
			out[i] = r.Name + ": " + r.Error
		} else {
			out[i] = r.Name + "@" + r.Commit
		}
	}
	return out
}
