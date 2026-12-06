// Package sync turns the GitOps repository into endpoint records: it updates the checkout,
// renders every root, extracts the endpoints and stores them, marking vanished ones removed and
// changed ones for a rescan. A commit and config already synced are skipped.
package sync

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/extract"
	"github.com/djw8605/osg-inventory/internal/gitsync"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

// DefaultRenderRetry is how long an unchanged commit waits before it is rendered again when
// some of its roots failed (transient chart or registry errors).
const DefaultRenderRetry = time.Hour

// Deps are what a sync uses; NewDeps builds the production ones.
type Deps struct {
	// SyncRepo brings the checkout up to date and returns its commit and path.
	SyncRepo func(ctx context.Context) (commit, repoPath string, err error)
	// LoadConfig reads the inventory config and the hash of its file.
	LoadConfig func() (model.InventoryConfig, string, error)
	// MakeRenderDeps returns the renderers for a checkout.
	MakeRenderDeps func(repoPath string) render.Deps
	Now            func() time.Time
	// RenderRetry overrides DefaultRenderRetry when positive.
	RenderRetry time.Duration
}

// Result is what a sync did. The JSON form is the sync.done / sync.skipped log fields.
type Result struct {
	Skipped   bool   `json:"skipped"`
	Commit    string `json:"commit"`
	Endpoints int    `json:"endpoints"`
	Errors    int    `json:"errors"`
	Removed   int    `json:"removed"`
	// Added and Changed count new endpoints and endpoints queued for a rescan.
	Added   int `json:"-"`
	Changed int `json:"-"`
}

// NewDeps returns the production dependencies: the checkout at REPO_PATH (read only) or a clone
// under WORK_DIR/repo kept in sync with the configured repository, the config at
// INVENTORY_CONFIG, and the kustomize and Helm renderers (Helm caches under WORK_DIR/helm).
func NewDeps(env config.WorkerEnv) Deps {
	helm := &render.HelmRenderer{CacheDir: filepath.Join(env.WorkDir, "helm")}
	return Deps{
		SyncRepo: func(ctx context.Context) (string, string, error) {
			if env.RepoPath != "" {
				commit, err := gitsync.HeadCommit(env.RepoPath)
				return commit, env.RepoPath, err
			}
			cfg, _, err := config.Load(env.InventoryConfig)
			if err != nil {
				return "", "", err
			}
			dir := filepath.Join(env.WorkDir, "repo")
			commit, err := gitsync.Sync(ctx, gitsync.Options{
				URL: cfg.Repo.URL, Branch: cfg.Repo.Branch, Dir: dir, SSHKeyPath: env.GitSSHKeyPath,
			})
			return commit, dir, err
		},
		LoadConfig: func() (model.InventoryConfig, string, error) { return config.Load(env.InventoryConfig) },
		MakeRenderDeps: func(repoPath string) render.Deps {
			return render.Deps{KustomizeBuild: render.Kustomizer(repoPath), RenderHelmRelease: helm.Render}
		},
		Now: time.Now,
	}
}

// BuildEndpointRecords extracts the endpoints of a render: exposures (with their resolved
// backends) first, then host-network workloads. The first record of a key wins.
func BuildEndpointRecords(r render.Result) []model.EndpointRecord {
	scopes := extract.Scopes(r.Objects)
	out := []model.EndpointRecord{}
	seen := map[string]bool{}
	push := func(rec model.EndpointRecord) {
		if seen[rec.Key] {
			return
		}
		seen[rec.Key] = true
		out = append(out, rec)
	}
	rootNotes := func(path string) []string { return append([]string{}, r.RootNotes[path]...) }

	for _, ex := range extract.Exposures(r.Objects) {
		scope := scopes[ex.Cluster+"|"+ex.Namespace]
		backend, related := extract.ResolveBackend(ex.ServiceRefs, scope)
		notes := rootNotes(ex.SourcePath)
		if backend.Unresolved != "" {
			notes = append(notes, "unresolved backend: "+backend.Unresolved)
		}
		hashed := make([]any, 0, len(related)+1)
		hashed = append(hashed, ex.Source)
		for _, o := range related {
			hashed = append(hashed, o)
		}
		rec := model.EndpointRecord{
			Key: ex.Key, Cluster: ex.Cluster, Namespace: ex.Namespace, SourceKind: ex.SourceKind,
			SourceName: ex.SourceName, SourcePath: ex.SourcePath, Type: ex.Type, Address: ex.Address,
			Detail: ex.Detail, Backend: backend, Notes: notes, ContextHash: manifest.StableHash(hashed),
			RootChain: ex.RootChain,
		}
		if backend.Unresolved == "" && len(backend.Workloads) > 0 {
			for _, c := range backend.Workloads[0].Containers {
				if c.Primary {
					rec.PrimaryImage = c.Image
					break
				}
			}
		}
		push(rec)
	}
	for _, h := range extract.HostEndpoints(r.Objects) {
		h.Notes = rootNotes(h.SourcePath)
		push(h)
	}
	return out
}

// Run syncs once.
func Run(ctx context.Context, d *db.DB, deps Deps) (Result, error) {
	commit, repoPath, err := deps.SyncRepo(ctx)
	if err != nil {
		return Result{}, err
	}
	cfg, hash, err := deps.LoadConfig()
	if err != nil {
		return Result{}, err
	}
	if err := d.SetState(ctx, db.StateRepoURL, cfg.Repo.URL); err != nil {
		return Result{}, err
	}
	last, err := d.LastSuccessfulSync(ctx)
	if err != nil {
		return Result{}, err
	}
	retry := deps.RenderRetry
	if retry <= 0 {
		retry = DefaultRenderRetry
	}
	if last != nil && last.CommitSha == commit && last.ConfigHash == hash && !retryDue(last, deps.Now(), retry) {
		return Result{Skipped: true, Commit: commit}, nil
	}

	now := deps.Now()
	runID, err := d.StartSyncRun(ctx, commit, hash, now)
	if err != nil {
		return Result{}, err
	}
	res, err := syncRun(ctx, d, deps, runID, commit, repoPath, cfg, now)
	if err != nil {
		// A cancelled context still records the failure: the run must not stay "running".
		ferr := d.FinishSyncRun(context.WithoutCancel(ctx), runID, db.SyncRunResult{Status: db.SyncFailed, Error: err.Error()}, deps.Now())
		if ferr != nil {
			return Result{}, fmt.Errorf("%w (and recording the failure: %w)", err, ferr)
		}
		return Result{}, err
	}
	return res, nil
}

// retryDue reports whether a successful sync with failed roots is old enough to render again.
func retryDue(last *db.LastSync, now time.Time, retry time.Duration) bool {
	if last.RootsFailed <= 0 {
		return false
	}
	finished, err := model.ParseTime(last.FinishedAt)
	if err != nil {
		// An unreadable time never compares as old enough.
		return false
	}
	return now.Sub(finished) >= retry
}

func syncRun(ctx context.Context, d *db.DB, deps Deps, runID int64, commit, repoPath string, cfg model.InventoryConfig, now time.Time) (Result, error) {
	rendered, err := render.All(ctx, repoPath, cfg, deps.MakeRenderDeps(repoPath))
	if err != nil {
		return Result{}, err
	}
	records := BuildEndpointRecords(rendered)
	seenKeys := make([]string, len(records))
	for i, r := range records {
		seenKeys[i] = r.Key
	}
	var failedPaths []string
	for _, r := range rendered.Roots {
		if r.Status == "failed" {
			failedPaths = append(failedPaths, r.Path)
		}
	}
	cause := db.SyncCause{RunID: runID, Commit: commit}
	up, err := d.UpsertEndpointsFor(ctx, cause, records, now)
	if err != nil {
		return Result{}, err
	}
	removed, err := d.MarkRemovedFor(ctx, cause, seenKeys, failedPaths, now)
	if err != nil {
		return Result{}, err
	}
	short := commit
	if len(short) > 12 {
		short = short[:12]
	}
	if _, err := d.NoteStaleFor(ctx, cause, seenKeys, failedPaths, db.StaleNotePrefix+"root failed to render at "+short, now); err != nil {
		return Result{}, err
	}
	if err := d.RecordRoots(ctx, runID, rendered.Roots); err != nil {
		return Result{}, err
	}
	if err := d.RecordRenderErrors(ctx, runID, rendered.Errors); err != nil {
		return Result{}, err
	}
	err = d.FinishSyncRun(ctx, runID, db.SyncRunResult{
		Status: db.SyncOK, RootsOK: len(rendered.Roots) - len(failedPaths), RootsFailed: len(failedPaths),
	}, deps.Now())
	if err != nil {
		return Result{}, err
	}
	return Result{
		Commit: commit, Endpoints: len(records), Errors: len(rendered.Errors), Removed: removed,
		Added: up.Added, Changed: up.Changed,
	}, nil
}
