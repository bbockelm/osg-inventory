// Package sync turns the GitOps repository (or the repositories of a multi-repository
// inventory) into endpoint records: it updates the checkouts, renders every root, extracts the
// endpoints and stores them, marking vanished ones removed and changed ones for a rescan. A
// commit (or set of commits) and config already synced are skipped.
package sync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	// SyncRepo brings the checkout of the single-repository form up to date and returns its
	// commit and path.
	SyncRepo func(ctx context.Context) (commit, repoPath string, err error)
	// SyncNamedRepo does the same for one repository of a multi-repository inventory.
	SyncNamedRepo func(ctx context.Context, repo model.RepoSpec) (commit, repoPath string, err error)
	// SyncInclude brings the checkout of a repository that an inventory repository includes up
	// to date and returns its commit and path.
	SyncInclude func(ctx context.Context, in model.RepoInclude) (commit, dir string, err error)
	// StageDir is the directory a repository with includes is copied to, with its includes
	// grafted in, for rendering.
	StageDir func(repo string) string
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
	// Repos are the repositories of a multi-repository sync (Commit is then a fingerprint of
	// their commits).
	Repos []model.RepoState `json:"repos,omitzero"`
}

// NewDeps returns the production dependencies: the checkout at REPO_PATH (read only) or a clone
// under WORK_DIR/repo kept in sync with the configured repository; in the multi-repository form
// the checkouts REPO_PATHS names (read only) or clones under WORK_DIR/repos/<name>, each fetched
// with its sshKeyPath or GIT_SSH_KEY_PATH; the config at INVENTORY_CONFIG, and the kustomize and
// Helm renderers (Helm caches under WORK_DIR/helm).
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
				KnownHostsPath: env.KnownHostsPath, StrictHostKeys: env.KnownHostsPath != "",
			})
			return commit, dir, err
		},
		SyncNamedRepo: func(ctx context.Context, repo model.RepoSpec) (string, string, error) {
			if p := env.RepoPathFor(repo.Name); p != "" {
				commit, err := gitsync.HeadCommit(p)
				return commit, p, err
			}
			key := repo.SSHKeyPath
			if key == "" {
				key = env.GitSSHKeyPath
			}
			dir := filepath.Join(env.WorkDir, "repos", repo.Name)
			commit, err := gitsync.Sync(ctx, gitsync.Options{
				URL: repo.URL, Branch: repo.Branch, Dir: dir, SSHKeyPath: key,
				KnownHostsPath: env.KnownHostsPath, StrictHostKeys: env.KnownHostsPath != "",
			})
			return commit, dir, err
		},
		SyncInclude: func(ctx context.Context, in model.RepoInclude) (string, string, error) {
			sum := sha256.Sum256([]byte(in.URL + "\x00" + in.Branch))
			dir := filepath.Join(env.WorkDir, "includes", hex.EncodeToString(sum[:8]))
			commit, err := gitsync.Sync(ctx, gitsync.Options{
				URL: in.URL, Branch: in.Branch, Dir: dir, Depth: 1,
				KnownHostsPath: env.KnownHostsPath, StrictHostKeys: env.KnownHostsPath != "",
			})
			return commit, dir, err
		},
		StageDir:   func(repo string) string { return filepath.Join(env.WorkDir, "render", repo) },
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
	cfg, hash, err := deps.LoadConfig()
	if err != nil {
		return Result{}, err
	}
	if cfg.MultiRepo() {
		return runRepos(ctx, d, deps, cfg, hash)
	}
	commit, repoPath, err := deps.SyncRepo(ctx)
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

// checkout is one repository of a multi-repository sync after its fetch.
type checkout struct {
	spec   model.RepoSpec
	commit string
	path   string
	grafts []graft
	err    error
}

// Fingerprint identifies the repositories and commits of a multi-repository sync, includes
// included: it is what the run records as its commit, so an unchanged set of commits is skipped
// like an unchanged commit. A repository that could not be fetched counts with an empty commit.
func Fingerprint(repos []model.RepoState) string {
	h := sha256.New()
	for _, r := range repos {
		_, _ = fmt.Fprintf(h, "%s\t%s\t%s\t%s\n", r.Name, r.URL, r.Branch, r.Commit)
		for _, in := range r.Includes {
			_, _ = fmt.Fprintf(h, "\tinclude\t%s\t%s\t%s\t%s\t%s\n", in.URL, in.Branch, in.FromPath, in.ToPath, in.Commit)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fetchIncludes fetches a repository's includes, recording their commits in state.
func fetchIncludes(ctx context.Context, deps Deps, spec model.RepoSpec, state *model.RepoState) ([]graft, error) {
	if len(spec.Includes) == 0 {
		return nil, nil
	}
	if deps.SyncInclude == nil || deps.StageDir == nil {
		return nil, errNoStaging
	}
	var grafts []graft
	for _, in := range spec.Includes {
		commit, dir, err := deps.SyncInclude(ctx, in)
		state.Includes = append(state.Includes, model.IncludeState{
			URL: in.URL, Branch: in.Branch, FromPath: in.FromPath, ToPath: in.ToPath, Commit: commit,
		})
		if err != nil {
			return nil, fmt.Errorf("include %s (branch %s): %w", in.URL, in.Branch, err)
		}
		grafts = append(grafts, graft{dir: dir, fromPath: in.FromPath, toPath: in.ToPath})
	}
	return grafts, nil
}

// runRepos syncs a multi-repository inventory: every repository is fetched, rendered and
// extracted, and the endpoints of all of them are recorded in one run, so endpoints that moved
// between repositories or vanished are seen against the union. A repository that cannot be
// fetched or rendered keeps its endpoints (noted stale) and its error is recorded with the run;
// when no repository can be fetched the sync fails as a whole.
func runRepos(ctx context.Context, d *db.DB, deps Deps, cfg model.InventoryConfig, hash string) (Result, error) {
	if deps.SyncNamedRepo == nil {
		return Result{}, errors.New("sync: no fetcher for a multi-repository inventory")
	}
	checkouts := make([]checkout, len(cfg.Repos))
	states := make([]model.RepoState, len(cfg.Repos))
	var errs []error
	for i, spec := range cfg.Repos {
		commit, path, err := deps.SyncNamedRepo(ctx, spec)
		states[i] = model.RepoState{Name: spec.Name, URL: spec.URL, Branch: spec.Branch, Commit: commit}
		var grafts []graft
		if err == nil {
			grafts, err = fetchIncludes(ctx, deps, spec, &states[i])
		}
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		checkouts[i] = checkout{spec: spec, commit: commit, path: path, grafts: grafts, err: err}
		if err != nil {
			states[i].Commit, states[i].Error = "", err.Error()
			errs = append(errs, fmt.Errorf("repository %s: %w", spec.Name, err))
		}
	}
	if len(errs) == len(checkouts) {
		return Result{}, errors.Join(errs...)
	}
	commit := Fingerprint(states)
	if err := d.DeleteState(ctx, db.StateRepoURL); err != nil {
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
	// A repository fetched but not staged or rendered last time is rendered again even at the same
	// commits: its failure (a full disk, a transient error) may have gone away.
	if last != nil && last.CommitSha == commit && last.ConfigHash == hash && last.Unrendered == 0 && !retryDue(last, deps.Now(), retry) {
		return Result{Skipped: true, Commit: commit, Repos: states}, nil
	}

	now := deps.Now()
	runID, err := d.StartSyncRun(ctx, commit, hash, now)
	if err != nil {
		return Result{}, err
	}
	res, err := reposRun(ctx, d, deps, runID, commit, checkouts, states, cfg, now)
	if err != nil {
		bg := context.WithoutCancel(ctx)
		ferr := errors.Join(
			d.RecordSyncRunRepos(bg, runID, states),
			d.FinishSyncRun(bg, runID, db.SyncRunResult{Status: db.SyncFailed, Error: err.Error()}, deps.Now()),
		)
		if ferr != nil {
			return Result{}, fmt.Errorf("%w (and recording the failure: %w)", err, ferr)
		}
		return Result{}, err
	}
	return res, nil
}

func shortCommit(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}

func reposRun(ctx context.Context, d *db.DB, deps Deps, runID int64, commit string, checkouts []checkout,
	states []model.RepoState, cfg model.InventoryConfig, now time.Time) (Result, error) {
	urls := make([]string, len(checkouts))
	for i, c := range checkouts {
		urls[i] = c.spec.URL
	}
	var (
		records    []model.EndpointRecord
		roots      []model.RootSummary
		renderErrs []model.RenderError
		failed     int
		kept       = db.Kept{Roots: map[string][]string{}}
		commits    = map[string]string{}
	)
	for i, c := range checkouts {
		name := c.spec.Name
		if c.err != nil {
			kept.Repos = append(kept.Repos, name)
			continue
		}
		renderPath := c.path
		if len(c.grafts) > 0 {
			renderPath = deps.StageDir(name)
			if err := stageCheckout(c.path, renderPath, c.grafts); err != nil {
				states[i].Error = err.Error()
				kept.Repos = append(kept.Repos, name)
				continue
			}
		}
		rd := deps.MakeRenderDeps(renderPath)
		for j, u := range urls {
			if j != i {
				rd.InventoriedRepos = append(rd.InventoriedRepos, u)
			}
		}
		rendered, err := render.All(ctx, renderPath, cfg.ForRepo(c.spec), rd)
		if err != nil {
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			states[i].Error = "render: " + err.Error()
			kept.Repos = append(kept.Repos, name)
			continue
		}
		commits[name] = c.commit
		states[i].Rendered = true
		for _, rec := range BuildEndpointRecords(rendered) {
			rec.Key = model.RepoKey(name, rec.Key)
			rec.Repo = name
			records = append(records, rec)
		}
		for _, r := range rendered.Roots {
			r.Repo = name
			roots = append(roots, r)
			if r.Status == "failed" {
				failed++
				kept.Roots[name] = append(kept.Roots[name], r.Path)
			}
		}
		for _, e := range rendered.Errors {
			e.Repo = name
			renderErrs = append(renderErrs, e)
		}
	}
	seenKeys := make([]string, len(records))
	for i, r := range records {
		seenKeys[i] = r.Key
	}
	rootsOK := len(roots) - failed
	// A repository kept as it was keeps its roots and render errors too, so its endpoints keep
	// their root origins and source links and its failures stay listed.
	for _, name := range kept.Repos {
		prevRoots, prevErrs, err := d.LastRepoSources(ctx, name)
		if err != nil {
			return Result{}, err
		}
		roots = append(roots, prevRoots...)
		renderErrs = append(renderErrs, prevErrs...)
	}
	cause := db.SyncCause{RunID: runID, Commit: commit, RepoCommits: commits}
	up, err := d.UpsertEndpointsFor(ctx, cause, records, now)
	if err != nil {
		return Result{}, err
	}
	removed, err := d.MarkRemovedKept(ctx, cause, seenKeys, kept, now)
	if err != nil {
		return Result{}, err
	}
	for _, c := range checkouts {
		name := c.spec.Name
		if paths := kept.Roots[name]; len(paths) > 0 {
			note := db.StaleNotePrefix + "root failed to render at " + shortCommit(c.commit)
			if _, err := d.NoteStaleKept(ctx, cause, seenKeys, db.Kept{Roots: map[string][]string{name: paths}}, note, now); err != nil {
				return Result{}, err
			}
		}
	}
	for _, name := range kept.Repos {
		note := db.StaleNotePrefix + "repository " + name + " could not be synced"
		if _, err := d.NoteStaleKept(ctx, cause, seenKeys, db.Kept{Repos: []string{name}}, note, now); err != nil {
			return Result{}, err
		}
	}
	if err := d.RecordSyncRunRepos(ctx, runID, states); err != nil {
		return Result{}, err
	}
	if err := d.RecordRoots(ctx, runID, roots); err != nil {
		return Result{}, err
	}
	if err := d.RecordRenderErrors(ctx, runID, renderErrs); err != nil {
		return Result{}, err
	}
	err = d.FinishSyncRun(ctx, runID, db.SyncRunResult{
		Status: db.SyncOK, RootsOK: rootsOK, RootsFailed: failed,
	}, deps.Now())
	if err != nil {
		return Result{}, err
	}
	return Result{
		Commit: commit, Endpoints: len(records), Errors: len(renderErrs), Removed: removed,
		Added: up.Added, Changed: up.Changed, Repos: states,
	}, nil
}
