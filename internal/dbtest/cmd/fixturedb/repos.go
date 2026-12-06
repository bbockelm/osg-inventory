package main

import (
	"context"
	"errors"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/sync"
)

// Repositories of the multi-repository fixture.
var fixtureRepos = []model.RepoState{
	{Name: "apps-config", URL: "ssh://git@github.com/example/apps-config.git", Branch: "master", Commit: "1111111aaaaaaabbbbbbbccccccc1111111aaaaa"},
	{Name: "lab-config", URL: "ssh://git@github.com/example/lab-config.git", Branch: "master", Commit: "2222222aaaaaaabbbbbbbccccccc2222222aaaaa"},
	{
		Name: "sites-config", URL: "ssh://git@github.com/example/sites-config.git", Branch: "main", Commit: "3333333aaaaaaabbbbbbbccccccc3333333aaaaa",
		Includes: []model.IncludeState{{
			URL: "https://github.com/example/shared-manifests.git", Branch: "main", FromPath: "daemonset", ToPath: "manifests/base/daemonset",
			Commit: "4444444aaaaaaabbbbbbbccccccc4444444aaaaa",
		}},
	},
}

// repoRecords are the endpoints of a multi-repository sync: the same Ingress in two
// repositories (keys differ by the repository prefix), and one endpoint per site.
func repoRecords(lab bool) []model.EndpointRecord {
	rec := func(repo, key string, mods ...func(*model.EndpointRecord)) model.EndpointRecord {
		r := dbtest.Rec(model.RepoKey(repo, key), mods...)
		r.Repo = repo
		return r
	}
	out := []model.EndpointRecord{
		rec("apps-config", "tiger/web/Ingress/portal/portal.example.org", func(r *model.EndpointRecord) {
			r.Namespace, r.SourceName, r.SourcePath, r.PrimaryImage = "web", "portal", "manifests/tiger/web", "registry.example.org/web/portal:2.1"
		}),
		rec("apps-config", "tiger/web/Ingress/docs/docs.example.org", func(r *model.EndpointRecord) {
			r.Namespace, r.SourceName, r.SourcePath, r.PrimaryImage = "web", "docs", "manifests/tiger/web", "nginx:1.27"
		}),
		rec("sites-config", "site-a/flux-system/Service/gateway", func(r *model.EndpointRecord) {
			r.Cluster, r.Namespace, r.SourceKind, r.SourceName, r.SourcePath = "site-a", "flux-system", "Service", "gateway", "clusters/site-a"
			r.Type, r.Address, r.PrimaryImage = model.TypeLoadBalancer, "gateway.site-a.example.edu", "registry.example.org/net/gateway:0.9"
			r.Detail.Hosts = []string{"gateway.site-a.example.edu"}
			r.Detail.TLS = false
		}),
	}
	if lab {
		out = append(out, rec("lab-config", "tiger/lab/Ingress/notebooks/notebooks.example.edu", func(r *model.EndpointRecord) {
			r.Namespace, r.SourceName, r.SourcePath, r.PrimaryImage = "lab", "notebooks", "manifests/production", "quay.io/jupyterhub/k8s-hub:4.1.0"
		}))
	}
	return out
}

// writeRepos fills d with two syncs of a multi-repository inventory: the second could not fetch
// lab-config (its endpoint is kept, noted stale, and linked to the first sync's commit).
func writeRepos(ctx context.Context, d *db.DB) error {
	for i, at := range []time.Time{dbtest.T0, dbtest.T0.Add(day)} {
		states := append([]model.RepoState(nil), fixtureRepos...)
		lab := i == 0
		if !lab {
			states[1].Commit, states[1].Error = "", "ssh: handshake failed: knownhosts: key mismatch"
		}
		for j := range states {
			states[j].Rendered = states[j].Commit != ""
		}
		fingerprint := sync.Fingerprint(states)
		run, err := d.StartSyncRun(ctx, fingerprint, "cfg", at)
		if err != nil {
			return err
		}
		commits := map[string]string{}
		for _, s := range states {
			if s.Commit != "" {
				commits[s.Name] = s.Commit
			}
		}
		cause := db.SyncCause{RunID: run, Commit: fingerprint, RepoCommits: commits}
		recs := repoRecords(lab)
		seen := make([]string, len(recs))
		for j, r := range recs {
			seen[j] = r.Key
		}
		kept := db.Kept{Roots: map[string][]string{"apps-config": {"manifests/tiger/broken"}}}
		if !lab {
			kept.Repos = []string{"lab-config"}
		}
		roots := []model.RootSummary{
			{Repo: "apps-config", Cluster: "tiger", Namespace: "web", Path: "manifests/tiger/web", Origin: model.OriginEntrypoint, Status: "ok"},
			{Repo: "apps-config", Cluster: "tiger", Namespace: "broken", Path: "manifests/tiger/broken", Origin: model.OriginEntrypoint, Status: "failed"},
			{Repo: "sites-config", Cluster: "site-a", Namespace: "flux-system", Path: "clusters/site-a", Origin: model.OriginEntrypoint, Status: "ok"},
		}
		if lab {
			roots = append(roots, model.RootSummary{Repo: "lab-config", Cluster: "tiger", Namespace: "lab", Path: "manifests/production", Origin: model.OriginEntrypoint, Status: "ok"})
		}
		_, err = d.UpsertEndpointsFor(ctx, cause, recs, at)
		if err == nil {
			_, err = d.MarkRemovedKept(ctx, cause, seen, kept, at)
		}
		if err == nil && !lab {
			_, err = d.NoteStaleKept(ctx, cause, seen, db.Kept{Repos: []string{"lab-config"}}, db.StaleNotePrefix+"repository lab-config could not be synced", at)
		}
		err = errors.Join(err,
			d.RecordSyncRunRepos(ctx, run, states),
			d.RecordRoots(ctx, run, roots),
			d.RecordRenderErrors(ctx, run, []model.RenderError{
				{Repo: "apps-config", Cluster: "tiger", Namespace: "broken", Path: "manifests/tiger/broken", Stage: model.StageKustomize, Message: "no such file"},
				{Repo: "sites-config", Cluster: "site-a", Namespace: "flux-system", Path: "clusters/site-a", Stage: model.StageHop,
					Object: "Kustomization/tenant", Message: "not followed: ssh://git@github.com/example/tenant.git"},
			}),
			d.FinishSyncRun(ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsOK: len(roots) - 1, RootsFailed: 1}, at),
		)
		if err != nil {
			return err
		}
	}
	return errors.Join(
		scan(ctx, d, "apps-config/tiger/web/Ingress/portal/portal.example.org", "A web portal behind nginx.", dbtest.T0,
			comp("nginx", "nginx", "1.27.3", "nginx -v: 1.27.3")),
		scan(ctx, d, "lab-config/tiger/lab/Ingress/notebooks/notebooks.example.edu", "A JupyterHub.", dbtest.T0,
			comp("jupyterhub", "JupyterHub", "5.2.1", "pip show jupyterhub: 5.2.1")),
	)
}
