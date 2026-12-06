package sync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

const (
	urlA = "ssh://git@github.com/example/fixture-repo.git"
	urlB = "ssh://git@github.com/example/b.git"
)

// reposConfig is the fixture's inventory.yaml in the multi-repository form, with two copies of
// the fixture repository. In b, the GitRepository of the edge hop is b itself and the "other"
// hop points at a (an inventoried repository, so it is neither followed nor an error).
const reposConfig = `
repos:
  - name: a
    url: ` + urlA + `
    entrypoints:
      - { cluster: tiger, namespace: osg, path: manifests/tiger/osg }
      - { cluster: tiger, namespace: remote-prod, path: manifests/tiger/remote-prod }
      - { cluster: tiger, namespace: empty, path: manifests/tiger/empty }
    kubeconfigs: { edge-kubeconfig: edge }
  - name: b
    url: ` + urlB + `
    branch: main
    entrypoints:
      - { cluster: tiger, namespace: osg, path: manifests/tiger/osg }
      - { cluster: tiger, namespace: remote-prod, path: manifests/tiger/remote-prod }
    kubeconfigs: { edge-kubeconfig: edge }
helmRepositories:
  - { name: charts, url: "http://127.0.0.1:1/" }
`

type reposFixture struct {
	*fixture
	dirs    map[string]string
	commits map[string]string
	// fail makes a repository's fetch fail.
	fail    map[string]error
	fetched []string
}

func newReposFixture(t *testing.T) *reposFixture {
	t.Helper()
	f := newFixture(t)
	rf := &reposFixture{fixture: f, dirs: map[string]string{}, commits: map[string]string{"a": "a1", "b": "b1"}, fail: map[string]error{}}
	for _, name := range []string{"a", "b"} {
		dir := filepath.Join(filepath.Dir(f.repo), "repo-"+name)
		copyDir(t, filepath.Join("..", "..", "testdata", "repo"), dir)
		rf.dirs[name] = dir
	}
	sync := filepath.Join(rf.dirs["b"], "manifests/tiger/remote-prod/sync.yaml")
	b, err := os.ReadFile(sync) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(b), urlA, urlB, 1)
	text = strings.Replace(text, "https://github.com/example/elsewhere", urlA, 1)
	if err := os.WriteFile(sync, []byte(text), 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfgPath, []byte(reposConfig), 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	return rf
}

func (rf *reposFixture) deps() Deps {
	d := rf.fixture.deps()
	d.SyncRepo = func(context.Context) (string, string, error) {
		return "", "", errors.New("single-repository fetch in the multi-repository form")
	}
	d.SyncNamedRepo = func(_ context.Context, repo model.RepoSpec) (string, string, error) {
		rf.fetched = append(rf.fetched, repo.Name+"@"+repo.Branch)
		if err := rf.fail[repo.Name]; err != nil {
			return "", "", err
		}
		return rf.commits[repo.Name], rf.dirs[repo.Name], nil
	}
	return d
}

func (rf *reposFixture) run() Result {
	rf.t.Helper()
	r, err := Run(context.Background(), rf.db, rf.deps())
	if err != nil {
		rf.t.Fatal(err)
	}
	return r
}

func (rf *reposFixture) writeIn(repo, rel, text string) {
	rf.t.Helper()
	if err := os.WriteFile(filepath.Join(rf.dirs[repo], rel), []byte(text), 0o600); err != nil { // #nosec G703 -- test temp file
		rf.t.Fatal(err)
	}
}

func TestReposSync(t *testing.T) {
	rf := newReposFixture(t)
	r := rf.run()
	if !slices.Equal(rf.fetched, []string{"a@master", "b@main"}) {
		t.Errorf("fetched %v", rf.fetched)
	}
	wantStates := []model.RepoState{
		{Name: "a", URL: urlA, Branch: "master", Commit: "a1", Rendered: true},
		{Name: "b", URL: urlB, Branch: "main", Commit: "b1", Rendered: true},
	}
	if r.Skipped || r.Endpoints != 8 || r.Removed != 0 || r.Commit != Fingerprint(wantStates) || !reflect.DeepEqual(r.Repos, wantStates) {
		t.Fatalf("result = %+v", r)
	}
	// a has the fixture's two errors (an unfollowed hop and an empty root). b has none: its other
	// hop points at a, an inventoried repository, and it has no empty root.
	if r.Errors != 2 || rf.count("SELECT count(*) FROM render_errors WHERE repo = 'b'") != 0 {
		t.Errorf("errors = %d", r.Errors)
	}
	var want []string
	for _, repo := range []string{"a", "b"} {
		for _, k := range []string{"edge/svc/Deployment/cache", "edge/svc/Deployment/origin", "tiger/osg/Ingress/web/web.example.org", "tiger/osg/Service/collector"} {
			want = append(want, repo+"/"+k)
		}
	}
	if got := rf.keys(); !slices.Equal(got, want) {
		t.Errorf("keys = %v", got)
	}
	web := rf.endpoint("b/tiger/osg/Ingress/web/web.example.org")
	if web.Repo != "b" || web.SourcePath != "manifests/tiger/osg" || web.Address != "https://web.example.org" {
		t.Errorf("web = %+v", web.EndpointRecord)
	}
	if v, _ := rf.db.GetState(context.Background(), db.StateRepoURL); v != nil {
		t.Errorf("repo_url = %v, want unset", *v)
	}
	if n := rf.count("SELECT count(*) FROM roots WHERE repo IS NULL"); n != 0 {
		t.Errorf("%d roots without a repo", n)
	}
	if n := rf.count("SELECT count(*) FROM render_errors WHERE repo = 'a'"); n != 2 {
		t.Errorf("render errors of a = %d", n)
	}

	rf.checkReads(r, wantStates)
	rf.checkEvents()

	if !rf.run().Skipped {
		t.Error("unchanged commits not skipped")
	}
	rf.commits["b"] = "b2"
	if rf.run().Skipped {
		t.Error("a new commit of b skipped")
	}
}

// checkReads checks the inventory and status views of the first sync of TestReposSync.
func (rf *reposFixture) checkReads(r Result, wantStates []model.RepoState) {
	t := rf.t
	t.Helper()
	ctx := context.Background()
	inv, err := rf.db.GetInventory(ctx, model.InventoryParams{}, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(inv.Header.Repos, wantStates) || inv.Header.CommitSha != r.Commit || inv.Header.RepoURL != "" {
		t.Errorf("header = %+v", inv.Header)
	}
	if !slices.Equal(inv.Facets.Repos, []string{"a", "b"}) {
		t.Errorf("facets.repos = %v", inv.Facets.Repos)
	}
	for _, row := range inv.Rows {
		if row.RootOrigin == "" {
			t.Errorf("%s has no root origin", row.Key)
		}
	}
	inv, err = rf.db.GetInventory(ctx, model.InventoryParams{Repo: "b"}, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Rows) != 4 || inv.Rows[0].Repo != "b" {
		t.Errorf("repo=b lists %d rows", len(inv.Rows))
	}
	inv, err = rf.db.GetInventory(ctx, model.InventoryParams{Q: "repo:a collector"}, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Rows) != 1 || inv.Rows[0].Key != "a/tiger/osg/Service/collector" {
		t.Errorf("repo:a collector lists %d rows", len(inv.Rows))
	}

	st, err := rf.db.GetStatus(ctx, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.SyncRuns) != 1 || !reflect.DeepEqual(st.SyncRuns[0].Repos, wantStates) || st.Roots[0].Repo != "a" {
		t.Errorf("status = %+v", st.SyncRuns)
	}
}

// checkEvents checks the events of the first sync of TestReposSync.
func (rf *reposFixture) checkEvents() {
	t := rf.t
	t.Helper()

	events := rf.changes(db.ChangeQuery{})
	if len(events) != 8 {
		t.Fatalf("%d events", len(events))
	}
	for _, e := range events {
		wantCommit := map[string]string{"a": "a1", "b": "b1"}[e.Repo]
		if e.Kind != model.EventAdded || e.Commit != wantCommit || wantCommit == "" || !strings.HasPrefix(e.EndpointKey, e.Repo+"/") ||
			e.RepoURL != map[string]string{"a": urlA, "b": urlB}[e.Repo] {
			t.Errorf("event %+v", e)
		}
	}
	if n := len(rf.changes(db.ChangeQuery{Repo: "a"})); n != 4 {
		t.Errorf("events of a = %d", n)
	}
}

func TestReposFetchFailureKeepsEndpoints(t *testing.T) {
	rf := newReposFixture(t)
	rf.run()
	rf.fail["b"] = errors.New("ssh: handshake failed")
	rf.writeIn("a", "manifests/production/kustomization.yaml", "namespace: osg\nresources:\n  - ../base/web\n  - ingress.yaml\n")
	rf.commits["a"] = "a2"
	rf.clock = rf.clock.Add(time.Minute)
	r := rf.run()
	if r.Removed != 1 || r.Endpoints != 3 {
		t.Errorf("result = %+v", r)
	}
	if rf.endpoint("a/tiger/osg/Service/collector").RemovedAt == nil {
		t.Error("collector of a not removed")
	}
	for _, k := range []string{"b/tiger/osg/Service/collector", "b/edge/svc/Deployment/cache"} {
		e := rf.endpoint(k)
		if e.RemovedAt != nil || !slices.Contains(e.Notes, "stale: repository b could not be synced") {
			t.Errorf("%s: removed %v notes %v", k, e.RemovedAt, e.Notes)
		}
	}
	if r.Repos[1].Error != "ssh: handshake failed" || r.Repos[1].Commit != "" {
		t.Errorf("repos = %+v", r.Repos)
	}
	removed := rf.changes(db.ChangeQuery{Kinds: []string{model.EventRemoved}})
	if len(removed) != 1 || removed[0].Commit != "a2" || removed[0].Repo != "a" {
		t.Errorf("removed events = %+v", removed)
	}
	stale := rf.changes(db.ChangeQuery{Kinds: []string{model.EventChanged}, Repo: "b"})
	if len(stale) == 0 || stale[0].Commit != "" {
		t.Errorf("stale events of b = %+v", stale)
	}
	// The header links b's endpoints to the last commit they were rendered at.
	inv, err := rf.db.GetInventory(context.Background(), model.InventoryParams{}, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if b := inv.Header.Repos[1]; b.Commit != "b1" || b.Error == "" {
		t.Errorf("header repo b = %+v", b)
	}

	// A failing fetch with nothing else new is skipped; once b is back its notes clear.
	if !rf.run().Skipped {
		t.Error("an unchanged failure re-rendered")
	}
	delete(rf.fail, "b")
	rf.clock = rf.clock.Add(time.Minute)
	if r := rf.run(); r.Skipped || r.Repos[1].Error != "" {
		t.Errorf("after recovery: %+v", r)
	}
	if e := rf.endpoint("b/tiger/osg/Service/collector"); len(e.Notes) != 0 {
		t.Errorf("notes after recovery = %v", e.Notes)
	}
}

func TestReposAllFailing(t *testing.T) {
	rf := newReposFixture(t)
	rf.fail["a"] = errors.New("down")
	rf.fail["b"] = errors.New("down too")
	_, err := Run(context.Background(), rf.db, rf.deps())
	if err == nil || !strings.Contains(err.Error(), "repository a: down") || !strings.Contains(err.Error(), "repository b: down too") {
		t.Fatalf("error = %v", err)
	}
	if n := rf.count("SELECT count(*) FROM sync_runs"); n != 0 {
		t.Errorf("%d runs recorded", n)
	}
}

func TestReposFailedRootNotesItsRepoCommit(t *testing.T) {
	rf := newReposFixture(t)
	rf.run()
	rf.writeIn("b", "manifests/production/ingress.yaml", "not: [yaml\n")
	rf.commits["b"] = "b2"
	r := rf.run()
	if r.Removed != 0 {
		t.Errorf("removed = %d", r.Removed)
	}
	if e := rf.endpoint("b/tiger/osg/Ingress/web/web.example.org"); !slices.Equal(e.Notes, []string{"stale: root failed to render at b2"}) {
		t.Errorf("b web notes = %v", e.Notes)
	}
	if e := rf.endpoint("a/tiger/osg/Ingress/web/web.example.org"); len(e.Notes) != 0 {
		t.Errorf("a web notes = %v", e.Notes)
	}
}

func TestReposDroppedRepoIsRemoved(t *testing.T) {
	rf := newReposFixture(t)
	rf.run()
	onlyA, _, _ := strings.Cut(reposConfig, "  - name: b")
	cfg := onlyA + "helmRepositories:\n  - { name: charts, url: \"http://127.0.0.1:1/\" }\n"
	if err := os.WriteFile(rf.cfgPath, []byte(cfg), 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	if r := rf.run(); r.Removed != 4 || len(r.Repos) != 1 {
		t.Errorf("result = %+v", r)
	}
	for _, k := range rf.keys() {
		if !strings.HasPrefix(k, "a/") {
			t.Errorf("%s still listed", k)
		}
	}
	removed := rf.changes(db.ChangeQuery{Kinds: []string{model.EventRemoved}})
	if len(removed) != 4 || removed[0].Repo != "b" || removed[0].Commit != "" {
		t.Errorf("removed events = %+v", removed)
	}
}

// TestSingleFormUnchanged checks that the single-repository form records what it always has:
// bare keys, no repository columns, the repo_url state and the commit as the run's commit.
func TestSingleFormUnchanged(t *testing.T) {
	f := newFixture(t)
	f.run()
	for _, q := range []string{
		"SELECT count(*) FROM endpoints WHERE repo IS NOT NULL",
		"SELECT count(*) FROM roots WHERE repo IS NOT NULL",
		"SELECT count(*) FROM render_errors WHERE repo IS NOT NULL",
		"SELECT count(*) FROM endpoint_events WHERE repo IS NOT NULL",
		"SELECT count(*) FROM sync_run_repos",
	} {
		if n := f.count(q); n != 0 {
			t.Errorf("%s = %d", q, n)
		}
	}
	inv, err := f.db.GetInventory(context.Background(), model.InventoryParams{}, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Header.Repos != nil || inv.Facets.Repos != nil || inv.Header.CommitSha != "c1" {
		t.Errorf("header = %+v facets = %+v", inv.Header, inv.Facets)
	}
	b, err := model.MarshalJSON(inv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"repos":`) || strings.Contains(string(b), `"repo":`) {
		t.Errorf("single-form inventory JSON mentions repositories")
	}
}

const includedService = `apiVersion: v1
kind: Service
metadata:
  name: grafted
  annotations:
    external-dns.alpha.kubernetes.io/hostname: grafted.example.org
spec:
  type: LoadBalancer
  ports: [{port: 443}]
`

// TestReposIncludes grafts a directory of another repository into b, as a Flux GitRepository's
// include does: the root that needs it renders, the checkout is left alone, and a new commit of
// the included repository re-renders.
func TestReposIncludes(t *testing.T) {
	rf := newReposFixture(t)
	inc := filepath.Join(t.TempDir(), "included")
	if err := os.MkdirAll(filepath.Join(inc, "pkg"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"pkg/kustomization.yaml": "resources: [svc.yaml]\n", "pkg/svc.yaml": includedService, "README": "x"} {
		if err := os.WriteFile(filepath.Join(inc, name), []byte(text), 0o600); err != nil { // #nosec G703 -- test temp file
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(rf.dirs["b"], "manifests/tiger/grafted"), 0o750); err != nil {
		t.Fatal(err)
	}
	rf.writeIn("b", "manifests/tiger/grafted/kustomization.yaml", "resources: [../../base/grafted]\n")
	cfg := strings.Replace(reposConfig, "    kubeconfigs: { edge-kubeconfig: edge }\nhelmRepositories", `      - { cluster: tiger, namespace: grafted, path: manifests/tiger/grafted }
    kubeconfigs: { edge-kubeconfig: edge }
    includes:
      - { url: "https://github.com/example/included.git", branch: main, fromPath: pkg, toPath: manifests/base/grafted }
helmRepositories`, 1)
	if err := os.WriteFile(rf.cfgPath, []byte(cfg), 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	incCommit := "i1"
	stage := filepath.Join(t.TempDir(), "stage")
	deps := rf.deps()
	deps.SyncInclude = func(_ context.Context, in model.RepoInclude) (string, string, error) {
		if in.URL != "https://github.com/example/included.git" || in.Branch != "main" {
			t.Errorf("include %+v", in)
		}
		return incCommit, inc, nil
	}
	deps.StageDir = func(repo string) string { return filepath.Join(stage, repo) }
	run := func() Result {
		t.Helper()
		r, err := Run(context.Background(), rf.db, deps)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := run()
	if r.Errors != 2 || !slices.Contains(rf.keys(), "b/tiger/grafted/Service/grafted") {
		t.Fatalf("result %+v, keys %v", r, rf.keys())
	}
	want := []model.IncludeState{{URL: "https://github.com/example/included.git", Branch: "main", FromPath: "pkg", ToPath: "manifests/base/grafted", Commit: "i1"}}
	if !reflect.DeepEqual(r.Repos[1].Includes, want) || r.Repos[0].Includes != nil {
		t.Errorf("repos = %+v", r.Repos)
	}
	if _, err := os.Stat(filepath.Join(rf.dirs["b"], "manifests/base/grafted")); !os.IsNotExist(err) {
		t.Errorf("the checkout was modified: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stage, "b", "manifests/base/grafted/README")); !os.IsNotExist(err) {
		t.Errorf("fromPath not honored: %v", err)
	}
	inv, err := rf.db.GetInventory(context.Background(), model.InventoryParams{}, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(inv.Header.Repos[1].Includes, want) {
		t.Errorf("header includes = %+v", inv.Header.Repos[1].Includes)
	}
	if !run().Skipped {
		t.Error("unchanged include re-rendered")
	}
	incCommit = "i2"
	if run().Skipped {
		t.Error("a new commit of the included repository skipped")
	}

	// An include that cannot be fetched keeps b's endpoints, like a failed fetch of b.
	deps.SyncInclude = func(context.Context, model.RepoInclude) (string, string, error) {
		return "", "", errors.New("no route")
	}
	rf.commits["a"] = "a2"
	r = run()
	if r.Removed != 0 || !strings.Contains(r.Repos[1].Error, "include https://github.com/example/included.git (branch main): no route") {
		t.Errorf("result = %+v", r)
	}
	if e := rf.endpoint("b/tiger/grafted/Service/grafted"); e.RemovedAt != nil {
		t.Error("grafted endpoint removed")
	}
}

func TestStageCheckoutRefusesEscapes(t *testing.T) {
	src, inc := t.TempDir(), t.TempDir()
	for _, g := range []graft{{dir: inc, fromPath: "../x", toPath: "d"}, {dir: inc, fromPath: "", toPath: "../d"}, {dir: inc, toPath: "."}} {
		if err := stageCheckout(src, filepath.Join(t.TempDir(), "s"), []graft{g}); err == nil {
			t.Errorf("graft %+v accepted", g)
		}
	}
}

// TestReposRenderFailureIsRetried: a repository fetched but not rendered (here its staging fails)
// keeps its endpoints, roots and render errors, and is rendered again by the next sync although
// no commit changed.
func TestReposRenderFailureIsRetried(t *testing.T) {
	rf := newReposFixture(t)
	inc := filepath.Join(t.TempDir(), "included")
	if err := os.MkdirAll(filepath.Join(inc, "pkg"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"pkg/kustomization.yaml": "resources: [svc.yaml]\n", "pkg/svc.yaml": includedService} {
		if err := os.WriteFile(filepath.Join(inc, name), []byte(text), 0o600); err != nil { // #nosec G703 -- test temp file
			t.Fatal(err)
		}
	}
	cfg := strings.Replace(reposConfig, "    kubeconfigs: { edge-kubeconfig: edge }\nhelmRepositories", `    kubeconfigs: { edge-kubeconfig: edge }
    includes:
      - { url: "https://github.com/example/included.git", toPath: manifests/base/grafted, fromPath: pkg }
helmRepositories`, 1)
	if err := os.WriteFile(rf.cfgPath, []byte(cfg), 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	stage := filepath.Join(t.TempDir(), "stage")
	deps := rf.deps()
	deps.RenderRetry = 10000 * time.Hour
	deps.SyncInclude = func(context.Context, model.RepoInclude) (string, string, error) { return "i1", inc, nil }
	deps.StageDir = func(repo string) string { return filepath.Join(stage, repo) }
	run := func() Result {
		t.Helper()
		r, err := Run(context.Background(), rf.db, deps)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ctx := context.Background()
	run()
	before, err := rf.db.GetStatus(ctx, rf.clock)
	if err != nil {
		t.Fatal(err)
	}

	// Staging fails: its parent is a file.
	if err := os.RemoveAll(stage); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stage, []byte("x"), 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	rf.commits["a"] = "a2"
	rf.clock = rf.clock.Add(time.Minute)
	r := run()
	if r.Skipped || r.Repos[1].Error == "" || r.Repos[1].Commit != "b1" || r.Repos[1].Rendered || r.Removed != 0 {
		t.Fatalf("failing run: %+v", r)
	}
	if e := rf.endpoint("b/tiger/osg/Service/collector"); !slices.Contains(e.Notes, "stale: repository b could not be synced") {
		t.Errorf("b notes = %v", e.Notes)
	}
	after, err := rf.db.GetStatus(ctx, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Roots) != len(before.Roots) || len(after.RenderErrors) != len(before.RenderErrors) {
		t.Errorf("roots %d -> %d, render errors %d -> %d", len(before.Roots), len(after.Roots), len(before.RenderErrors), len(after.RenderErrors))
	}
	if after.SyncRuns[0].RootsOK+after.SyncRuns[0].RootsFailed >= before.SyncRuns[0].RootsOK+before.SyncRuns[0].RootsFailed {
		t.Errorf("kept roots counted as rendered: %+v", after.SyncRuns[0])
	}
	inv, err := rf.db.GetInventory(ctx, model.InventoryParams{Repo: "b"}, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range inv.Rows {
		if row.RootOrigin == "" {
			t.Errorf("%s lost its root origin", row.Key)
		}
	}
	if b := inv.Header.Repos[1]; b.Commit != "b1" || b.Error == "" {
		t.Errorf("header b = %+v", b)
	}

	// The failure goes away: the next sync renders b again although nothing changed.
	if err := os.Remove(stage); err != nil {
		t.Fatal(err)
	}
	rf.clock = rf.clock.Add(time.Minute)
	if r := run(); r.Skipped || r.Repos[1].Error != "" {
		t.Fatalf("recovery run: %+v", r)
	}
	if e := rf.endpoint("b/tiger/osg/Service/collector"); len(e.Notes) != 0 {
		t.Errorf("b notes after recovery = %v", e.Notes)
	}
	if !run().Skipped {
		t.Error("a sync after the recovery was not skipped")
	}
}

// TestReposFailedRunRecordsRepos: a run that fails records its repositories, so its fingerprint
// is never shown as a commit.
func TestReposFailedRunRecordsRepos(t *testing.T) {
	rf := newReposFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deps := rf.deps()
	inner := deps.MakeRenderDeps
	deps.MakeRenderDeps = func(repoPath string) render.Deps {
		rd := inner(repoPath)
		build := rd.KustomizeBuild
		rd.KustomizeBuild = func(ctx context.Context, rel string) ([]*manifest.Map, error) {
			cancel()
			return build(ctx, rel)
		}
		return rd
	}
	if _, err := Run(ctx, rf.db, deps); err == nil {
		t.Fatal("a cancelled sync succeeded")
	}
	st, err := rf.db.GetStatus(context.Background(), rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.SyncRuns) != 1 || st.SyncRuns[0].Status != db.SyncFailed || len(st.SyncRuns[0].Repos) != 2 || st.SyncRuns[0].Repos[0].Commit != "a1" {
		t.Errorf("runs = %+v", st.SyncRuns)
	}
}
