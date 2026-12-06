package sync

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/manifest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/render"
)

const cacheDeployment = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: cache}
spec:
  selector: {matchLabels: {app: cache}}
  template:
    metadata: {labels: {app: cache}}
    spec:
      hostNetwork: true
      containers:
        - name: pelican
          image: hub.example.org/pelican/cache:v7.10.2
          ports: [{containerPort: 8443}]
          env: [{name: PELICAN_SERVER_HOSTNAME, value: cache.example.org}]
`

type fixture struct {
	t       *testing.T
	repo    string
	cfgPath string
	db      *db.DB
	commit  string
	clock   time.Time
	// helm renders the HelmRelease; nil renders cacheDeployment with a note.
	helm func() (render.HelmResult, error)
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target) // #nosec G122 G703 -- copying a test fixture
		case info.IsDir():
			return os.MkdirAll(target, 0o750)
		}
		b, err := os.ReadFile(p) // #nosec G122 G304 -- copying a test fixture
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600) // #nosec G703 -- copying a test fixture
	})
	if err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	tmp := t.TempDir()
	f := &fixture{t: t, repo: filepath.Join(tmp, "repo"), cfgPath: filepath.Join(tmp, "inventory.yaml"), commit: "c1",
		clock: time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)}
	copyDir(t, filepath.Join("..", "..", "testdata", "repo"), f.repo)
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "inventory.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfgPath, b, 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	if f.db, err = db.Open(context.Background(), ":memory:"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.db.Close() })
	return f
}

func (f *fixture) deps() Deps {
	return Deps{
		SyncRepo:   func(context.Context) (string, string, error) { return f.commit, f.repo, nil },
		LoadConfig: func() (model.InventoryConfig, string, error) { return config.Load(f.cfgPath) },
		MakeRenderDeps: func(repoPath string) render.Deps {
			return render.Deps{
				KustomizeBuild: render.Kustomizer(repoPath),
				RenderHelmRelease: func(context.Context, *manifest.Map, render.HelmContext) (render.HelmResult, error) {
					if f.helm != nil {
						return f.helm()
					}
					return f.cacheResult([]string{"postRenderers skipped"})
				},
			}
		},
		Now: func() time.Time { return f.clock },
	}
}

func (f *fixture) cacheResult(notes []string) (render.HelmResult, error) {
	objs, err := manifest.Objects([]byte(cacheDeployment))
	return render.HelmResult{Objects: objs, Notes: notes}, err
}

func (f *fixture) run() Result {
	f.t.Helper()
	r, err := Run(context.Background(), f.db, f.deps())
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) keys() []string {
	f.t.Helper()
	rows, err := f.db.SQL().Query("SELECT key FROM endpoints WHERE removed_at IS NULL ORDER BY key")
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

func (f *fixture) endpoint(key string) *model.EndpointRow {
	f.t.Helper()
	e, err := f.db.GetEndpointByKey(context.Background(), key)
	if err != nil || e == nil {
		f.t.Fatalf("endpoint %s: %v %v", key, e, err)
	}
	return e
}

func (f *fixture) write(rel, text string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.repo, rel), []byte(text), 0o600); err != nil { // #nosec G703 -- test temp file
		f.t.Fatal(err)
	}
}

func (f *fixture) count(query string) int {
	f.t.Helper()
	var n int
	if err := f.db.SQL().QueryRow(query).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestFixtureSync(t *testing.T) {
	f := newFixture(t)
	r := f.run()
	if r.Skipped || r.Commit != "c1" || r.Endpoints != 4 || r.Removed != 0 || r.Errors != 2 {
		t.Fatalf("result = %+v", r)
	}
	want := []string{"edge/svc/Deployment/cache", "edge/svc/Deployment/origin", "tiger/osg/Ingress/web/web.example.org", "tiger/osg/Service/collector"}
	if got := f.keys(); !slices.Equal(got, want) {
		t.Errorf("keys = %v", got)
	}
	web := f.endpoint("tiger/osg/Ingress/web/web.example.org")
	if web.PrimaryImage != "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0" || web.SourcePath != "manifests/tiger/osg" || web.Address != "https://web.example.org" ||
		web.Type != model.TypeHTTP || len(web.Notes) != 0 {
		t.Errorf("web = %+v", web.EndpointRecord)
	}
	collector := f.endpoint("tiger/osg/Service/collector")
	if collector.Address != "collector.example.org" || collector.PrimaryImage != "htcondor/mini:23.0" || collector.Type != model.TypeLoadBalancer {
		t.Errorf("collector = %+v", collector.EndpointRecord)
	}
	cache := f.endpoint("edge/svc/Deployment/cache")
	if cache.Address != "cache.example.org" || cache.AddressSource != "env:PELICAN_SERVER_HOSTNAME" || cache.Type != model.TypeHost ||
		!slices.Contains(cache.Notes, "postRenderers skipped") {
		t.Errorf("cache = %+v", cache.EndpointRecord)
	}
	if a := f.endpoint("edge/svc/Deployment/origin").Address; a != "origin-cert.example.org" {
		t.Errorf("origin address = %s", a)
	}
	var status, commit string
	var ok, failed int
	if err := f.db.SQL().QueryRow("SELECT status, roots_ok, roots_failed, commit_sha FROM sync_runs").Scan(&status, &ok, &failed, &commit); err != nil {
		t.Fatal(err)
	}
	if status != "ok" || ok != 4 || failed != 1 || commit != "c1" {
		t.Errorf("sync run = %s %d %d %s", status, ok, failed, commit)
	}
	if n := f.count("SELECT count(*) FROM render_errors"); n != 2 {
		t.Errorf("render errors = %d", n)
	}
	if n := f.count("SELECT count(*) FROM roots"); n != 5 {
		t.Errorf("roots = %d", n)
	}
	if v, _ := f.db.GetState(context.Background(), db.StateRepoURL); v == nil || *v != "ssh://git@github.com/example/fixture-repo.git" {
		t.Errorf("repo_url = %v", v)
	}
}

func TestSkipUnchanged(t *testing.T) {
	f := newFixture(t)
	f.run()
	if !f.run().Skipped {
		t.Error("same commit and config not skipped")
	}
	fh, err := os.OpenFile(f.cfgPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteString("\n# touched\n")
	_ = fh.Close()
	if f.run().Skipped {
		t.Error("config change skipped")
	}
}

func TestBrokenRootKeepsEndpoints(t *testing.T) {
	f := newFixture(t)
	f.run()
	f.write("manifests/production/ingress.yaml", "not: [yaml\n")
	f.commit = "c2"
	f.clock = f.clock.Add(time.Minute)
	if r := f.run(); r.Removed != 0 {
		t.Errorf("removed = %d", r.Removed)
	}
	web := f.endpoint("tiger/osg/Ingress/web/web.example.org")
	if web.RemovedAt != nil || !slices.Equal(web.Notes, []string{"stale: root failed to render at c2"}) {
		t.Errorf("web = %+v removed %v", web.Notes, web.RemovedAt)
	}
	if f.endpoint("tiger/osg/Service/collector").RemovedAt != nil {
		t.Error("collector removed")
	}
}

func TestBrokenParentKeepsHopEndpoints(t *testing.T) {
	f := newFixture(t)
	f.run()
	f.write("manifests/tiger/remote-prod/sync.yaml", "not: [yaml\n")
	f.commit = "c2"
	f.clock = f.clock.Add(time.Minute)
	if r := f.run(); r.Removed != 0 {
		t.Errorf("removed = %d", r.Removed)
	}
	for _, key := range []string{"edge/svc/Deployment/origin", "edge/svc/Deployment/cache"} {
		e := f.endpoint(key)
		if e.RemovedAt != nil || !slices.Contains(e.Notes, "stale: root failed to render at c2") {
			t.Errorf("%s: removed %v notes %v", key, e.RemovedAt, e.Notes)
		}
	}
}

func TestFailedRootsRetriedAfterAnHour(t *testing.T) {
	f := newFixture(t)
	helmUp := false
	f.helm = func() (render.HelmResult, error) {
		if !helmUp {
			return render.HelmResult{}, errors.New("chart repo unreachable")
		}
		return f.cacheResult(nil)
	}
	f.run()
	if slices.Contains(f.keys(), "edge/svc/Deployment/cache") {
		t.Fatal("cache rendered while helm was down")
	}
	helmUp = true
	f.clock = f.clock.Add(10 * time.Minute)
	if !f.run().Skipped {
		t.Error("retried before an hour")
	}
	f.clock = f.clock.Add(60 * time.Minute)
	if f.run().Skipped {
		t.Error("not retried after an hour")
	}
	if !slices.Contains(f.keys(), "edge/svc/Deployment/cache") {
		t.Error("cache missing after retry")
	}
}

func TestRemovedObject(t *testing.T) {
	f := newFixture(t)
	f.run()
	if err := os.Remove(filepath.Join(f.repo, "manifests/production/collector.yaml")); err != nil {
		t.Fatal(err)
	}
	f.write("manifests/production/kustomization.yaml", "namespace: osg\nresources:\n  - ../base/web\n  - ingress.yaml\n")
	f.commit = "c2"
	if r := f.run(); r.Removed != 1 {
		t.Errorf("removed = %d", r.Removed)
	}
	if f.endpoint("tiger/osg/Service/collector").RemovedAt == nil {
		t.Error("collector not marked removed")
	}
	if slices.Contains(f.keys(), "tiger/osg/Service/collector") {
		t.Error("collector still listed")
	}
}

func TestContextChangeMarksRescan(t *testing.T) {
	f := newFixture(t)
	f.run()
	cm := filepath.Join(f.repo, "manifests/base/web/configmap.yaml")
	b, err := os.ReadFile(cm) // #nosec G304 -- test fixture
	if err != nil {
		t.Fatal(err)
	}
	f.write("manifests/base/web/configmap.yaml", strings.Replace(string(b), "listen 8080", "listen 8081", 1))
	f.commit = "c2"
	r := f.run()
	if !f.endpoint("tiger/osg/Ingress/web/web.example.org").NeedsRescan || f.endpoint("tiger/osg/Service/collector").NeedsRescan || r.Changed != 1 {
		t.Errorf("rescan flags wrong (changed %d)", r.Changed)
	}
}

func TestFailedRenderRecordsRun(t *testing.T) {
	f := newFixture(t)
	deps := f.deps()
	deps.SyncRepo = func(context.Context) (string, string, error) { return "c1", filepath.Join(f.repo, "missing"), nil }
	if _, err := Run(context.Background(), f.db, deps); err == nil {
		t.Fatal("sync of a missing checkout succeeded")
	}
	var status string
	var msg *string
	if err := f.db.SQL().QueryRow("SELECT status, error FROM sync_runs").Scan(&status, &msg); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || msg == nil || *msg == "" {
		t.Errorf("run = %s %v", status, msg)
	}
}
