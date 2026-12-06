package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/ordjson"
)

const resultJSON = `{"summary":"Static website behind oauth2-proxy.","components":[` +
	`{"name":"nginx","display_name":"nginx","version":"1.27.3","role":"server","container":"web","evidence":"syft","confidence":"high"},` +
	`{"name":"oauth2-proxy","version":"7.6.0","role":"proxy","container":"oauth2-proxy","evidence":"tag","confidence":"high"}]}`

// fakeImages is ImageTools over a fixed digest table and one test layout.
type fakeImages struct {
	mu        sync.Mutex
	digests   map[string]string
	layout    string
	digestErr []error // returned (and consumed) by the next Digest calls
	digestAll error   // returned by every Digest call while set
	digestRef []string
	configRef []string
	pullRef   []string
	sbomCdx   []string
}

func newFakeImages(t *testing.T) *fakeImages {
	return &fakeImages{
		digests: map[string]string{"nginx:1.27": "sha256:aaa", "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0": "sha256:ppp"},
		layout:  makeOciLayout(t, [][]layerFile{{{"/etc/nginx/nginx.conf", "worker_processes auto; # nginx/1.27.3"}}}, false),
	}
}

func (f *fakeImages) Digest(_ context.Context, ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.digestRef = append(f.digestRef, ref)
	if len(f.digestErr) > 0 {
		err := f.digestErr[0]
		f.digestErr = f.digestErr[1:]
		return "", err
	}
	if f.digestAll != nil {
		return "", f.digestAll
	}
	if d, ok := f.digests[ref]; ok {
		return d, nil
	}
	return "sha256:zzz", nil
}

func (f *fakeImages) Config(_ context.Context, ref string) (ImageConfig, error) {
	f.configRef = append(f.configRef, ref)
	return ImageConfig{Entrypoint: []string{}, Cmd: []string{"nginx"}, Env: []string{"NGINX_VERSION=1.27.3"}, Labels: ordjson.NewObject(), ExposedPorts: []string{}}, nil
}

func (f *fakeImages) Pull(_ context.Context, ref, dir string) error {
	f.pullRef = append(f.pullRef, ref)
	return os.CopyFS(dir, os.DirFS(f.layout))
}

func (f *fakeImages) Sbom(_ context.Context, _ string, cdx string) (SbomResult, error) {
	f.sbomCdx = append(f.sbomCdx, cdx)
	if cdx != "" {
		if err := os.MkdirAll(filepath.Dir(cdx), 0o750); err != nil {
			return SbomResult{}, err
		}
		if err := os.WriteFile(cdx, []byte("{}"), 0o600); err != nil {
			return SbomResult{}, err
		}
	}
	return SbomResult{SyftVersion: "1.0", Packages: []Package{
		{Name: "nginx", Version: "1.27.3-r1", Type: "apk", Locations: []string{}},
		{Name: "oauth2-proxy", Version: "v7.6.0", Type: "go-module", Locations: []string{}},
	}, OS: &model.OSFacts{
		Distro:   &model.OSRelease{ID: "alpine", VersionID: "3.21.3"},
		Packages: []model.OSPackage{{Name: "nginx", Version: "1.27.3-r1", Type: "apk", Maintainer: "Jakub Jirutka <jakub@jirutka.cz>"}},
	}}, nil
}

func scanRecord(key string) model.EndpointRecord {
	return model.EndpointRecord{
		Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: key, SourcePath: "manifests/production",
		Type: "http", Address: "https://" + key + ".example.org",
		Detail: model.EndpointDetail{Hosts: []string{key + ".example.org"}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
		Backend: model.Backend{
			Services: []model.ServiceRef{{Name: "web", Port: model.PortName("http")}},
			Workloads: []model.BackendWorkload{{Kind: "Deployment", Name: key, Containers: []model.ContainerInfo{
				ctrOf("web", "nginx:1.27", false), ctrOf("oauth2-proxy", "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", true),
			}}},
		},
		PrimaryImage: "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", Notes: []string{}, ContextHash: "h1",
	}
}

type scanEnv struct {
	t       *testing.T
	ctx     context.Context
	db      *db.DB
	images  *fakeImages
	workDir string
}

func newScanEnv(t *testing.T) *scanEnv {
	ctx := context.Background()
	d, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return &scanEnv{t: t, ctx: ctx, db: d, images: newFakeImages(t), workDir: t.TempDir()}
}

func (e *scanEnv) insert(key string) *model.EndpointRow {
	e.t.Helper()
	if _, err := e.db.UpsertEndpoints(e.ctx, []model.EndpointRecord{scanRecord(key)}, mustTime("2026-11-18T00:00:00Z")); err != nil {
		e.t.Fatal(err)
	}
	ep, err := e.db.GetEndpointByKey(e.ctx, key)
	if err != nil {
		e.t.Fatal(err)
	}
	return ep
}

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func (e *scanEnv) deps(create ChatCreate, now string) *Deps {
	return &Deps{Images: e.images, Create: create, Model: "test-model", WorkDir: e.workDir,
		Now: func() time.Time { return mustTime(now) }, RescanAfter: 7 * 24 * time.Hour}
}

const t0 = "2026-11-19T00:00:00Z"

func always(t *testing.T, raw string) ChatCreate {
	return func(context.Context, *ordjson.Object) (*ordjson.Object, error) { return submit(t, raw), nil }
}

func (e *scanEnv) scan(ep *model.EndpointRow, d *Deps) string {
	e.t.Helper()
	st, err := RunScan(e.ctx, e.db, ep, d)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

type compRow struct {
	Name, Confidence string
	Version          *string
	Unverified       int
}

func (e *scanEnv) components(scanID int64) []compRow {
	rows, err := e.db.SQL().QueryContext(e.ctx, "SELECT name, version, confidence, unverified FROM components WHERE scan_id=? ORDER BY name", scanID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []compRow
	for rows.Next() {
		var r compRow
		if err := rows.Scan(&r.Name, &r.Version, &r.Confidence, &r.Unverified); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestRunScanSuccess(t *testing.T) {
	e := newScanEnv(t)
	a, b := e.insert("a"), e.insert("b")
	if e.scan(a, e.deps(always(t, resultJSON), t0)) != StatusOK || e.scan(b, e.deps(always(t, resultJSON), t0)) != StatusOK {
		t.Fatal("scan failed")
	}
	if len(e.images.pullRef) != 2 || len(e.images.sbomCdx) != 2 {
		t.Errorf("pulls %v, sboms %d", e.images.pullRef, len(e.images.sbomCdx))
	}
	ep, _ := e.db.GetEndpoint(e.ctx, a.ID)
	if ep.CurrentScanID == nil {
		t.Fatal("no current scan")
	}
	digests, _ := e.db.CurrentDigests(e.ctx, a.ID)
	if digests["web"] != "sha256:aaa" || digests["oauth2-proxy"] != "sha256:ppp" || len(digests) != 2 {
		t.Errorf("digests = %v", digests)
	}
	if facts, err := e.db.GetOSFacts(e.ctx, "sha256:aaa"); err != nil || facts == nil || facts.Distro == nil || facts.Distro.ID != "alpine" ||
		len(facts.Packages) != 1 || facts.Packages[0].Maintainer == "" {
		t.Errorf("os facts = %+v, %v", facts, err)
	}
	comps := e.components(*ep.CurrentScanID)
	if len(comps) != 2 || comps[0].Name != "nginx" || *comps[0].Version != "1.27.3" || comps[0].Confidence != "high" || comps[0].Unverified != 0 ||
		comps[1].Name != "oauth2-proxy" || *comps[1].Version != "7.6.0" {
		t.Errorf("components = %+v", comps)
	}
	var mdl, summary, status string
	if err := e.db.SQL().QueryRowContext(e.ctx, "SELECT model, summary, status FROM scans WHERE id=?", *ep.CurrentScanID).Scan(&mdl, &summary, &status); err != nil ||
		mdl != "test-model" || summary != "Static website behind oauth2-proxy." || status != "ok" {
		t.Errorf("scan row %s %s %s %v", mdl, summary, status, err)
	}
}

func TestRunScanPinsDigests(t *testing.T) {
	e := newScanEnv(t)
	e.scan(e.insert("a"), e.deps(always(t, resultJSON), t0))
	if !slices.Contains(e.images.pullRef, "nginx:1.27@sha256:aaa") || !slices.Contains(e.images.configRef, "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0@sha256:ppp") {
		t.Errorf("pulls %v configs %v", e.images.pullRef, e.images.configRef)
	}
}

func sequence(rs ...*ordjson.Object) (ChatCreate, *script) {
	s := &script{responses: rs}
	return s.create, s
}

func TestRunScanRepairsInvalidResult(t *testing.T) {
	e := newScanEnv(t)
	create, _ := sequence(submit(t, `{"components":[]}`), submit(t, resultJSON))
	if st := e.scan(e.insert("a"), e.deps(create, t0)); st != StatusOK {
		t.Errorf("status %s", st)
	}
}

func TestRunScanFileTools(t *testing.T) {
	e := newScanEnv(t)
	create, s := sequence(call(t, "read_file", `{"container":"web","path":"/etc/nginx/nginx.conf"}`), submit(t, resultJSON))
	if st := e.scan(e.insert("a"), e.deps(create, t0)); st != StatusOK {
		t.Fatalf("status %s", st)
	}
	if got := toolContents(s.bodies[1]); len(got) != 1 || got[0] != "worker_processes auto; # nginx/1.27.3" {
		t.Errorf("tool output %q", got)
	}
	entries, _ := os.ReadDir(filepath.Join(e.workDir, "tmp"))
	if len(entries) != 0 {
		t.Errorf("tmp left: %v", entries)
	}
}

func TestRunScanUnverifiedVersion(t *testing.T) {
	e := newScanEnv(t)
	a := e.insert("a")
	raw := `{"summary":"s","components":[{"name":"nginx","version":"9.9.9","role":"server","container":"web","evidence":"syft","confidence":"high"}]}`
	e.scan(a, e.deps(always(t, raw), t0))
	ep, _ := e.db.GetEndpoint(e.ctx, a.ID)
	if c := e.components(*ep.CurrentScanID); c[0].Confidence != "low" || c[0].Unverified != 1 {
		t.Errorf("components %+v", c)
	}
}

func (e *scanEnv) failedScan() (status, msg string) {
	e.t.Helper()
	if err := e.db.SQL().QueryRowContext(e.ctx, "SELECT status, error FROM scans").Scan(&status, &msg); err != nil {
		e.t.Fatal(err)
	}
	return status, msg
}

func TestRunScanModelFailure(t *testing.T) {
	e := newScanEnv(t)
	a := e.insert("a")
	fail := func(context.Context, *ordjson.Object) (*ordjson.Object, error) { return nil, errors.New("boom") }
	if st := e.scan(a, e.deps(fail, t0)); st != StatusFailed {
		t.Errorf("status %s", st)
	}
	ep, _ := e.db.GetEndpoint(e.ctx, a.ID)
	if st, msg := e.failedScan(); ep.ScanFailures != 1 || st != "failed" || msg != "boom" {
		t.Errorf("failures %d, scan %s %q", ep.ScanFailures, st, msg)
	}
}

func TestRunScanImageFailure(t *testing.T) {
	e := newScanEnv(t)
	e.images.digestErr = []error{errors.New("registry down")}
	if st := e.scan(e.insert("a"), e.deps(nil, t0)); st != StatusFailed {
		t.Errorf("status %s", st)
	}
	if _, msg := e.failedScan(); msg != "registry down" {
		t.Errorf("error %q", msg)
	}
}

func TestRunScanRateLimited(t *testing.T) {
	e := newScanEnv(t)
	a := e.insert("a")
	limited := func(context.Context, *ordjson.Object) (*ordjson.Object, error) {
		return nil, &RateLimitedError{RetryAfter: 5 * time.Second}
	}
	_, err := RunScan(e.ctx, e.db, a, e.deps(limited, t0))
	var rl *RateLimitedError
	if !errors.As(err, &rl) {
		t.Fatalf("err = %v", err)
	}
	ep, _ := e.db.GetEndpoint(e.ctx, a.ID)
	var n int
	_ = e.db.SQL().QueryRowContext(e.ctx, "SELECT count(*) FROM scans").Scan(&n)
	if ep.ScanFailures != 0 || n != 0 {
		t.Errorf("failures %d, scans %d", ep.ScanFailures, n)
	}
}

func TestRunScanDigestCache(t *testing.T) {
	e := newScanEnv(t)
	a := e.insert("a")
	e.scan(a, e.deps(always(t, resultJSON), "2026-11-19T00:00:00Z"))
	e.scan(a, e.deps(always(t, resultJSON), "2026-11-19T00:30:00Z"))
	if len(e.images.digestRef) != 2 {
		t.Errorf("%d digest calls after the cached rescan", len(e.images.digestRef))
	}
	e.scan(a, e.deps(always(t, resultJSON), "2026-11-19T02:00:00Z"))
	if len(e.images.digestRef) != 4 {
		t.Errorf("%d digest calls after an hour", len(e.images.digestRef))
	}
}

func TestRunScanWritesCycloneDX(t *testing.T) {
	e := newScanEnv(t)
	sbomDir := filepath.Join(e.workDir, "sboms")
	d := e.deps(always(t, resultJSON), t0)
	d.SbomDir = sbomDir
	if st := e.scan(e.insert("a"), d); st != StatusOK {
		t.Fatal(st)
	}
	if want := []string{filepath.Join(sbomDir, "aaa.cdx.json"), filepath.Join(sbomDir, "ppp.cdx.json")}; !slices.Equal(e.images.sbomCdx, want) {
		t.Errorf("sbom calls %v", e.images.sbomCdx)
	}
	entries, _ := os.ReadDir(sbomDir)
	if len(entries) != 2 {
		t.Errorf("sbom dir %v", entries)
	}
}

func TestRunScanCataloguesAgainForCycloneDX(t *testing.T) {
	e := newScanEnv(t)
	sbomDir := filepath.Join(e.workDir, "sboms")
	e.scan(e.insert("a"), e.deps(always(t, resultJSON), t0))
	if len(e.images.sbomCdx) != 2 {
		t.Fatalf("%d sbom runs", len(e.images.sbomCdx))
	}
	d := e.deps(always(t, resultJSON), t0)
	d.SbomDir = sbomDir
	e.scan(e.insert("b"), d)
	if len(e.images.sbomCdx) != 4 {
		t.Errorf("%d sbom runs after adding the SBOM dir", len(e.images.sbomCdx))
	}
	e.scan(e.insert("c"), d)
	if len(e.images.sbomCdx) != 4 {
		t.Errorf("%d sbom runs with both files present", len(e.images.sbomCdx))
	}
}

func TestRefreshDigests(t *testing.T) {
	e := newScanEnv(t)
	a := e.insert("a")
	e.scan(a, e.deps(always(t, resultJSON), t0))
	if n, err := RefreshDigests(e.ctx, e.db, e.images, 10, mustTime("2026-11-19T03:00:00Z")); err != nil || n != 0 {
		t.Fatalf("unchanged: %d %v", n, err)
	}
	e.images.digests["nginx:1.27"] = "sha256:bbb"
	if n, err := RefreshDigests(e.ctx, e.db, e.images, 10, mustTime("2026-11-19T04:00:00Z")); err != nil || n != 1 {
		t.Fatalf("changed: %d %v", n, err)
	}
	if ep, _ := e.db.GetEndpoint(e.ctx, a.ID); !ep.NeedsRescan {
		t.Error("not queued for a rescan")
	}
}

func TestRefreshDigestsRegistryErrors(t *testing.T) {
	e := newScanEnv(t)
	e.scan(e.insert("a"), e.deps(always(t, resultJSON), t0))
	e.images.digestAll = errors.New("down")
	if n, err := RefreshDigests(e.ctx, e.db, e.images, 10, mustTime("2026-11-19T03:00:00Z")); err != nil || n != 0 {
		t.Errorf("%d %v", n, err)
	}
}
