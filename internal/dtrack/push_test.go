package dtrack

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/scan"
)

var tPush = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

const (
	grafana = "docker.io/grafana/grafana:11.2.0"
	nginx   = "docker.io/library/nginx:1.27"
)

func rec(key string, mod func(*model.EndpointRecord)) model.EndpointRecord {
	parts := strings.Split(key, "/")
	host := parts[len(parts)-1]
	r := model.EndpointRecord{
		Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: "x", SourcePath: "manifests/production",
		Type: "http", Address: "https://" + host,
		Detail:       model.EndpointDetail{Hosts: []string{host}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
		Backend:      model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}},
		PrimaryImage: grafana, Notes: []string{}, ContextHash: "h",
	}
	if mod != nil {
		mod(&r)
	}
	return r
}

func withImage(img string) func(*model.EndpointRecord) {
	return func(r *model.EndpointRecord) { r.PrimaryImage = img }
}

type pushEnv struct {
	t       *testing.T
	ctx     context.Context
	db      *db.DB
	dt      *fakeDT
	sbomDir string
}

func newPushEnv(t *testing.T) *pushEnv {
	ctx := context.Background()
	d, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return &pushEnv{t: t, ctx: ctx, db: d, dt: newFakeDT(t, []string{"Worklist: weekday digest"}, false), sbomDir: t.TempDir()}
}

// sync records a finished sync whose inventory is exactly these endpoints.
func (e *pushEnv) sync(records []model.EndpointRecord, commit string) {
	e.t.Helper()
	run, err := e.db.StartSyncRun(e.ctx, commit, "cfg", tPush)
	if err == nil {
		_, err = e.db.UpsertEndpoints(e.ctx, records, tPush)
	}
	keys := make([]string, len(records))
	for i, r := range records {
		keys[i] = r.Key
	}
	if err == nil {
		_, err = e.db.MarkRemoved(e.ctx, keys, nil, tPush)
	}
	if err == nil {
		err = e.db.FinishSyncRun(e.ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsOK: 1}, tPush)
	}
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *pushEnv) scan(key, summary string) {
	e.t.Helper()
	ep, err := e.db.GetEndpointByKey(e.ctx, key)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.db.SaveScanSuccess(e.ctx, ep.ID, db.ScanSuccess{
		Model: "qwen3", ContextHash: "h", Digests: map[string]string{},
		Output: model.ScanOutput{Summary: summary, Components: []model.Component{{
			Container: "grafana", Name: "grafana", DisplayName: "Grafana", Version: model.Ptr("11.2.0"), Role: "server", Evidence: "binary", Confidence: "high",
		}}},
		StartedAt: tPush, FinishedAt: tPush,
	}, 24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *pushEnv) pushWith(ctx context.Context, key string) (*PushSummary, error) {
	return Push(ctx, e.db, PushDeps{DT: NewAPI(e.dt.srv.URL+"/", key, nil), SbomDir: e.sbomDir})
}

func (e *pushEnv) push() *PushSummary {
	e.t.Helper()
	s, err := e.pushWith(e.ctx, e.dt.apiKey)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func expect(t *testing.T, got *PushSummary, want PushSummary) {
	t.Helper()
	if got == nil {
		t.Fatalf("summary nil, want %+v", want)
	}
	if *got != want {
		t.Errorf("summary = %+v, want %+v", *got, want)
	}
}

func TestPushNothingBeforeFirstSync(t *testing.T) {
	e := newPushEnv(t)
	if s := e.push(); s != nil {
		t.Errorf("summary %+v", s)
	}
	if len(e.dt.calls) != 0 {
		t.Errorf("calls %v", e.dt.calls)
	}
}

func TestPushFirst(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil), rec("tiger/osg/Ingress/b/b.org", withImage(nginx))}, "abc123")
	e.scan("tiger/osg/Ingress/a/a.org", "Grafana dashboards.")
	expect(t, e.push(), PushSummary{Endpoints: 2, Pushed: 2})
	if got := e.dt.containers(); !slices.Equal(got, []string{"https://a.org@11.2.0", "https://b.org@1.27"}) {
		t.Errorf("containers %v", got)
	}
	cluster, ns, a := e.dt.project("tiger"), e.dt.project("tiger/osg"), e.dt.project("https://a.org")
	if ns.Parent != cluster.UUID || a.Parent != ns.UUID || !a.Latest || !a.Active || a.Description != "Grafana dashboards." {
		t.Errorf("tree: cluster %+v ns %+v a %+v", cluster, ns, a)
	}
	if !slices.Contains(a.Tags, "scanned") || a.Properties["summary"] != "Grafana dashboards." || a.Properties["endpoint"] != "tiger/osg/Ingress/a/a.org" {
		t.Errorf("a = %+v", a)
	}
	if len(e.dt.bomsFor("https://a.org")) != 1 || !slices.Equal(e.dt.rules[0].Projects, []string{cluster.UUID}) {
		t.Errorf("boms %d, rule projects %v", len(e.dt.bomsFor("https://a.org")), e.dt.rules[0].Projects)
	}
}

func TestPushWrongKey(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	if _, err := e.pushWith(e.ctx, "wrong"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("err = %v", err)
	}
}

func TestPushUnchanged(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil), rec("tiger/osg/Ingress/b/b.org", withImage(nginx))}, "abc123")
	e.push()
	before := len(e.dt.calls)
	expect(t, e.push(), PushSummary{Endpoints: 2, Unchanged: 2})
	for _, c := range e.dt.calls[before:] {
		if !strings.HasPrefix(c, "GET") {
			t.Errorf("write on an unchanged push: %s", c)
		}
	}
	if len(e.dt.boms) != 2 {
		t.Errorf("%d boms", len(e.dt.boms))
	}
}

func TestPushOnlyChanged(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil), rec("tiger/osg/Ingress/b/b.org", withImage(nginx))}, "abc123")
	e.push()
	e.scan("tiger/osg/Ingress/a/a.org", "Now scanned.")
	expect(t, e.push(), PushSummary{Endpoints: 2, Pushed: 1, Unchanged: 1})
	if len(e.dt.bomsFor("https://a.org")) != 2 || len(e.dt.bomsFor("https://b.org")) != 1 || e.dt.project("https://a.org").Properties["summary"] != "Now scanned." {
		t.Error("changed endpoint not pushed again")
	}
}

func TestPushUsesCycloneDX(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	if err := e.db.PutImage(e.ctx, grafana, "sha256:abc", tPush); err != nil {
		t.Fatal(err)
	}
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"openssl","version":"3.0.1","purl":"pkg:apk/alpine/openssl@3.0.1"}]}`
	if err := os.WriteFile(scan.CycloneDXFile(e.sbomDir, "sha256:abc"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	e.push()
	a := e.dt.project("https://a.org")
	if !slices.Contains(a.Tags, "sbom:syft") || a.Properties["digest"] != "sha256:abc" {
		t.Errorf("a = %+v", a)
	}
	comps := e.dt.bomsFor("https://a.org")[0].bom["components"].([]any)
	if !slices.ContainsFunc(comps, func(c any) bool { return c.(map[string]any)["name"] == "openssl" }) {
		t.Errorf("components %v", comps)
	}
}

func TestPushNewImage(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	e.push()
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", withImage("docker.io/grafana/grafana:11.3.0"))}, "def456")
	e.push()
	if got := e.dt.containers(); !slices.Equal(got, []string{"https://a.org@11.2.0 (inactive)", "https://a.org@11.3.0"}) || !e.dt.project("https://a.org", "11.3.0").Latest {
		t.Errorf("containers %v", got)
	}
}

func TestPushRetiresAndRestores(t *testing.T) {
	e := newPushEnv(t)
	both := []model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil), rec("tiger/osg/Ingress/b/b.org", withImage(nginx))}
	e.sync(both, "abc123")
	e.push()
	e.sync(both[:1], "def456")
	expect(t, e.push(), PushSummary{Endpoints: 1, Retired: 1, Unchanged: 1})
	if got := e.dt.containers(); !slices.Equal(got, []string{"https://a.org@11.2.0", "https://b.org@1.27 (inactive)"}) {
		t.Errorf("containers %v", got)
	}
	e.sync(both, "ghi789")
	expect(t, e.push(), PushSummary{Endpoints: 2, Pushed: 1, Unchanged: 1})
	if got := e.dt.containers(); !slices.Equal(got, []string{"https://a.org@11.2.0", "https://b.org@1.27"}) {
		t.Errorf("containers %v", got)
	}
}

func TestPushRecreatesDeleted(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	e.push()
	e.dt.remove(e.dt.project("https://a.org").UUID)
	expect(t, e.push(), PushSummary{Endpoints: 1, Pushed: 1})
	if got := e.dt.containers(); !slices.Equal(got, []string{"https://a.org@11.2.0"}) {
		t.Errorf("containers %v", got)
	}
}

func TestPushRulesForbidden(t *testing.T) {
	e := newPushEnv(t)
	e.dt = newFakeDT(t, nil, true)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	expect(t, e.push(), PushSummary{Endpoints: 1, Pushed: 1})
}

func TestPushTagMovesBackAndForth(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	for _, d := range []string{"sha256:aaa", "sha256:bbb", "sha256:aaa", "sha256:bbb"} {
		if err := e.db.PutImage(e.ctx, grafana, d, tPush); err != nil {
			t.Fatal(err)
		}
		expect(t, e.push(), PushSummary{Endpoints: 1, Pushed: 1})
	}
	want := []string{"https://a.org@11.2.0", "https://a.org@11.2.0 (aaa) (inactive)", "https://a.org@11.2.0 (aaa) 2 (inactive)", "https://a.org@11.2.0 (bbb) (inactive)"}
	if got := e.dt.containers(); !slices.Equal(got, want) {
		t.Errorf("containers %v", got)
	}
	if got := e.dt.project("https://a.org", "11.2.0").Properties["digest"]; got != "sha256:bbb" {
		t.Errorf("digest %s", got)
	}
}

func TestPushRetriesFailedUpload(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil), rec("tiger/osg/Ingress/b/b.org", withImage(nginx))}, "abc123")
	e.dt.failBom = true
	expect(t, e.push(), PushSummary{Endpoints: 2, Failed: 2})
	e.dt.failBom = false
	expect(t, e.push(), PushSummary{Endpoints: 2, Pushed: 2})
	if len(e.dt.boms) != 2 {
		t.Errorf("%d boms", len(e.dt.boms))
	}
}

func TestPushGivesUpAfterFiveFailures(t *testing.T) {
	e := newPushEnv(t)
	var recs []model.EndpointRecord
	for _, h := range []string{"a", "b", "c", "d", "e", "f"} {
		recs = append(recs, rec("tiger/osg/Ingress/"+h+"/"+h+".org", nil))
	}
	e.sync(recs, "abc123")
	e.dt.failBom = true
	if _, err := e.pushWith(e.ctx, e.dt.apiKey); err == nil || !strings.Contains(err.Error(), "5 endpoints in a row failed") {
		t.Errorf("err = %v", err)
	}
}

func TestPushLeavesForeignProjects(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil)}, "abc123")
	e.push()
	e.dt.projects = append(e.dt.projects, &fakeProject{UUID: "foreign", Name: "someone-elses-app", Classifier: "APPLICATION", Active: true, Latest: true,
		Tags: []string{"cluster:tiger"}, Properties: map[string]string{}})
	e.push()
	for _, n := range []string{"someone-elses-app", "tiger", "tiger/osg"} {
		if !e.dt.project(n).Active {
			t.Errorf("%s set inactive", n)
		}
	}
}

func TestPushPages(t *testing.T) {
	e := newPushEnv(t)
	var recs []model.EndpointRecord
	for i := range 105 {
		h := "e" + strconv.Itoa(i)
		recs = append(recs, rec("tiger/osg/Ingress/"+h+"/"+h+".org", nil))
	}
	e.sync(recs, "abc123")
	expect(t, e.push(), PushSummary{Endpoints: 105, Pushed: 105})
	expect(t, e.push(), PushSummary{Endpoints: 105, Unchanged: 105})
}

func TestPushStoppedMidRun(t *testing.T) {
	e := newPushEnv(t)
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", nil), rec("tiger/osg/Ingress/b/b.org", withImage(nginx))}, "abc123")
	e.push()
	e.sync([]model.EndpointRecord{rec("tiger/osg/Ingress/a/a.org", withImage("docker.io/grafana/grafana:11.3.0"))}, "def456")
	ctx, cancel := context.WithCancel(e.ctx)
	// Cancelled once DT's project list has been read: the run stops before the first endpoint.
	s, err := Push(ctx, e.db, PushDeps{DT: cancelAfterList{API: NewAPI(e.dt.srv.URL, e.dt.apiKey, nil), cancel: cancel}, SbomDir: e.sbomDir})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Aborted || s.Retired != 0 || !slices.Contains(e.dt.containers(), "https://b.org@1.27") {
		t.Errorf("summary %+v, containers %v", s, e.dt.containers())
	}
}

// cancelAfterList cancels the push's context after the notification rules are read.
type cancelAfterList struct {
	API
	cancel context.CancelFunc
}

func (c cancelAfterList) Call(ctx context.Context, method, p string, body any) (*http.Response, error) {
	resp, err := c.API.Call(ctx, method, p, body)
	if p == "/v1/notification/rule" && method == "GET" {
		c.cancel()
	}
	return resp, err
}
