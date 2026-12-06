package db

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/versions"
)

// readRec is the endpoint record the read tests start from.
func readRec(key string, mods ...func(*model.EndpointRecord)) model.EndpointRecord {
	r := model.EndpointRecord{
		Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: "x", SourcePath: "manifests/production",
		Type: model.TypeHTTP, Address: key,
		Detail:       model.EndpointDetail{Hosts: []string{key}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
		Backend:      model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}},
		PrimaryImage: "img:1", Notes: []string{}, ContextHash: "h",
	}
	for _, m := range mods {
		m(&r)
	}
	return r
}

const (
	keyA     = "tiger/osg/Ingress/a/a.org"
	keyCache = "edge/svc/Deployment/cache"
)

// readFixture builds the database the read tests share.
func readFixture(t *testing.T) *DB {
	t.Helper()
	ctx := context.Background()
	d := openMem(t)
	run := must[int64](t)(d.StartSyncRun(ctx, "abc123", "cfg", t0))
	ok(t, d.RecordRoots(ctx, run, []model.RootSummary{
		{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Origin: model.OriginEntrypoint, Status: "ok"},
		{Cluster: "edge", Namespace: "svc", Path: "helmrelease:remote/cache", Origin: model.OriginHelmRelease, Parent: "manifests/tiger/remote", Status: "ok"},
	}))
	ok(t, d.RecordRenderErrors(ctx, run, []model.RenderError{{Cluster: "tiger", Namespace: "x", Path: "manifests/x", Stage: model.StageKustomize, Message: "bad"}}))
	ok(t, d.FinishSyncRun(ctx, run, SyncRunResult{Status: SyncOK, RootsOK: 2, RootsFailed: 1}, t0))
	ok(t, d.SetState(ctx, StateRepoURL, "ssh://git@github.com/opensciencegrid/tiger-osg-config.git"))
	must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{
		readRec(keyA, func(r *model.EndpointRecord) { r.Address = "https://a.org" }),
		readRec(keyCache, func(r *model.EndpointRecord) {
			r.Cluster, r.Namespace, r.Type, r.Address, r.SourcePath = "edge", "svc", model.TypeLoadBalancer, "cache.example.org", "helmrelease:remote/cache"
		}),
		readRec("tiger/osg/Ingress/gone/gone.org", func(r *model.EndpointRecord) { r.Address = "https://gone.org" }),
	}, t0))
	must[int](t)(d.MarkRemoved(ctx, []string{keyA, keyCache}, nil, t0))
	must[int64](t)(d.SaveScanSuccess(ctx, idOf(t, d, keyA), ScanSuccess{
		Model: "qwen3", ContextHash: "h", Digests: map[string]string{},
		Output: model.ScanOutput{Summary: "A Tomcat app.", Components: []model.Component{
			{Container: "app", Name: "tomcat", DisplayName: "Apache Tomcat", Version: model.Ptr("9.0.85"), Role: model.RoleServer, Evidence: "jar", Confidence: model.ConfidenceHigh},
		}},
		StartedAt: t0, FinishedAt: t0,
	}, day))
	return d
}

func keys(views []model.EndpointView) []string {
	out := []string{}
	for _, v := range views {
		out = append(out, v.Key)
	}
	return out
}

func inventory(t *testing.T, d *DB, p model.InventoryParams) model.InventoryResult {
	t.Helper()
	return must[model.InventoryResult](t)(d.GetInventory(context.Background(), p, t0))
}

func TestGetInventoryHeaderAndRows(t *testing.T) {
	d := readFixture(t)
	r := inventory(t, d, model.InventoryParams{})
	h := r.Header
	if h.CommitSha != "abc123" || h.SyncedAt != ts(t0) || h.Total != 2 || h.Scanned != 1 || h.RenderErrors != 1 ||
		h.RepoURL != "ssh://git@github.com/opensciencegrid/tiger-osg-config.git" || h.Queued != 1 {
		t.Errorf("header = %+v", h)
	}
	if got := keys(r.Rows); !reflect.DeepEqual(got, []string{keyCache, keyA}) {
		t.Fatalf("rows = %v", got)
	}
	a := r.Rows[1]
	if *a.Summary != "A Tomcat app." || *a.Model != "qwen3" || *a.ScannedAt != ts(t0) || len(a.Digests) != 0 || a.Digests == nil {
		t.Errorf("a = %+v", a)
	}
	if len(a.Components) != 1 || a.Components[0].Name != "tomcat" || *a.Components[0].Version != "9.0.85" {
		t.Errorf("a.components = %+v", a.Components)
	}
	c := r.Rows[0]
	if c.Summary != nil || len(c.Components) != 0 || c.Components == nil || c.RootOrigin != model.OriginHelmRelease || c.RootParent != "manifests/tiger/remote" {
		t.Errorf("cache = %+v", c)
	}
	if c.Digests == nil {
		t.Error("digests must be {} for an unscanned endpoint")
	}
}

func TestGetInventorySearchFiltersFacets(t *testing.T) {
	d := readFixture(t)
	cases := []struct {
		p    model.InventoryParams
		want []string
	}{
		{model.InventoryParams{Q: "tomcat<9.0.90"}, []string{keyA}},
		{model.InventoryParams{Q: "tomcat>9.1"}, []string{}},
		{model.InventoryParams{Cluster: "river"}, []string{}},
		{model.InventoryParams{Cluster: "edge"}, []string{keyCache}},
		{model.InventoryParams{Type: "http"}, []string{keyA}},
		{model.InventoryParams{Namespace: "svc"}, []string{keyCache}},
	}
	for _, c := range cases {
		if got := keys(inventory(t, d, c.p).Rows); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: rows = %v, want %v", c.p, got, c.want)
		}
	}
	f := inventory(t, d, model.InventoryParams{Cluster: "edge"}).Facets
	want := model.Facets{Clusters: []string{"edge", "tiger"}, Namespaces: []string{"osg", "svc"}, Types: []string{"http", "loadbalancer"}, Software: []string{"tomcat"}}
	if !reflect.DeepEqual(f, want) {
		t.Errorf("facets = %+v", f)
	}
}

func TestGetInventoryVersionUnknown(t *testing.T) {
	ctx := context.Background()
	d := readFixture(t)
	must[int64](t)(d.SaveScanSuccess(ctx, idOf(t, d, keyCache), ScanSuccess{
		Model: "qwen3", ContextHash: "h",
		Output: model.ScanOutput{Summary: "Cache", Components: []model.Component{
			{Container: "c", Name: "tomcat", DisplayName: "Tomcat", Role: model.RoleServer, Evidence: "x", Confidence: model.ConfidenceLow},
		}},
		StartedAt: t0, FinishedAt: t0,
	}, day))
	if got := keys(inventory(t, d, model.InventoryParams{Q: "tomcat<9.0.90"}).VersionUnknown); !reflect.DeepEqual(got, []string{keyCache}) {
		t.Errorf("versionUnknown = %v", got)
	}
}

func TestGetInventoryEmptyDatabase(t *testing.T) {
	r := inventory(t, openMem(t), model.InventoryParams{})
	if len(r.Rows) != 0 || r.Rows == nil || r.Header.Total != 0 || r.Header.Scanned != 0 || r.Header.Queued != 0 || r.Header.RenderErrors != 0 || r.Header.CommitSha != "" {
		t.Errorf("empty = %+v", r)
	}
	js := string(must[[]byte](t)(model.MarshalJSON(r)))
	want := `{"header":{"total":0,"scanned":0,"queued":0,"notScannable":0,"external":0,"renderErrors":0,"scanDisabled":null},` +
		`"query":{"text":[],"components":[],"filters":[],"unidentified":[]},"rows":[],"versionUnknown":[],"notChecked":[],"missing":[],` +
		`"facets":{"clusters":[],"namespaces":[],"types":[],"software":[]}}`
	if js != want {
		t.Errorf("empty JSON =\n%s\nwant\n%s", js, want)
	}
}

func TestFailedScansDoNotCountAsScanned(t *testing.T) {
	d := readFixture(t)
	ok(t, d.SaveScanFailure(context.Background(), idOf(t, d, keyCache), ScanFailure{Error: "x", StartedAt: t0, FinishedAt: t0}))
	if n := inventory(t, d, model.InventoryParams{}).Header.Scanned; n != 1 {
		t.Errorf("scanned = %d", n)
	}
}

func TestInventoryForRedesignedResults(t *testing.T) {
	ctx := context.Background()
	t.Run("coverage, scanned flag, scan errors, software facet and missing sources", func(t *testing.T) {
		d := readFixture(t)
		ok(t, d.SaveScanFailure(ctx, idOf(t, d, keyCache), ScanFailure{Error: "registry unreachable", StartedAt: t0, FinishedAt: t0}))
		ok(t, d.SetState(ctx, StateScanDisabled, "NRP_MODEL is not set"))
		r := inventory(t, d, model.InventoryParams{})
		if r.Header.Total != 2 || r.Header.Scanned != 1 || r.Header.NotScannable != 0 || *r.Header.ScanDisabled != "NRP_MODEL is not set" {
			t.Errorf("header = %+v", r.Header)
		}
		byKey := map[string]model.EndpointView{}
		for _, v := range r.Rows {
			byKey[v.Key] = v
		}
		if c := byKey[keyCache]; c.Scanned || c.LastScanError == nil || *c.LastScanError != "registry unreachable" {
			t.Errorf("cache = %+v", c)
		}
		if a := byKey[keyA]; !a.Scanned || a.LastScanError != nil {
			t.Errorf("a = %+v", a)
		}
		if !reflect.DeepEqual(r.Facets.Software, []string{"tomcat"}) {
			t.Errorf("software = %v", r.Facets.Software)
		}
		want := []model.RenderError{{Cluster: "tiger", Namespace: "x", Path: "manifests/x", Stage: "kustomize", Message: "bad"}}
		if !reflect.DeepEqual(r.Missing, want) {
			t.Errorf("missing = %+v", r.Missing)
		}
	})
	t.Run("a version search reports buckets and how the query was read", func(t *testing.T) {
		d := readFixture(t)
		r := inventory(t, d, model.InventoryParams{Q: "tomcat<9.0.90 nosuchapp:1"})
		want := model.QueryView{
			Text: []string{},
			Components: []model.ComponentTerm{
				{Name: "tomcat", Op: versions.OpLt, Version: "9.0.90"},
				{Name: "nosuchapp", Op: versions.OpPrefix, Version: "1"},
			},
			Filters:      []model.FilterTerm{},
			Unidentified: []string{"nosuchapp"},
		}
		if !reflect.DeepEqual(r.Query, want) {
			t.Errorf("query = %+v", r.Query)
		}
		if len(r.NotChecked) != 0 {
			t.Errorf("notChecked = %v", keys(r.NotChecked))
		}
	})
	t.Run("slimEndpoint keeps what the table shows and drops env values and ConfigMap data", func(t *testing.T) {
		d := readFixture(t)
		ep := inventory(t, d, model.InventoryParams{}).Rows[1]
		ep.Backend.Workloads = []model.BackendWorkload{{
			Kind: "Deployment", Name: "a",
			Containers: []model.ContainerInfo{{
				Name: "app", Image: "app:1", Primary: true,
				Ports:   []model.ContainerPort{{ContainerPort: 80}},
				Env:     []model.EnvVar{{Name: "TOKEN", Value: model.Ptr("hunter2")}},
				Mounts:  []model.Mount{{MountPath: "/etc/app", ConfigMap: "cfg", ConfigMapData: map[string]string{"app.conf": "password=x"}}},
				Command: []string{"/app"},
			}},
			CustomResource: &model.CustomResource{Kind: "K", Name: "n", Spec: json.RawMessage(`{"secret":"s3cr3t"}`)},
		}}
		slim := model.SlimEndpoint(ep)
		js := string(must[[]byte](t)(model.MarshalJSON(slim)))
		for _, leak := range []string{"hunter2", "password=x", "s3cr3t", "configMapData", `"spec"`} {
			if strings.Contains(js, leak) {
				t.Errorf("slim JSON contains %q", leak)
			}
		}
		c := slim.Backend.Workloads[0].Containers[0]
		if c.Name != "app" || c.Image != "app:1" || !reflect.DeepEqual(c.Command, []string{"/app"}) ||
			!reflect.DeepEqual(c.Mounts, []model.Mount{{MountPath: "/etc/app", ConfigMap: "cfg"}}) || c.Env == nil || len(c.Env) != 0 {
			t.Errorf("slim container = %+v", c)
		}
		if orig := ep.Backend.Workloads[0].Containers[0]; len(orig.Env) != 1 || orig.Mounts[0].ConfigMapData == nil {
			t.Error("SlimEndpoint modified its argument")
		}
	})
}

func TestGetStatus(t *testing.T) {
	ctx := context.Background()
	t.Run("latest run's roots and errors, failed scans, queue reasons, worker state", func(t *testing.T) {
		d := readFixture(t)
		run2 := must[int64](t)(d.StartSyncRun(ctx, "def456", "cfg", t1))
		ok(t, d.RecordRoots(ctx, run2, []model.RootSummary{{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Origin: model.OriginEntrypoint, Status: "failed"}}))
		ok(t, d.RecordRenderErrors(ctx, run2, []model.RenderError{
			{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Stage: "kustomize", Message: "boom"},
			{Cluster: "tiger", Namespace: "osg", Path: "x", Stage: "hop", Object: "Kustomization/k", Message: "not followed: elsewhere"},
		}))
		ok(t, d.FinishSyncRun(ctx, run2, SyncRunResult{Status: SyncOK, RootsFailed: 1}, t1))
		ok(t, d.SaveScanFailure(ctx, idOf(t, d, keyCache), ScanFailure{Error: "registry down", StartedAt: t0, FinishedAt: t0}))
		ok(t, d.SetState(ctx, StateScanDisabled, "NRP_MODEL is not set"))
		ok(t, d.SetState(ctx, StateRateLimitedUntil, "2026-11-19T02:00:00.000Z"))

		st := must[model.StatusView](t)(d.GetStatus(ctx, mustTime("2026-11-20T12:00:00.000Z")))
		var commits []string
		for _, r := range st.SyncRuns {
			commits = append(commits, r.CommitSha)
		}
		if !reflect.DeepEqual(commits, []string{"def456", "abc123"}) {
			t.Errorf("runs = %v", commits)
		}
		if r := st.SyncRuns[0]; r.Status != "ok" || r.RootsOK != 0 || r.RootsFailed != 1 {
			t.Errorf("run = %+v", r)
		}
		if want := []model.RootSummary{{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Origin: "entrypoint", Status: "failed"}}; !reflect.DeepEqual(st.Roots, want) {
			t.Errorf("roots = %+v", st.Roots)
		}
		if len(st.RenderErrors) != 2 || st.RenderErrors[0].Message != "boom" || st.RenderErrors[1].Message != "not followed: elsewhere" || st.RenderErrors[1].Object != "Kustomization/k" {
			t.Errorf("render errors = %+v", st.RenderErrors)
		}
		if want := []model.FailedScan{{Key: keyCache, Error: "registry down", At: ts(t0), Failures: 1}}; !reflect.DeepEqual(st.FailedScans, want) {
			t.Errorf("failed scans = %+v", st.FailedScans)
		}
		if want := []model.QueueEntry{{Key: keyCache, Reason: "never"}, {Key: keyA, Reason: "stale"}}; !reflect.DeepEqual(st.Queue, want) {
			t.Errorf("queue = %+v", st.Queue)
		}
		if *st.ScanDisabled != "NRP_MODEL is not set" || *st.RateLimitedUntil != "2026-11-19T02:00:00.000Z" || st.Backup != nil {
			t.Errorf("state = %+v", st)
		}
	})
	t.Run("empty database", func(t *testing.T) {
		st := must[model.StatusView](t)(openMem(t).GetStatus(ctx, t0))
		js := string(must[[]byte](t)(model.MarshalJSON(st)))
		want := `{"syncRuns":[],"roots":[],"renderErrors":[],"failedScans":[],"queue":[],"scanDisabled":null,"rateLimitedUntil":null,"lastSyncError":null,"backup":null,"external":null}`
		if js != want {
			t.Errorf("empty status =\n%s\nwant\n%s", js, want)
		}
	})
	t.Run("backup state", func(t *testing.T) {
		d := openMem(t)
		ok(t, d.SetState(ctx, StateBackupTarget, "s3://b/p"))
		ok(t, d.SetState(ctx, StateBackupLastOK, ts(t1)))
		st := must[model.StatusView](t)(d.GetStatus(ctx, t1))
		if st.Backup == nil || st.Backup.Target != "s3://b/p" || *st.Backup.LastOK != ts(t1) || st.Backup.LastError != nil {
			t.Errorf("backup = %+v", st.Backup)
		}
	})
}
