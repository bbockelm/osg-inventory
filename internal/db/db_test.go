package db

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

var (
	t0 = mustTime("2026-11-19T00:00:00.000Z")
	t1 = mustTime("2026-11-19T01:00:00.000Z")
	t2 = mustTime("2026-11-19T02:00:00.000Z")
)

const day = 24 * time.Hour

func mustTime(s string) time.Time {
	t, err := model.ParseTime(s)
	if err != nil {
		panic(err)
	}
	return t
}

func ts(t time.Time) string { return model.FormatTime(t) }

func openMem(t *testing.T) *DB {
	t.Helper()
	d, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// rec is the endpoint record db tests start from.
func rec(key string, mods ...func(*model.EndpointRecord)) model.EndpointRecord {
	r := model.EndpointRecord{
		Key:          key,
		Cluster:      "tiger",
		Namespace:    "osg",
		SourceKind:   "Ingress",
		SourceName:   key,
		SourcePath:   "manifests/production",
		Type:         model.TypeHTTP,
		Address:      "https://" + key + ".example.org",
		Detail:       model.EndpointDetail{Hosts: []string{key + ".example.org"}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
		Backend:      model.Backend{Services: []model.ServiceRef{{Name: "web", Port: model.PortNumber(80)}}, Workloads: []model.BackendWorkload{}},
		PrimaryImage: "nginx:1",
		Notes:        []string{},
		ContextHash:  "h1",
	}
	for _, m := range mods {
		m(&r)
	}
	return r
}

func withHash(h string) func(*model.EndpointRecord) {
	return func(r *model.EndpointRecord) { r.ContextHash = h }
}

func withSource(p string) func(*model.EndpointRecord) {
	return func(r *model.EndpointRecord) { r.SourcePath = p }
}

var out = model.ScanOutput{
	Summary: "A web server.",
	Components: []model.Component{
		{Container: "web", Name: "nginx", DisplayName: "nginx", Version: model.Ptr("1.27.3"), Role: model.RoleServer,
			Evidence: "syft apk nginx 1.27.3", Confidence: model.ConfidenceHigh},
		{Container: "web", Name: "openjdk", DisplayName: "OpenJDK", Version: nil, Role: model.RoleRuntime,
			Evidence: "env JAVA_HOME", Confidence: model.ConfidenceLow},
	},
}

func idOf(t *testing.T, d *DB, key string) int64 {
	t.Helper()
	ep, err := d.GetEndpointByKey(context.Background(), key)
	if err != nil || ep == nil {
		t.Fatalf("endpoint %s: %v", key, err)
	}
	return ep.ID
}

func getEP(t *testing.T, d *DB, id int64) *model.EndpointRow {
	t.Helper()
	ep, err := d.GetEndpoint(context.Background(), id)
	if err != nil || ep == nil {
		t.Fatalf("endpoint %d: %v", id, err)
	}
	return ep
}

func success(hash string, at time.Time) ScanSuccess {
	return ScanSuccess{Model: "m", ContextHash: hash, Digests: map[string]string{}, Output: out, StartedAt: at, FinishedAt: at}
}

func queryInt(t *testing.T, d *DB, q string, args ...any) int {
	t.Helper()
	var n int
	ok(t, d.SQL().QueryRowContext(context.Background(), q, args...).Scan(&n))
	return n
}

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	ok(t, d.Migrate(ctx))
	ok(t, d.Migrate(ctx))
	if v := must[int](t)(d.UserVersion(ctx)); v != SchemaVersion {
		t.Errorf("user_version = %d", v)
	}
}

func TestOpenFileModes(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "sub", "inv.db")
	if _, err := OpenReadOnly(ctx, file); err == nil {
		t.Fatal("OpenReadOnly of a missing file should fail")
	}
	d := must[*DB](t)(Open(ctx, file))
	var mode string
	ok(t, d.SQL().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode))
	if mode != "wal" {
		t.Errorf("journal_mode = %q", mode)
	}
	var fk, busy int
	ok(t, d.SQL().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk))
	ok(t, d.SQL().QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy))
	if fk != 1 || busy != 5000 {
		t.Errorf("foreign_keys=%d busy_timeout=%d", fk, busy)
	}
	ok(t, d.SetState(ctx, "a", "b"))

	ro := must[*DB](t)(OpenReadOnly(ctx, file))
	defer func() { _ = ro.Close() }()
	if v := must[*string](t)(ro.GetState(ctx, "a")); v == nil || *v != "b" {
		t.Errorf("read-only sees %v", v)
	}
	if err := ro.SetState(ctx, "a", "c"); err == nil {
		t.Error("a read-only DB accepted a write")
	}
	var queryOnly int
	ok(t, ro.SQL().QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly))
	if queryOnly != 1 {
		t.Errorf("read-only query_only = %d", queryOnly)
	}
	ok(t, d.Close())

	r := NewReader(filepath.Join(t.TempDir(), "missing.db"))
	if _, err := r.Get(ctx); err == nil {
		t.Error("Reader.Get of a missing file should fail")
	}
	r = NewReader(file)
	got := must[*DB](t)(r.Get(ctx))
	if again := must[*DB](t)(r.Get(ctx)); again != got {
		t.Error("Reader should reuse its connection")
	}
	ok(t, r.Close())
}

func TestSyncRunsAndState(t *testing.T) {
	ctx := context.Background()
	t.Run("last successful sync is the latest ok run", func(t *testing.T) {
		d := openMem(t)
		if s := must[*LastSync](t)(d.LastSuccessfulSync(ctx)); s != nil {
			t.Errorf("empty DB: %+v", s)
		}
		a := must[int64](t)(d.StartSyncRun(ctx, "aaa", "c1", t0))
		ok(t, d.FinishSyncRun(ctx, a, SyncRunResult{Status: SyncOK, RootsOK: 3}, t0))
		b := must[int64](t)(d.StartSyncRun(ctx, "bbb", "c2", t1))
		ok(t, d.FinishSyncRun(ctx, b, SyncRunResult{Status: SyncFailed, Error: "x"}, t1))
		s := must[*LastSync](t)(d.LastSuccessfulSync(ctx))
		if s == nil || *s != (LastSync{ID: a, CommitSha: "aaa", ConfigHash: "c1", RootsFailed: 0, FinishedAt: ts(t0)}) {
			t.Errorf("last = %+v", s)
		}
	})
	t.Run("roots and render errors are stored per run", func(t *testing.T) {
		d := openMem(t)
		id := must[int64](t)(d.StartSyncRun(ctx, "aaa", "c1", t0))
		ok(t, d.RecordRoots(ctx, id, []model.RootSummary{{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Origin: model.OriginEntrypoint, Status: "ok"}}))
		ok(t, d.RecordRenderErrors(ctx, id, []model.RenderError{{Cluster: "tiger", Namespace: "empty", Path: "manifests/tiger/empty", Stage: model.StageKustomize, Message: "empty"}}))
		if n := queryInt(t, d, "select count(*) from roots where sync_run_id=?", id); n != 1 {
			t.Errorf("roots = %d", n)
		}
		var stage, msg string
		ok(t, d.SQL().QueryRowContext(ctx, "select stage, message from render_errors where sync_run_id=?", id).Scan(&stage, &msg))
		if stage != "kustomize" || msg != "empty" {
			t.Errorf("render error = %s %s", stage, msg)
		}
	})
	t.Run("worker state get/set/clear", func(t *testing.T) {
		d := openMem(t)
		if v := must[*string](t)(d.GetState(ctx, StateScanDisabled)); v != nil {
			t.Errorf("unset state = %q", *v)
		}
		ok(t, d.SetState(ctx, StateScanDisabled, "NRP_MODEL not set"))
		if v := must[*string](t)(d.GetState(ctx, StateScanDisabled)); v == nil || *v != "NRP_MODEL not set" {
			t.Errorf("state = %v", v)
		}
		ok(t, d.DeleteState(ctx, StateScanDisabled))
		if v := must[*string](t)(d.GetState(ctx, StateScanDisabled)); v != nil {
			t.Errorf("cleared state = %q", *v)
		}
	})
	t.Run("interrupted sync runs are closed as failed", func(t *testing.T) {
		d := openMem(t)
		id := must[int64](t)(d.StartSyncRun(ctx, "aaa", "c1", t0))
		ok(t, d.InterruptRunningSyncRuns(ctx, t1))
		st := must[model.StatusView](t)(d.GetStatus(ctx, t1))
		r := st.SyncRuns[0]
		if r.ID != id || r.Status != "failed" || *r.Error != "interrupted (worker restarted)" || *r.FinishedAt != ts(t1) {
			t.Errorf("run = %+v", r)
		}
	})
	t.Run("dependency-track projects", func(t *testing.T) {
		d := openMem(t)
		if p := must[*DTProject](t)(d.GetDTProject(ctx, "x")); p != nil {
			t.Errorf("unset project = %+v", p)
		}
		ok(t, d.SaveDTProject(ctx, DTProject{Name: "x", Version: "1", UUID: "u", Hash: "h"}, t0))
		ok(t, d.SaveDTProject(ctx, DTProject{Name: "x", Version: "2", UUID: "u", Hash: "h2"}, t1))
		p := must[*DTProject](t)(d.GetDTProject(ctx, "x"))
		if p == nil || *p != (DTProject{Name: "x", Version: "2", UUID: "u", Hash: "h2", PushedAt: ts(t1)}) {
			t.Errorf("project = %+v", p)
		}
	})
}

func TestEndpoints(t *testing.T) {
	ctx := context.Background()
	upsert := func(t *testing.T, d *DB, now time.Time, recs ...model.EndpointRecord) UpsertResult {
		t.Helper()
		return must[UpsertResult](t)(d.UpsertEndpoints(ctx, recs, now))
	}
	t.Run("upsert detects new and changed endpoints", func(t *testing.T) {
		d := openMem(t)
		for _, c := range []struct {
			hash string
			now  time.Time
			want UpsertResult
		}{{"h1", t0, UpsertResult{Added: 1}}, {"h1", t1, UpsertResult{}}, {"h2", t2, UpsertResult{Changed: 1}}} {
			if got := upsert(t, d, c.now, rec("a", withHash(c.hash))); got != c.want {
				t.Errorf("upsert %s = %+v, want %+v", c.hash, got, c.want)
			}
		}
		ep := getEP(t, d, idOf(t, d, "a"))
		if !ep.NeedsRescan || *ep.NextScanAt != ts(t2) || ep.LastSeen != ts(t2) || ep.FirstSeen != ts(t0) || ep.ContextHash != "h2" {
			t.Errorf("row = %+v", ep)
		}
		if !reflect.DeepEqual(ep.Detail.Hosts, []string{"a.example.org"}) {
			t.Errorf("hosts = %v", ep.Detail.Hosts)
		}
		if !reflect.DeepEqual(ep.Backend.Services, []model.ServiceRef{{Name: "web", Port: model.PortNumber(80)}}) {
			t.Errorf("services = %v", ep.Backend.Services)
		}
		if !reflect.DeepEqual(ep.RootChain, []string{"manifests/production"}) {
			t.Errorf("root chain defaults to the source path, got %v", ep.RootChain)
		}
	})
	t.Run("a new endpoint is not flagged for rescan", func(t *testing.T) {
		d := openMem(t)
		upsert(t, d, t0, rec("a"))
		ep := getEP(t, d, idOf(t, d, "a"))
		if ep.NeedsRescan || ep.NextScanAt != nil || ep.CurrentScanID != nil {
			t.Errorf("row = %+v", ep)
		}
	})
}

func TestRemovedAndStaleEndpoints(t *testing.T) {
	ctx := context.Background()
	upsert := func(t *testing.T, d *DB, now time.Time, recs ...model.EndpointRecord) UpsertResult {
		t.Helper()
		return must[UpsertResult](t)(d.UpsertEndpoints(ctx, recs, now))
	}
	t.Run("markRemoved keeps endpoints whose root failed to render", func(t *testing.T) {
		d := openMem(t)
		upsert(t, d, t0, rec("a", withSource("manifests/x")), rec("b", withSource("manifests/y")))
		if n := must[int](t)(d.MarkRemoved(ctx, nil, []string{"manifests/y"}, t1)); n != 1 {
			t.Errorf("removed %d", n)
		}
		if ep := getEP(t, d, idOf(t, d, "a")); ep.RemovedAt == nil || *ep.RemovedAt != ts(t1) {
			t.Errorf("a.removedAt = %v", ep.RemovedAt)
		}
		if ep := getEP(t, d, idOf(t, d, "b")); ep.RemovedAt != nil {
			t.Errorf("b.removedAt = %v", *ep.RemovedAt)
		}
	})
	t.Run("markRemoved keeps endpoints reached through a failed root in their chain", func(t *testing.T) {
		d := openMem(t)
		upsert(t, d, t0, rec("a", withSource("helmrelease:ns/x"), func(r *model.EndpointRecord) {
			r.RootChain = []string{"manifests/entry", "helmrelease:ns/x"}
		}))
		if n := must[int](t)(d.MarkRemoved(ctx, nil, []string{"manifests/entry"}, t1)); n != 0 {
			t.Errorf("removed %d", n)
		}
	})
	t.Run("noteStale flags unseen endpoints of failed roots, replacing older stale notes", func(t *testing.T) {
		d := openMem(t)
		upsert(t, d, t0, rec("a", withSource("manifests/x"), func(r *model.EndpointRecord) { r.Notes = []string{"keep me"} }), rec("b", withSource("manifests/y")))
		for _, note := range []string{"stale: root failed to render at abc", "stale: root failed to render at def"} {
			if n := must[int](t)(d.NoteStale(ctx, nil, []string{"manifests/x"}, note, t1)); n != 1 {
				t.Errorf("noted %d", n)
			}
		}
		if got := getEP(t, d, idOf(t, d, "a")).Notes; !reflect.DeepEqual(got, []string{"keep me", "stale: root failed to render at def"}) {
			t.Errorf("a.notes = %v", got)
		}
		if got := getEP(t, d, idOf(t, d, "b")).Notes; !reflect.DeepEqual(got, []string{}) {
			t.Errorf("b.notes = %v", got)
		}
		if n := must[int](t)(d.NoteStale(ctx, []string{"a"}, []string{"manifests/x"}, "stale: x", t1)); n != 0 {
			t.Errorf("noted seen endpoint: %d", n)
		}
		if n := must[int](t)(d.NoteStale(ctx, nil, nil, "stale: x", t1)); n != 0 {
			t.Errorf("noted with no roots: %d", n)
		}
	})
	t.Run("markRemoved keeps seen endpoints and re-upsert revives removed ones", func(t *testing.T) {
		d := openMem(t)
		upsert(t, d, t0, rec("a"), rec("b"))
		if n := must[int](t)(d.MarkRemoved(ctx, []string{"a"}, nil, t1)); n != 1 {
			t.Errorf("removed %d", n)
		}
		if ep := getEP(t, d, idOf(t, d, "b")); ep.RemovedAt == nil || *ep.RemovedAt != ts(t1) {
			t.Errorf("b.removedAt = %v", ep.RemovedAt)
		}
		upsert(t, d, t2, rec("b"))
		if ep := getEP(t, d, idOf(t, d, "b")); ep.RemovedAt != nil {
			t.Errorf("revived b.removedAt = %v", *ep.RemovedAt)
		}
	})
	t.Run("an endpoint without an image stores NULL", func(t *testing.T) {
		d := openMem(t)
		upsert(t, d, t0, rec("a", func(r *model.EndpointRecord) { r.PrimaryImage = "" }))
		if n := queryInt(t, d, "select count(*) from endpoints where primary_image is null and address_source is null"); n != 1 {
			t.Errorf("NULL image rows = %d", n)
		}
	})
	t.Run("unknown ids and keys give nil", func(t *testing.T) {
		d := openMem(t)
		if ep := must[*model.EndpointRow](t)(d.GetEndpoint(ctx, 42)); ep != nil {
			t.Errorf("got %+v", ep)
		}
		if ep := must[*model.EndpointRow](t)(d.GetEndpointByKey(ctx, "nope")); ep != nil {
			t.Errorf("got %+v", ep)
		}
	})
}

func TestScanQueue(t *testing.T) {
	ctx := context.Background()
	t.Run("order: never scanned > needs rescan > stale; skips future, removed, imageless", func(t *testing.T) {
		d := openMem(t)
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{
			rec("stale"), rec("changed"), rec("never"), rec("future"), rec("removed"), rec("noimage", func(r *model.EndpointRecord) { r.PrimaryImage = "" }),
		}, t0))
		for _, k := range []string{"stale", "changed", "future"} {
			must[int64](t)(d.SaveScanSuccess(ctx, idOf(t, d, k), success("h1", t0), day))
		}
		must[int](t)(d.MarkRemoved(ctx, []string{"stale", "changed", "never", "future", "noimage"}, nil, t0))
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("changed", withHash("h2"))}, t1))
		later := t0.Add(day + time.Second)
		_, err := d.SQL().ExecContext(ctx, "update endpoints set next_scan_at=? where key='future'", ts(t0.Add(30*day)))
		ok(t, err)

		var order []string
		for range 5 {
			ep := must[*model.EndpointRow](t)(d.PickNextEndpoint(ctx, later))
			if ep == nil {
				break
			}
			order = append(order, ep.Key)
			must[int64](t)(d.SaveScanSuccess(ctx, ep.ID, success(ep.ContextHash, later), day))
		}
		if !reflect.DeepEqual(order, []string{"never", "changed", "stale"}) {
			t.Errorf("order = %v", order)
		}
	})
	t.Run("failure backoff 1h, 6h, 24h, 24h", func(t *testing.T) {
		d := openMem(t)
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a")}, t0))
		id := idOf(t, d, "a")
		for i, h := range []int{1, 6, 24, 24} {
			ok(t, d.SaveScanFailure(ctx, id, ScanFailure{Error: "boom", StartedAt: t0, FinishedAt: t0}))
			ep := getEP(t, d, id)
			if ep.ScanFailures != i+1 {
				t.Errorf("failures = %d, want %d", ep.ScanFailures, i+1)
			}
			if *ep.NextScanAt != ts(t0.Add(time.Duration(h)*time.Hour)) {
				t.Errorf("next scan %s after failure %d", *ep.NextScanAt, i+1)
			}
		}
		var status, msg string
		ok(t, d.SQL().QueryRowContext(ctx, "select status, error from scans where endpoint_id=? order by id desc", id).Scan(&status, &msg))
		if status != "failed" || msg != "boom" {
			t.Errorf("scan = %s %s", status, msg)
		}
	})
	t.Run("saveScanSuccess writes components and resets state", func(t *testing.T) {
		d := openMem(t)
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a")}, t0))
		id := idOf(t, d, "a")
		ok(t, d.SaveScanFailure(ctx, id, ScanFailure{Error: "x", StartedAt: t0, FinishedAt: t0}))
		ok(t, d.MarkNeedsRescan(ctx, id))
		sid := must[int64](t)(d.SaveScanSuccess(ctx, id, ScanSuccess{
			Model: "m", ContextHash: "h1", Digests: map[string]string{"web": "sha256:1"}, Output: out, StartedAt: t0, FinishedAt: t1,
		}, 7*day))
		ep := getEP(t, d, id)
		if *ep.CurrentScanID != sid || ep.ScanFailures != 0 || ep.NeedsRescan || *ep.LastScannedAt != ts(t1) {
			t.Errorf("row = %+v", ep)
		}
		if *ep.NextScanAt != ts(t1.Add(7*day)) {
			t.Errorf("next scan = %s", *ep.NextScanAt)
		}
		if dg := must[map[string]string](t)(d.CurrentDigests(ctx, id)); !reflect.DeepEqual(dg, map[string]string{"web": "sha256:1"}) {
			t.Errorf("digests = %v", dg)
		}
		if n := queryInt(t, d, "select count(*) from components where scan_id=?", sid); n != 2 {
			t.Errorf("components = %d", n)
		}
		var version *string
		var unverified int
		ok(t, d.SQL().QueryRowContext(ctx, "select version, unverified from components where scan_id=? and name='openjdk'", sid).Scan(&version, &unverified))
		if version != nil || unverified != 0 {
			t.Errorf("openjdk version=%v unverified=%d", version, unverified)
		}
	})
	t.Run("a scan of an outdated context does not clear a pending rescan", func(t *testing.T) {
		d := openMem(t)
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a", withHash("h1"))}, t0))
		id := idOf(t, d, "a")
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a", withHash("h2"))}, t1))
		must[int64](t)(d.SaveScanSuccess(ctx, id, ScanSuccess{Model: "m", ContextHash: "h1", Output: out, StartedAt: t0, FinishedAt: t2}, day))
		ep := getEP(t, d, id)
		if ep.CurrentScanID == nil || !ep.NeedsRescan {
			t.Errorf("row = %+v", ep)
		}
		if next := must[*model.EndpointRow](t)(d.PickNextEndpoint(ctx, t2)); next == nil || next.Key != "a" {
			t.Errorf("next = %v", next)
		}
	})
	t.Run("markNeedsRescan makes the endpoint due now", func(t *testing.T) {
		d := openMem(t)
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a")}, t0))
		id := idOf(t, d, "a")
		must[int64](t)(d.SaveScanSuccess(ctx, id, success("h1", t0), day))
		if next := must[*model.EndpointRow](t)(d.PickNextEndpoint(ctx, t1)); next != nil {
			t.Errorf("next = %s", next.Key)
		}
		ok(t, d.MarkNeedsRescan(ctx, id))
		if next := must[*model.EndpointRow](t)(d.PickNextEndpoint(ctx, t1)); next == nil || next.Key != "a" {
			t.Errorf("next = %v", next)
		}
	})
	t.Run("scanned endpoints", func(t *testing.T) {
		d := openMem(t)
		must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a"), rec("b")}, t0))
		must[int64](t)(d.SaveScanSuccess(ctx, idOf(t, d, "a"), success("h1", t0), day))
		eps := must[[]model.EndpointRow](t)(d.ScannedEndpoints(ctx))
		if len(eps) != 1 || eps[0].Key != "a" {
			t.Errorf("scanned = %v", eps)
		}
	})
}

func TestImageAndSbomCache(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	if img := must[*Image](t)(d.GetImage(ctx, "nginx:1")); img != nil {
		t.Errorf("image = %+v", img)
	}
	ok(t, d.PutImage(ctx, "nginx:1", "sha256:a", t0))
	ok(t, d.PutImage(ctx, "nginx:1", "sha256:b", t1))
	if img := must[*Image](t)(d.GetImage(ctx, "nginx:1")); img == nil || *img != (Image{Digest: "sha256:b", ResolvedAt: ts(t1)}) {
		t.Errorf("image = %+v", img)
	}

	ok(t, d.PutSbom(ctx, "sha256:a", Sbom{SyftVersion: "1.0", ImageConfig: json.RawMessage(`{"entrypoint":["x"]}`), Packages: json.RawMessage(`[{"name":"nginx"}]`)}, t0))
	s := must[*Sbom](t)(d.GetSbom(ctx, "sha256:a"))
	if s == nil || s.GeneratedAt != ts(t0) || s.SyftVersion != "1.0" || string(s.ImageConfig) != `{"entrypoint":["x"]}` || string(s.Packages) != `[{"name":"nginx"}]` {
		t.Errorf("sbom = %+v", s)
	}
	if s := must[*Sbom](t)(d.GetSbom(ctx, "sha256:none")); s != nil {
		t.Errorf("sbom = %+v", s)
	}
}

func TestVacuumInto(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	d := must[*DB](t)(Open(ctx, filepath.Join(dir, "inv.db")))
	defer func() { _ = d.Close() }()
	ok(t, d.SetState(ctx, "k", "v"))
	dest := filepath.Join(dir, "copy.db")
	ok(t, d.VacuumInto(ctx, dest))
	c := must[*DB](t)(OpenReadOnly(ctx, dest))
	defer func() { _ = c.Close() }()
	var mode string
	ok(t, c.SQL().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode))
	if mode != "delete" {
		t.Errorf("snapshot journal_mode = %q", mode)
	}
	if v := must[*string](t)(c.GetState(ctx, "k")); v == nil || *v != "v" {
		t.Errorf("snapshot state = %v", v)
	}
}
