package db

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// changesJSON is changes as compact JSON, for comparison with a literal.
func changesJSON(t *testing.T, cs []model.FieldChange) string {
	t.Helper()
	b, err := model.MarshalJSON(nonNil(cs))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func workload(mods ...func(*model.ContainerInfo)) model.BackendWorkload {
	secret := "hunter2"
	c := model.ContainerInfo{
		Name: "app", Image: "nginx:1", Primary: true,
		Ports:  []model.ContainerPort{{ContainerPort: 8080, Protocol: "TCP"}},
		Env:    []model.EnvVar{{Name: "PASSWORD", Value: &secret}},
		Mounts: []model.Mount{{MountPath: "/etc/app", ConfigMap: "cfg", ConfigMapData: map[string]string{"a.conf": "x=1"}}},
	}
	for _, m := range mods {
		m(&c)
	}
	return model.BackendWorkload{Kind: "Deployment", Name: "web", Containers: []model.ContainerInfo{c}}
}

func withWorkload(w ...model.BackendWorkload) func(*model.EndpointRecord) {
	return func(r *model.EndpointRecord) { r.Backend.Workloads = w }
}

func TestDiffRecords(t *testing.T) {
	base := rec("a", withWorkload(workload()))
	tests := []struct {
		name string
		mod  func(*model.EndpointRecord)
		want string
	}{
		{"unchanged", func(*model.EndpointRecord) {}, `[]`},
		{"address", func(r *model.EndpointRecord) { r.Address = "https://b.example.org" },
			`[{"field":"address","before":"https://a.example.org","after":"https://b.example.org"}]`},
		{"image and hash", func(r *model.EndpointRecord) {
			r.PrimaryImage, r.ContextHash = "nginx:2", "h2"
			r.Backend.Workloads = []model.BackendWorkload{workload(func(c *model.ContainerInfo) { c.Image = "nginx:2" })}
		}, `[{"field":"primaryImage","before":"nginx:1","after":"nginx:2"},{"field":"contextHash","before":"h1","after":"h2"},` +
			`{"field":"backend.workloads[Deployment/web].containers[app].image","before":"nginx:1","after":"nginx:2"}]`},
		{"hosts as a whole", func(r *model.EndpointRecord) { r.Detail.Hosts = append(r.Detail.Hosts, "b.example.org") },
			`[{"field":"detail.hosts","before":["a.example.org"],"after":["a.example.org","b.example.org"]}]`},
		{"port added", func(r *model.EndpointRecord) { r.Detail.Ports = []model.PortInfo{{Port: 443, Protocol: "TCP"}} },
			`[{"field":"detail.ports[443/TCP]","after":{"port":443,"protocol":"TCP"}}]`},
		{"notes", func(r *model.EndpointRecord) { r.Notes = []string{"stale: x"} },
			`[{"field":"notes","before":[],"after":["stale: x"]}]`},
		{"service port", func(r *model.EndpointRecord) {
			r.Backend.Services = []model.ServiceRef{{Name: "web", Port: model.PortName("http")}}
		},
			`[{"field":"backend.services[web:80]","before":{"name":"web","port":80}},{"field":"backend.services[web:http]","after":{"name":"web","port":"http"}}]`},
		{"env value redacted", func(r *model.EndpointRecord) {
			other := "swordfish"
			r.Backend.Workloads = []model.BackendWorkload{workload(func(c *model.ContainerInfo) {
				c.Env = []model.EnvVar{{Name: "PASSWORD", Value: &other}}
			})}
		}, `[{"field":"backend.workloads[Deployment/web].containers[app].env","redacted":true}]`},
		{"configmap data redacted", func(r *model.EndpointRecord) {
			r.Backend.Workloads = []model.BackendWorkload{workload(func(c *model.ContainerInfo) {
				c.Mounts = []model.Mount{{MountPath: "/etc/app", ConfigMap: "cfg", ConfigMapData: map[string]string{"a.conf": "x=2"}}}
			})}
		}, `[{"field":"backend.workloads[Deployment/web].containers[app].mounts[/etc/app].configMapData","redacted":true}]`},
		{"custom resource spec redacted", func(r *model.EndpointRecord) {
			w := workload()
			w.CustomResource = &model.CustomResource{Kind: "Op", Name: "web", Spec: json.RawMessage(`{"password":"p"}`)}
			r.Backend.Workloads = []model.BackendWorkload{w}
		}, `[{"field":"backend.workloads[Deployment/web].customResource","after":{"kind":"Op","name":"web"},"redacted":true}]`},
		{"duplicate ports as a whole", func(r *model.EndpointRecord) { r.Detail.Ports = []model.PortInfo{{Port: 1}, {Port: 1}} },
			`[{"field":"detail.ports","before":[],"after":[{"port":1,"protocol":""},{"port":1,"protocol":""}]}]`},
		{"workload replaced", func(r *model.EndpointRecord) {
			w := workload()
			w.Name = "web2"
			r.Backend.Workloads = []model.BackendWorkload{w}
		}, `[{"field":"backend.workloads[Deployment/web]","before":{"containers":[{"image":"nginx:1","mounts":[{"configMap":"cfg","mountPath":"/etc/app"}],` +
			`"name":"app","ports":[{"containerPort":8080,"protocol":"TCP"}],"primary":true}],"kind":"Deployment","name":"web"},"redacted":true},` +
			`{"field":"backend.workloads[Deployment/web2]","after":{"containers":[{"image":"nginx:1","mounts":[{"configMap":"cfg","mountPath":"/etc/app"}],` +
			`"name":"app","ports":[{"containerPort":8080,"protocol":"TCP"}],"primary":true}],"kind":"Deployment","name":"web2"},"redacted":true}]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			after := base
			after.Detail.Hosts = append([]string{}, base.Detail.Hosts...)
			tc.mod(&after)
			got := changesJSON(t, must[[]model.FieldChange](t)(diffRecords(storedRecord(base), storedRecord(after))))
			if tc.want != "" && got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
			for _, secret := range []string{"hunter2", "swordfish", "x=1", "x=2", "password"} {
				if strings.Contains(got, secret) {
					t.Errorf("diff shows %q: %s", secret, got)
				}
			}
		})
	}
}

func TestDiffRecordsSpecChangeRedacted(t *testing.T) {
	w := workload()
	w.CustomResource = &model.CustomResource{Kind: "Op", Name: "web", Spec: json.RawMessage(`{"password":"p1"}`)}
	before := rec("a", withWorkload(w))
	w2 := workload()
	w2.CustomResource = &model.CustomResource{Kind: "Op", Name: "web", Spec: json.RawMessage(`{"password":"p2"}`)}
	after := rec("a", withWorkload(w2))
	got := changesJSON(t, must[[]model.FieldChange](t)(diffRecords(storedRecord(before), storedRecord(after))))
	if want := `[{"field":"backend.workloads[Deployment/web].customResource.spec","redacted":true}]`; got != want {
		t.Errorf("got %s", got)
	}
}

func comp(container, name string, version *string) model.Component {
	return model.Component{Container: container, Name: name, DisplayName: strings.ToUpper(name), Version: version,
		Role: model.RoleServer, Confidence: model.ConfidenceHigh}
}

func TestComponentEvents(t *testing.T) {
	v := model.Ptr[string]
	type ev struct{ kind, container, name, summary, changes string }
	tests := []struct {
		name          string
		before, after []model.Component
		want          []ev
	}{
		{"same", []model.Component{comp("web", "nginx", v("1.25"))}, []model.Component{comp("web", "nginx", v("1.25"))}, nil},
		{"version", []model.Component{comp("web", "nginx", v("1.25"))}, []model.Component{comp("web", "nginx", v("1.27"))},
			[]ev{{model.EventVersionChanged, "web", "nginx", "NGINX 1.25 -> 1.27 (web)", `[{"field":"version","before":"1.25","after":"1.27"}]`}}},
		{"lost version", []model.Component{comp("web", "nginx", v("1.25"))}, []model.Component{comp("web", "nginx", nil)},
			[]ev{{model.EventVersionChanged, "web", "nginx", "NGINX 1.25 -> (no version) (web)", `[{"field":"version","before":"1.25","after":null}]`}}},
		{"added and removed, sorted", []model.Component{comp("web", "tomcat", v("9")), comp("app", "java", v("17"))},
			[]model.Component{comp("web", "nginx", nil), comp("app", "java", v("17"))},
			[]ev{
				{model.EventComponentAdded, "web", "nginx", "added NGINX (no version) (web)", `[{"field":"version","after":null}]`},
				{model.EventComponentRemoved, "web", "tomcat", "removed TOMCAT 9 (web)", `[{"field":"version","before":"9"}]`},
			}},
		{"same name, other container", []model.Component{comp("a", "nginx", v("1"))}, []model.Component{comp("b", "nginx", v("1"))},
			[]ev{
				{model.EventComponentRemoved, "a", "nginx", "removed NGINX 1 (a)", `[{"field":"version","before":"1"}]`},
				{model.EventComponentAdded, "b", "nginx", "added NGINX 1 (b)", `[{"field":"version","after":"1"}]`},
			}},
		{"several versions", []model.Component{comp("w", "ssl", v("3")), comp("w", "ssl", v("1")), comp("w", "ssl", v("3"))},
			[]model.Component{comp("w", "ssl", v("1")), comp("w", "ssl", v("3"))}, nil},
		{"several versions changed", []model.Component{comp("w", "ssl", v("1"))}, []model.Component{comp("w", "ssl", v("3")), comp("w", "ssl", v("1"))},
			[]ev{{model.EventVersionChanged, "w", "ssl", "SSL 1 -> 1, 3 (w)", `[{"field":"version","before":"1","after":["1","3"]}]`}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []ev
			for _, e := range componentEvents(tc.before, tc.after) {
				got = append(got, ev{e.kind, e.container, e.name, e.summary, changesJSON(t, e.changes)})
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// eventRow is an event as the tests compare it.
type eventRow struct {
	Kind, Key, Summary, Changes string
	SyncRun                     *int64
	Commit                      string
	ScanID                      *int64
	At                          string
}

func allEvents(t *testing.T, d *DB) []eventRow {
	t.Helper()
	res := must[model.ChangesResult](t)(d.ListChanges(context.Background(), ChangeQuery{Limit: 1000}))
	out := []eventRow{}
	// Oldest first reads better in the tests.
	for i := len(res.Changes) - 1; i >= 0; i-- {
		e := res.Changes[i]
		out = append(out, eventRow{e.Kind, e.EndpointKey, e.Summary, changesJSON(t, e.Changes), e.SyncRunID, e.Commit, e.ScanID, e.At})
	}
	return out
}

func eventKinds(evs []eventRow) []string {
	out := []string{}
	for _, e := range evs {
		out = append(out, e.Kind+" "+e.Key)
	}
	return out
}

func TestSyncEvents(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	cause := SyncCause{RunID: 7, Commit: "c7"}
	must[UpsertResult](t)(d.UpsertEndpointsFor(ctx, cause, []model.EndpointRecord{rec("a"), rec("b", func(r *model.EndpointRecord) { r.PrimaryImage = "" })}, t0))
	evs := allEvents(t, d)
	if got := eventKinds(evs); !reflect.DeepEqual(got, []string{"added a", "added b"}) {
		t.Fatalf("events %v", got)
	}
	a := evs[0]
	if a.Summary != "added: https://a.example.org" || a.SyncRun == nil || *a.SyncRun != 7 || a.Commit != "c7" || a.At != ts(t0) ||
		a.Changes != `[{"field":"address","after":"https://a.example.org"},{"field":"type","after":"http"},{"field":"primaryImage","after":"nginx:1"}]` {
		t.Errorf("added a = %+v", a)
	}
	if evs[1].Changes != `[{"field":"address","after":"https://b.example.org"},{"field":"type","after":"http"}]` {
		t.Errorf("added b = %s", evs[1].Changes)
	}

	// The same records again: no events.
	must[UpsertResult](t)(d.UpsertEndpointsFor(ctx, cause, []model.EndpointRecord{rec("a"), rec("b", func(r *model.EndpointRecord) { r.PrimaryImage = "" })}, t1))
	if n := len(allEvents(t, d)); n != 2 {
		t.Fatalf("no-op upsert added events: %d", n)
	}

	c2 := SyncCause{RunID: 8, Commit: "c8"}
	must[UpsertResult](t)(d.UpsertEndpointsFor(ctx, c2, []model.EndpointRecord{rec("a", func(r *model.EndpointRecord) { r.PrimaryImage = "nginx:2" })}, t1))
	must[int](t)(d.MarkRemovedFor(ctx, c2, []string{"a"}, nil, t1))
	evs = allEvents(t, d)[2:]
	if got := eventKinds(evs); !reflect.DeepEqual(got, []string{"changed a", "removed b"}) {
		t.Fatalf("events %v", got)
	}
	if evs[0].Summary != "changed: primaryImage nginx:1 -> nginx:2" || *evs[0].SyncRun != 8 ||
		evs[0].Changes != `[{"field":"primaryImage","before":"nginx:1","after":"nginx:2"}]` {
		t.Errorf("changed = %+v", evs[0])
	}
	if evs[1].Summary != "removed: https://b.example.org" || evs[1].Changes != `[]` || evs[1].Commit != "c8" {
		t.Errorf("removed = %+v", evs[1])
	}

	// b comes back with a new address; a is noted stale twice with the same note.
	must[UpsertResult](t)(d.UpsertEndpointsFor(ctx, c2, []model.EndpointRecord{rec("b", func(r *model.EndpointRecord) {
		r.PrimaryImage, r.Address = "", "https://b2.example.org"
	})}, t2))
	must[int](t)(d.NoteStaleFor(ctx, c2, []string{"b"}, []string{"manifests/production"}, "stale: c8", t2))
	must[int](t)(d.NoteStaleFor(ctx, c2, []string{"b"}, []string{"manifests/production"}, "stale: c8", t2))
	evs = allEvents(t, d)[4:]
	if got := eventKinds(evs); !reflect.DeepEqual(got, []string{"revived b", "changed a"}) {
		t.Fatalf("events %v", got)
	}
	if evs[0].Summary != "revived: address https://b.example.org -> https://b2.example.org" {
		t.Errorf("revived = %+v", evs[0])
	}
	if evs[1].Changes != `[{"field":"notes","before":[],"after":["stale: c8"]}]` {
		t.Errorf("stale note = %+v", evs[1])
	}

	// A revival with nothing changed still records the revival.
	must[int](t)(d.MarkRemoved(ctx, []string{"a"}, nil, t2))
	must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("b", func(r *model.EndpointRecord) {
		r.PrimaryImage, r.Address = "", "https://b2.example.org"
	})}, t2))
	evs = allEvents(t, d)[6:]
	if got := eventKinds(evs); !reflect.DeepEqual(got, []string{"removed b", "revived b"}) {
		t.Fatalf("events %v", got)
	}
	if evs[1].Summary != "revived" || evs[1].Changes != `[]` || evs[1].SyncRun != nil || evs[1].Commit != "" {
		t.Errorf("bare revival = %+v", evs[1])
	}
}

func TestScanEvents(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a")}, t0))
	id := idOf(t, d, "a")
	scan := func(at time.Time, cs ...model.Component) int64 {
		return must[int64](t)(d.SaveScanSuccess(ctx, id, ScanSuccess{
			Model: "m", ContextHash: "h1", Output: model.ScanOutput{Components: cs}, StartedAt: at, FinishedAt: at,
		}, day))
	}
	ok(t, d.SaveScanFailure(ctx, id, ScanFailure{Error: "boom", StartedAt: t0, FinishedAt: t0}))
	first := scan(t1, comp("web", "nginx", model.Ptr("1.25")), comp("web", "openssl", nil))
	evs := allEvents(t, d)[1:]
	if len(evs) != 1 || evs[0].Kind != model.EventFirstScan || evs[0].Summary != "first scan: 2 components" ||
		evs[0].ScanID == nil || *evs[0].ScanID != first || evs[0].At != ts(t1) ||
		evs[0].Changes != `[{"field":"components","after":[{"container":"web","name":"nginx","version":"1.25"},{"container":"web","name":"openssl","version":null}]}]` {
		t.Fatalf("first scan events %+v", evs)
	}
	scan(t1.Add(time.Minute), comp("web", "nginx", model.Ptr("1.25")), comp("web", "openssl", nil))
	if n := len(allEvents(t, d)); n != 2 {
		t.Fatalf("an identical rescan added events: %d", n)
	}
	third := scan(t2, comp("web", "nginx", model.Ptr("1.27")))
	evs = allEvents(t, d)[2:]
	if got := eventKinds(evs); !reflect.DeepEqual(got, []string{"version_changed a", "component_removed a"}) {
		t.Fatalf("events %v", got)
	}
	if *evs[0].ScanID != third || evs[0].Summary != "NGINX 1.25 -> 1.27 (web)" {
		t.Errorf("version changed = %+v", evs[0])
	}
	res := must[model.ChangesResult](t)(d.ListChanges(ctx, ChangeQuery{Kinds: []string{model.EventVersionChanged}, Limit: 10}))
	if len(res.Changes) != 1 || res.Changes[0].Container != "web" || res.Changes[0].Component != "nginx" || res.Changes[0].Source != model.EventSourceScan {
		t.Errorf("component columns %+v", res.Changes)
	}
}

func TestEventRollsBackWithItsWrite(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a")}, t0))
	must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{
		rec("a", func(r *model.EndpointRecord) { r.Address = "https://changed.example.org" }),
	}, t1))
	// A write failing after the events of an earlier record aborts them with the whole upsert.
	_, err := d.SQL().ExecContext(ctx, "CREATE TRIGGER no_c BEFORE INSERT ON endpoints WHEN NEW.key = 'c' BEGIN SELECT RAISE(ABORT, 'no c'); END")
	ok(t, err)
	before := len(allEvents(t, d))
	_, err = d.UpsertEndpoints(ctx, []model.EndpointRecord{
		rec("a", func(r *model.EndpointRecord) { r.Address = "https://again.example.org" }),
		rec("c"),
	}, t2)
	if err == nil {
		t.Fatal("upsert of c succeeded")
	}
	if after := len(allEvents(t, d)); after != before {
		t.Errorf("events of a failed upsert were kept: %d -> %d", before, after)
	}
	if ep := getEP(t, d, idOf(t, d, "a")); ep.Address != "https://changed.example.org" {
		t.Errorf("address = %s", ep.Address)
	}
}

func TestAppendEventAndListChanges(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	must[UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{rec("a"), rec("b")}, t0))
	for _, bad := range []Event{
		{Kind: "x", Source: "s", At: t0},
		{EndpointKey: "k", Source: "s", At: t0},
		{EndpointKey: "k", Kind: "x", At: t0},
		{EndpointKey: "k", Kind: "x", Source: "s"},
	} {
		if err := d.AppendEvent(ctx, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Another source, about a service the inventory does not list, with more changes than kept.
	many := make([]model.FieldChange, MaxEventChanges+3)
	for i := range many {
		many[i] = model.FieldChange{Field: "f", After: json.RawMessage(`1`)}
	}
	ok(t, d.AppendEvent(ctx, Event{
		At: t1, Kind: "tls_changed", Source: "livecheck", EndpointKey: "collector.example.org:9619", SourceRef: "check 3",
		Summary: "TLS 1.2 -> 1.3", Changes: many,
	}))
	res := must[model.ChangesResult](t)(d.ListChanges(ctx, ChangeQuery{Limit: 1}))
	if !res.Truncated || len(res.Changes) != 1 {
		t.Fatalf("limit 1: %+v", res)
	}
	e := res.Changes[0]
	if e.Kind != "tls_changed" || e.EndpointID != nil || e.Address != "" || e.SourceRef != "check 3" || len(e.Changes) != MaxEventChanges || e.ChangesOmitted != 3 {
		t.Errorf("external event %+v", e)
	}

	keys := func(q ChangeQuery) []string {
		t.Helper()
		q.Limit = 100
		var out []string
		for _, e := range must[model.ChangesResult](t)(d.ListChanges(ctx, q)).Changes {
			out = append(out, e.Kind+" "+e.EndpointKey)
		}
		return out
	}
	tests := []struct {
		name string
		q    ChangeQuery
		want []string
	}{
		{"all, newest first", ChangeQuery{}, []string{"tls_changed collector.example.org:9619", "added b", "added a"}},
		{"since", ChangeQuery{Since: t1}, []string{"tls_changed collector.example.org:9619"}},
		{"until", ChangeQuery{Until: t1}, []string{"added b", "added a"}},
		{"endpoint", ChangeQuery{EndpointKey: "a"}, []string{"added a"}},
		{"kinds", ChangeQuery{Kinds: []string{"tls_changed", "removed"}}, []string{"tls_changed collector.example.org:9619"}},
		{"nothing", ChangeQuery{EndpointKey: "zzz"}, nil},
		{"offset", ChangeQuery{Offset: 1}, []string{"added b", "added a"}},
		{"offset past the end", ChangeQuery{Offset: 3}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := keys(tc.q); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v want %v", got, tc.want)
			}
			// The count ignores limit and offset.
			want := len(tc.want)
			if tc.q.Offset > 0 {
				want = 3
			}
			if n := must[int](t)(d.CountChanges(ctx, tc.q)); n != want {
				t.Errorf("count %d, want %d", n, want)
			}
		})
	}
	if page := must[model.ChangesResult](t)(d.ListChanges(ctx, ChangeQuery{Limit: 1, Offset: 1})); !page.Truncated ||
		len(page.Changes) != 1 || page.Changes[0].EndpointKey != "b" {
		t.Errorf("limit 1 offset 1: %+v", page)
	}
	all := must[model.ChangesResult](t)(d.ListChanges(ctx, ChangeQuery{EndpointKey: "a", Limit: 5}))
	if a := all.Changes[0]; a.Address != "https://a.example.org" || a.Cluster != "tiger" || a.EndpointID == nil || all.Truncated {
		t.Errorf("joined endpoint %+v", all)
	}
	if _, err := d.ListChanges(ctx, ChangeQuery{}); err == nil {
		t.Error("limit 0 accepted")
	}

	if n := must[int64](t)(d.PruneEvents(ctx, t1)); n != 2 {
		t.Errorf("pruned %d", n)
	}
	if got := keys(ChangeQuery{}); !reflect.DeepEqual(got, []string{"tls_changed collector.example.org:9619"}) {
		t.Errorf("after prune %v", got)
	}
}
