// Package dbtest builds small inventory databases for the tests of the packages that read one.
package dbtest

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// T0 is when the fixture's sync and scans happened.
var T0 = time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)

// T0String is T0 as the database stores it.
const T0String = "2026-11-19T00:00:00.000Z"

const day = 24 * time.Hour

// Keys of the fixture's endpoints.
const (
	// KeyConfirmed runs tomcat 9.0.85 (high confidence) and openjdk; its container has an env
	// secret, a mounted ConfigMap's contents and a custom resource spec, none of which may leave
	// the server.
	KeyConfirmed = "tiger/osg/Ingress/a/a.example.org"
	// KeyNoVersion runs tomcat with no version.
	KeyNoVersion = "tiger/osg/Ingress/b/b.example.org"
	// KeyUnverified runs tomcat 9.0.80, unverified.
	KeyUnverified = "tiger/osg/Ingress/c/c.example.org"
	// KeyUnscanned was never scanned; its image names tomcat.
	KeyUnscanned = "edge/svc/Service/d/d.example.org"
	// KeyNginx runs nginx 1.25.3 and its latest scan failed.
	KeyNginx = "tiger/web/Ingress/e/e.example.org"
)

// Secrets that appear in the stored endpoint but must never be sent.
const (
	SecretEnv       = "hunter2"
	SecretConfigMap = "secret=1"
	SecretSpec      = "spec-password"
)

// Rec is an endpoint record with the fixture's defaults.
func Rec(key string, mods ...func(*model.EndpointRecord)) model.EndpointRecord {
	host := key[strings.LastIndex(key, "/")+1:]
	r := model.EndpointRecord{
		Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: "x",
		SourcePath: "manifests/production", Type: model.TypeHTTP, Address: "https://" + host,
		Detail: model.EndpointDetail{
			Hosts: []string{host}, Paths: []string{"/"}, Ports: []model.PortInfo{{Port: 443, Protocol: "TCP"}}, TLS: true,
		},
		Backend:      model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}},
		PrimaryImage: "img:1", Notes: []string{}, ContextHash: "h",
	}
	for _, m := range mods {
		m(&r)
	}
	return r
}

func comp(name string, version *string, mods ...func(*model.Component)) model.Component {
	display := name
	if name == "tomcat" {
		display = "Apache Tomcat"
	}
	c := model.Component{
		Container: "app", Name: name, DisplayName: display, Version: version, Role: model.RoleServer,
		Evidence: name + " evidence", Confidence: model.ConfidenceHigh,
	}
	for _, m := range mods {
		m(&c)
	}
	return c
}

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// Open opens (creating) a writable database file in a test directory.
func Open(t testing.TB) (*db.DB, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "inventory.db")
	d := must[*db.DB](t)(db.Open(context.Background(), file))
	t.Cleanup(func() { _ = d.Close() })
	return d, file
}

func idOf(t testing.TB, d *db.DB, key string) int64 {
	t.Helper()
	ep := must[*model.EndpointRow](t)(d.GetEndpointByKey(context.Background(), key))
	if ep == nil {
		t.Fatalf("no endpoint %s", key)
	}
	return ep.ID
}

// Scan records a successful scan of the endpoint at T0.
func Scan(t testing.TB, d *db.DB, key string, components ...model.Component) {
	t.Helper()
	must[int64](t)(d.SaveScanSuccess(context.Background(), idOf(t, d, key), db.ScanSuccess{
		Model: "qwen3", ContextHash: "h", Digests: map[string]string{"app": "sha256:abc"},
		Output:    model.ScanOutput{Summary: "Scan of " + key, Components: components},
		StartedAt: T0, FinishedAt: T0,
	}, 7*day))
}

// Build fills d with a small inventory: tomcat at a confirmed, a missing and an unverified
// version, one unscanned tomcat, one nginx whose latest scan failed; a sync of commit abc123
// with one failed root and one render error; scanning disabled.
func Build(t testing.TB, d *db.DB) {
	t.Helper()
	ctx := context.Background()
	run := must[int64](t)(d.StartSyncRun(ctx, "abc123", "cfg", T0))
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ok(d.RecordRoots(ctx, run, []model.RootSummary{
		{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Origin: model.OriginEntrypoint, Status: "ok"},
		{Cluster: "tiger", Namespace: "broken", Path: "manifests/broken", Origin: model.OriginEntrypoint, Status: "failed"},
	}))
	ok(d.RecordRenderErrors(ctx, run, []model.RenderError{
		{Cluster: "tiger", Namespace: "broken", Path: "manifests/broken", Stage: model.StageKustomize, Message: "no such file"},
	}))
	ok(d.FinishSyncRun(ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsOK: 1, RootsFailed: 1}, T0))
	ok(d.SetState(ctx, db.StateRepoURL, "https://github.com/opensciencegrid/tiger-osg-config"))
	ok(d.SetState(ctx, db.StateScanDisabled, "NRP_MODEL is not set"))

	secret := SecretEnv
	must[db.UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{
		Rec(KeyConfirmed, func(r *model.EndpointRecord) {
			r.Backend = model.Backend{
				Services: []model.ServiceRef{{Name: "a", Port: model.PortNumber(8080)}},
				Workloads: []model.BackendWorkload{{
					Kind: "AppOperator", Name: "a",
					CustomResource: &model.CustomResource{Kind: "AppOperator", Name: "a", Version: "1.0", Spec: json.RawMessage(`{"password":"` + SecretSpec + `"}`)},
					Containers: []model.ContainerInfo{{
						Name: "app", Image: "img:1", Primary: true,
						Ports:  []model.ContainerPort{{ContainerPort: 8080}},
						Env:    []model.EnvVar{{Name: "DB_PASSWORD", Value: &secret}},
						Mounts: []model.Mount{{MountPath: "/etc/app", ConfigMap: "cfg", ConfigMapData: map[string]string{"app.conf": SecretConfigMap}}},
					}},
				}},
			}
		}),
		Rec(KeyNoVersion),
		Rec(KeyUnverified),
		Rec(KeyUnscanned, func(r *model.EndpointRecord) {
			r.Cluster, r.Namespace, r.Type, r.Address, r.PrimaryImage = "edge", "svc", model.TypeLoadBalancer, "d.example.org", "docker.io/library/tomcat:9"
		}),
		Rec(KeyNginx, func(r *model.EndpointRecord) { r.Namespace, r.PrimaryImage = "web", "nginx:1.25" }),
	}, T0))
	Scan(t, d, KeyConfirmed, comp("tomcat", model.Ptr("9.0.85")), comp("openjdk", model.Ptr("17.0.2"), func(c *model.Component) { c.Role = model.RoleRuntime }))
	Scan(t, d, KeyNoVersion, comp("tomcat", nil, func(c *model.Component) { c.Confidence = model.ConfidenceLow }))
	Scan(t, d, KeyUnverified, comp("tomcat", model.Ptr("9.0.80"), func(c *model.Component) { c.Unverified, c.Evidence = true, "" }))
	Scan(t, d, KeyNginx, comp("nginx", model.Ptr("1.25.3")))
	ok(d.SaveScanFailure(ctx, idOf(t, d, KeyNginx), db.ScanFailure{Model: "qwen3", Error: "registry timeout", StartedAt: T0, FinishedAt: T0}))
}
