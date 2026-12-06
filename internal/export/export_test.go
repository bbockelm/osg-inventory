package export_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/model"
)

var t0 = time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) *db.DB {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, ":memory:")
	check(t, err)
	t.Cleanup(func() { _ = d.Close() })
	run, err := d.StartSyncRun(ctx, "abc123", "cfg", t0)
	check(t, err)
	check(t, d.RecordRoots(ctx, run, []model.RootSummary{{Cluster: "tiger", Namespace: "osg", Path: "manifests/production", Origin: model.OriginEntrypoint, Status: "ok"}}))
	check(t, d.FinishSyncRun(ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsOK: 1}, t0))
	rec := func(key, address string) model.EndpointRecord {
		return model.EndpointRecord{
			Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Ingress", SourceName: "x", SourcePath: "manifests/production",
			Type: model.TypeHTTP, Address: address,
			Detail:  model.EndpointDetail{Hosts: []string{key}, Paths: []string{"/"}, Ports: []model.PortInfo{}, TLS: true},
			Backend: model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}}, PrimaryImage: "img:1",
			Notes: []string{}, ContextHash: "h",
		}
	}
	_, err = d.UpsertEndpoints(ctx, []model.EndpointRecord{
		rec("tiger/osg/Ingress/a/a.org", "https://a.org"),
		rec("tiger/osg/Ingress/b/b.org", "https://b.org"),
	}, t0)
	check(t, err)
	a, err := d.GetEndpointByKey(ctx, "tiger/osg/Ingress/a/a.org")
	check(t, err)
	_, err = d.SaveScanSuccess(ctx, a.ID, db.ScanSuccess{
		Model: "qwen3", ContextHash: "h",
		Output: model.ScanOutput{Summary: "A Tomcat app.", Components: []model.Component{
			{Container: "app", Name: "tomcat", DisplayName: "Apache Tomcat", Version: model.Ptr("9.0.85"), Role: model.RoleServer, Evidence: "jar", Confidence: model.ConfidenceHigh},
		}},
		StartedAt: t0, FinishedAt: t0,
	}, 24*time.Hour)
	check(t, err)
	return d
}

func inventory(t *testing.T, d *db.DB, q string) model.InventoryResult {
	t.Helper()
	inv, err := d.GetInventory(context.Background(), model.InventoryParams{Q: q}, t0)
	check(t, err)
	return inv
}

var gh = export.Context{RepoURL: "https://github.com/o/r", CommitSha: "abc123"}

func TestCSVRows(t *testing.T) {
	inv := inventory(t, fixture(t), "tomcat<9.0.90")
	lines := strings.Split(strings.TrimSpace(export.CSV(&inv, gh)), "\r\n")
	if lines[0] != "verdict,address,hosts,ports,type,cluster,namespace,software,matched,confidence,evidence,image,source,scanned_at,model,notes,origin" {
		t.Errorf("header %q", lines[0])
	}
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	for _, want := range []string{
		"confirmed,https://a.org,tiger/osg/Ingress/a/a.org,,http,tiger,osg,", // fixture hosts = key
		"tomcat 9.0.85",
		"https://github.com/o/r/tree/abc123/manifests/production",
	} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("row %q lacks %q", lines[1], want)
		}
	}
	if !strings.HasSuffix(export.CSV(&inv, gh), "\r\n") {
		t.Error("CSV must end with CRLF")
	}
}

func TestCSVEscaping(t *testing.T) {
	inv := inventory(t, fixture(t), "")
	var a *model.EndpointView
	for i := range inv.Rows {
		if inv.Rows[i].Key == "tiger/osg/Ingress/a/a.org" {
			a = &inv.Rows[i]
		}
	}
	a.Summary = model.Ptr(`say "hi", ok`)
	a.Components[0].Evidence = "=HYPERLINK(\"http://evil\")\nline2"
	if csv := export.CSV(&inv, export.Context{}); !strings.Contains(csv, "\"'=HYPERLINK(\"\"http://evil\"\")\nline2\"") {
		t.Errorf("CSV did not escape the formula:\n%s", csv)
	}
}

func TestJSON(t *testing.T) {
	inv := inventory(t, fixture(t), "tomcat<9.0.90")
	js, err := export.JSON(&inv, gh)
	check(t, err)
	var doc struct {
		Query struct {
			Components []map[string]string `json:"components"`
		} `json:"query"`
		Commit    *string          `json:"commit"`
		Confirmed []map[string]any `json:"confirmed"`
		CantTell  []map[string]any `json:"cantTell"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	check(t, json.Unmarshal([]byte(js), &doc))
	if c := doc.Query.Components[0]; c["name"] != "tomcat" || c["op"] != "<" || c["version"] != "9.0.90" {
		t.Errorf("query = %v", c)
	}
	if len(doc.Confirmed) != 1 || doc.Confirmed[0]["address"] != "https://a.org" || doc.Confirmed[0]["source"] != "https://github.com/o/r/tree/abc123/manifests/production" {
		t.Errorf("confirmed = %v", doc.Confirmed)
	}
	sw := doc.Confirmed[0]["software"].([]any)[0].(map[string]any)
	if sw["name"] != "tomcat" || sw["version"] != "9.0.85" {
		t.Errorf("software = %v", sw)
	}
	if doc.CantTell == nil || doc.Endpoints != nil || doc.Commit == nil || *doc.Commit != "abc123" {
		t.Errorf("buckets: cantTell=%v endpoints=%v commit=%v", doc.CantTell, doc.Endpoints, doc.Commit)
	}
	if strings.Contains(js, "configMapData") || !strings.HasPrefix(js, "{\n  \"query\": {") {
		t.Errorf("unexpected JSON layout:\n%s", js)
	}

	inv = inventory(t, fixture(t), "")
	js, err = export.JSON(&inv, export.Context{})
	check(t, err)
	if !strings.Contains(js, `"endpoints": [`) || strings.Contains(js, `"confirmed"`) || !strings.Contains(js, `"commit": null`) {
		t.Errorf("listing JSON:\n%s", js)
	}
}

func TestJSONRowImageNull(t *testing.T) {
	ep := model.EndpointView{}
	row := export.JSONRow(&ep, export.Context{})
	b, err := model.MarshalJSON(row)
	check(t, err)
	want := `{"key":"","origin":"gitops","address":"","hosts":[],"ports":[],"type":"","cluster":"","namespace":"","summary":null,"software":[],"image":null,"digests":{},"source":"","scannedAt":null,"model":null,"notes":[]}`
	if string(b) != want {
		t.Errorf("row =\n%s\nwant\n%s", b, want)
	}
}

func TestExternalSourceURL(t *testing.T) {
	ctx := export.Context{RepoURL: "https://github.com/o/r", CommitSha: "abc", TopologyRepoURL: "https://github.com/opensciencegrid/topology.git", TopologyCommit: "t1"}
	ep := model.EndpointView{}
	ep.Origin, ep.SourcePath = model.OriginExternal, "topology/Example University/EX/EX-Grid.yaml"
	if got, want := export.SourceURL(&ep, ctx), "https://github.com/opensciencegrid/topology/tree/t1/topology/Example University/EX/EX-Grid.yaml"; got != want {
		t.Errorf("topology source = %q, want %q", got, want)
	}
	ep.SourcePath = "observe:pelican"
	if got := export.SourceURL(&ep, ctx); got != "observe:pelican" {
		t.Errorf("observed source = %q", got)
	}
	ep.SourcePath = "topology/x.yaml"
	if got := export.SourceURL(&ep, export.Context{}); got != "topology/x.yaml" {
		t.Errorf("source without a topology commit = %q", got)
	}
	if row := export.JSONRow(&ep, ctx); row.Origin != model.OriginExternal {
		t.Errorf("origin = %q", row.Origin)
	}
}

func TestGitHubURLs(t *testing.T) {
	want := "https://github.com/opensciencegrid/tiger-osg-config/tree/abc/manifests/production"
	for _, repo := range []struct{ url, path string }{
		{"ssh://git@github.com/opensciencegrid/tiger-osg-config.git", "manifests/production"},
		{"git@github.com:opensciencegrid/tiger-osg-config.git", "manifests/production"},
		{"https://github.com/opensciencegrid/tiger-osg-config", "/manifests/production/"},
	} {
		if got := export.GitHubTreeURL(repo.url, "abc", repo.path); got != want {
			t.Errorf("GitHubTreeURL(%q) = %q", repo.url, got)
		}
	}
	if got := export.GitHubCommitURL("ssh://git@github.com/opensciencegrid/tiger-osg-config.git", "abc"); got != "https://github.com/opensciencegrid/tiger-osg-config/commit/abc" {
		t.Errorf("commit url %q", got)
	}
	if export.GitHubTreeURL("ssh://git@gitlab.example/x/y.git", "a", "p") != "" ||
		export.GitHubCommitURL("ssh://git@gitlab.example/x/y.git", "a") != "" ||
		export.GitHubTreeURL("https://github.com/o/r", "a", "helmrelease:ns/name") != "" {
		t.Error("non-GitHub hosts and helmrelease pseudo-paths should give no link")
	}
}

func TestSourceURLOfHelmRelease(t *testing.T) {
	ep := model.EndpointView{RootParent: "manifests/tiger/remote"}
	ep.SourcePath = "helmrelease:remote/cache"
	if got := export.SourceURL(&ep, gh); got != "https://github.com/o/r/tree/abc123/manifests/tiger/remote" {
		t.Errorf("source = %q", got)
	}
	ep.RootParent = ""
	if got := export.SourceURL(&ep, gh); got != "helmrelease:remote/cache" {
		t.Errorf("source without a parent = %q", got)
	}
}

func TestMultiRepoSourcesAndColumns(t *testing.T) {
	ctx := export.Context{CommitSha: "fingerprint", Repos: []model.RepoState{
		{Name: "a", URL: "ssh://git@github.com/o/a.git", Commit: "aaa"},
		{Name: "b", URL: "ssh://git@github.com/o/b.git"},
	}}
	ep := model.EndpointView{}
	ep.Repo, ep.Key, ep.SourcePath, ep.Address = "a", "a/tiger/osg/Ingress/x/x.org", "manifests/x", "https://x.org"
	if got := export.SourceURL(&ep, ctx); got != "https://github.com/o/a/tree/aaa/manifests/x" {
		t.Errorf("source of a = %q", got)
	}
	ep.Repo = "b" // no commit known
	if got := export.SourceURL(&ep, ctx); got != "manifests/x" {
		t.Errorf("source of b = %q", got)
	}
	ep.Repo = "" // an endpoint left over from the single-repository form
	if got := export.SourceURL(&ep, ctx); got != "manifests/x" {
		t.Errorf("source without a repo = %q", got)
	}
	ep.Repo = "a"
	inv := model.InventoryResult{Rows: []model.EndpointView{ep}}
	csv := export.CSV(&inv, ctx)
	header, rest, _ := strings.Cut(csv, "\r\n")
	if !strings.HasSuffix(header, ",origin,repo") || !strings.HasSuffix(rest, ",gitops,a\r\n") {
		t.Errorf("csv = %q", csv)
	}
	if export.JSONRow(&ep, ctx).Repo != "a" {
		t.Error("JSON row without its repo")
	}
	single := export.CSV(&inv, export.Context{})
	if h, _, _ := strings.Cut(single, "\r\n"); strings.HasSuffix(h, ",repo") {
		t.Errorf("single-form csv has a repo column: %q", h)
	}
}
