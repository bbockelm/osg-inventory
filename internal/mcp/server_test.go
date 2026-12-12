package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

type client struct {
	t       *testing.T
	session *sdk.ClientSession
}

type result struct {
	isError bool
	text    string
	body    map[string]any
}

func fixed(d *db.DB) Source {
	return func(context.Context) (*db.DB, error) { return d, nil }
}

func connect(t *testing.T, src Source) *client {
	t.Helper()
	return connectBudget(t, src, 0)
}

// connectBudget is connect with a result budget other than ResultBudget (when positive).
func connectBudget(t *testing.T, src Source, budget int) *client {
	t.Helper()
	ctx := context.Background()
	s := NewServer(src, Options{Version: "test", Now: func() time.Time { return dbtest.T0 }, budget: budget})
	st, ct := sdk.NewInMemoryTransports()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Wait()
	})
	return &client{t: t, session: cs}
}

func (c *client) call(name string, args map[string]any) result {
	c.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	r, err := c.session.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		c.t.Fatalf("%s: %v", name, err)
	}
	if len(r.Content) != 1 {
		c.t.Fatalf("%s: %d content blocks", name, len(r.Content))
	}
	tc, ok := r.Content[0].(*sdk.TextContent)
	if !ok {
		c.t.Fatalf("%s: content %T", name, r.Content[0])
	}
	res := result{isError: r.IsError, text: tc.Text}
	if !r.IsError {
		if err := json.Unmarshal([]byte(tc.Text), &res.body); err != nil {
			c.t.Fatalf("%s: %v in %s", name, err, tc.Text)
		}
	}
	return res
}

func setup(t *testing.T) *client {
	t.Helper()
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	return connect(t, fixed(d))
}

// get walks a decoded JSON document: string keys index objects, ints index arrays.
func get(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("not an object at %v", p)
			}
			v = m[k]
		case int:
			a, ok := v.([]any)
			if !ok || k >= len(a) {
				t.Fatalf("not an array (or too short) at %v", p)
			}
			v = a[k]
		}
	}
	return v
}

func rowKeys(t *testing.T, v any) []string {
	t.Helper()
	out := []string{}
	for _, r := range v.([]any) {
		out = append(out, r.(map[string]any)["key"].(string))
	}
	return out
}

func jsonOf(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(want)
		t.Errorf("%s:\n got %s\nwant %s", what, gb, wb)
	}
}

func TestListTools(t *testing.T) {
	c := setup(t)
	res, err := c.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || !tool.Annotations.IdempotentHint ||
			tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Errorf("%s annotations %+v", tool.Name, tool.Annotations)
		}
		if tool.OutputSchema != nil {
			t.Errorf("%s has an output schema", tool.Name)
		}
	}
	slices.Sort(names)
	eq(t, "tools", names, []string{
		"eol_report",
		"exposure_checks",
		"get_endpoint",
		"get_topology_resource",
		"inventory_status",
		"recent_changes",
		"search_inventory",
		"service_versions",
		"software_versions",
		"topology_downtimes",
		"topology_links",
		"topology_search",
		"topology_services",
		"topology_status",
	})
	byName := func(n string) *sdk.Tool {
		i := slices.IndexFunc(res.Tools, func(x *sdk.Tool) bool { return x.Name == n })
		return res.Tools[i]
	}
	search := byName("search_inventory")
	for _, s := range []string{"= != < <= > >= :", "AND"} {
		if !strings.Contains(search.Description, s) {
			t.Errorf("search description lacks %q", s)
		}
	}
	for _, n := range []string{"search_inventory", "get_endpoint", "software_versions"} {
		if !strings.Contains(byName(n).Description, "unverified has no cited evidence") {
			t.Errorf("%s description lacks the unverified help", n)
		}
		if !strings.Contains(byName(n).Description, "external") {
			t.Errorf("%s description does not mention external endpoints", n)
		}
	}
	schema, _ := json.Marshal(search.InputSchema)
	eq(t, "search schema", jsonOf(t, string(schema)), jsonOf(t, `{"type":"object","properties":{
		"query":{"type":"string","description":"Search terms, e.g. `+"`tomcat<9.0.90 osdf`"+`. Empty lists everything."},
		"cluster":{"type":"string","description":"Exact cluster name (see facets.clusters)."},
		"namespace":{"type":"string","description":"Exact namespace (see facets.namespaces)."},
		"type":{"type":"string","description":"Endpoint type: http, tcp, loadbalancer or host (external endpoints are host)."},
		"repo":{"type":"string","description":"Exact repository name, when the inventory has several GitOps repositories (see facets.repos)."},
		"origin":{"type":"string","description":"gitops or external; empty lists both."},
		"limit":{"type":"integer","minimum":1,"maximum":200,"description":"Rows per group (default 25, max 200)."},
		"offset":{"type":"integer","minimum":0,"description":"Rows to skip: nextOffset of the previous page (default 0)."}}}`))
	if init := c.session.InitializeResult(); !strings.Contains(init.Instructions, "Read-only") || init.ServerInfo.Name != "osg-inventory" {
		t.Errorf("initialize: %+v", init)
	}
}

func TestSearchVersionQuery(t *testing.T) {
	c := setup(t)
	b := c.call("search_inventory", map[string]any{"query": "tomcat<9.0.90"}).body
	eq(t, "query", b["query"], jsonOf(t, `{"text":[],"components":[{"name":"tomcat","op":"<","version":"9.0.90"}],"filters":[],"unidentified":[]}`))
	eq(t, "confirmed", rowKeys(t, get(t, b, "confirmed", "rows")), []string{dbtest.KeyConfirmed})
	unknown := rowKeys(t, get(t, b, "versionUnknown", "rows"))
	slices.Sort(unknown)
	eq(t, "versionUnknown", unknown, []string{dbtest.KeyNoVersion, dbtest.KeyUnverified})
	eq(t, "notChecked", rowKeys(t, get(t, b, "notChecked", "rows")), []string{dbtest.KeyUnscanned})
	if _, has := b["endpoints"]; has {
		t.Error("a version query has endpoints")
	}
	cov := b["coverage"].(map[string]any)
	for k, want := range map[string]any{"commitSha": "abc123", "syncedAt": dbtest.T0String, "total": 5.0, "scanned": 4.0, "renderErrors": 1.0} {
		eq(t, "coverage."+k, cov[k], want)
	}
	eq(t, "missingSources", b["missingSources"], jsonOf(t,
		`[{"cluster":"tiger","namespace":"broken","path":"manifests/broken","stage":"kustomize","message":"no such file"}]`))
	row := get(t, b, "confirmed", "rows", 0).(map[string]any)
	eq(t, "software[0]", get(t, row, "software", 0), jsonOf(t, `{"name":"tomcat","version":"9.0.85","role":"server","confidence":"high","unverified":false}`))
	eq(t, "source", row["source"], "https://github.com/opensciencegrid/tiger-osg-config/tree/abc123/manifests/production")
	for _, k := range []string{"digests", "model"} {
		if _, has := row[k]; has {
			t.Errorf("compact row has %s", k)
		}
	}
	for _, r := range get(t, b, "versionUnknown", "rows").([]any) {
		if r.(map[string]any)["key"] == dbtest.KeyUnverified {
			sw := get(t, r, "software", 0).(map[string]any)
			eq(t, "unverified version", []any{sw["version"], sw["unverified"]}, []any{"9.0.80", true})
		}
	}
}

func TestSearchListsFiltersAndLimits(t *testing.T) {
	c := setup(t)
	all := c.call("search_inventory", nil).body
	if _, has := all["confirmed"]; has {
		t.Error("a plain search has confirmed")
	}
	eq(t, "total", get(t, all, "endpoints", "total"), 5.0)
	eq(t, "clusters", get(t, all, "facets", "clusters"), []any{"edge", "tiger"})
	if _, has := all["note"]; has {
		t.Error("an uncut search has a note")
	}
	if _, has := get(t, all, "endpoints").(map[string]any)["truncated"]; has {
		t.Error("an uncut group says truncated")
	}

	cut := c.call("search_inventory", map[string]any{"limit": 2}).body
	eq(t, "cut", []any{get(t, cut, "endpoints", "total"), get(t, cut, "endpoints", "truncated"), len(get(t, cut, "endpoints", "rows").([]any))}, []any{5.0, true, 2})
	if !strings.Contains(cut["note"].(string), "Returned 2 of the 5 matching endpoints") || !strings.Contains(cut["note"].(string), "offset=2") ||
		cut["nextOffset"] != 2.0 || cut["truncated"] != true {
		t.Errorf("cut: note %v, nextOffset %v", cut["note"], cut["nextOffset"])
	}

	eq(t, "cluster filter", rowKeys(t, get(t, c.call("search_inventory", map[string]any{"cluster": "edge"}).body, "endpoints", "rows")), []string{dbtest.KeyUnscanned})
	eq(t, "text", rowKeys(t, get(t, c.call("search_inventory", map[string]any{"query": "e.example.org"}).body, "endpoints", "rows")), []string{dbtest.KeyNginx})
	eq(t, "prefix", rowKeys(t, get(t, c.call("search_inventory", map[string]any{"query": "nginx:1.25"}).body, "confirmed", "rows")), []string{dbtest.KeyNginx})
}

func TestSearchUnidentified(t *testing.T) {
	c := setup(t)
	b := c.call("search_inventory", map[string]any{"query": "jetty>=9"}).body
	eq(t, "unidentified", get(t, b, "query", "unidentified"), []any{"jetty"})
	eq(t, "confirmed total", get(t, b, "confirmed", "total"), 0.0)
}

func TestSearchBadLimit(t *testing.T) {
	c := setup(t)
	for _, limit := range []any{0, 201, 2.5, "3"} {
		if r := c.call("search_inventory", map[string]any{"limit": limit}); !r.isError {
			t.Errorf("limit %v accepted", limit)
		}
	}
	if r := c.call("search_inventory", map[string]any{"limit": 200}); r.isError {
		t.Errorf("limit 200 rejected: %s", r.text)
	}
	for _, offset := range []any{-1, 1.5} {
		if r := c.call("search_inventory", map[string]any{"offset": offset}); !r.isError {
			t.Errorf("offset %v accepted", offset)
		}
	}
}

func TestGetEndpoint(t *testing.T) {
	c := setup(t)
	r := c.call("get_endpoint", map[string]any{"key": dbtest.KeyConfirmed})
	b := r.body
	for k, want := range map[string]any{
		"key": dbtest.KeyConfirmed, "model": "qwen3", "scannedAt": dbtest.T0String, "scanned": true,
		"lastScanError": nil, "digests": map[string]any{"app": "sha256:abc"}, "rootChain": []any{"manifests/production"}, "paths": []any{"/"},
		"tls": true, "sourceKind": "Ingress", "scanFailures": 0.0, "needsRescan": false, "firstSeen": dbtest.T0String,
	} {
		eq(t, k, b[k], want)
	}
	if !slices.ContainsFunc(b["software"].([]any), func(s any) bool {
		return reflect.DeepEqual(s, jsonOf(t, `{"container":"app","name":"tomcat","displayName":"Apache Tomcat","version":"9.0.85",
			"role":"server","evidence":"tomcat evidence","confidence":"high","unverified":false}`))
	}) {
		t.Errorf("software %v", b["software"])
	}
	w := get(t, b, "backend", "workloads", 0)
	eq(t, "image", get(t, w, "containers", 0, "image"), "img:1")
	eq(t, "env", get(t, w, "containers", 0, "env"), []any{})
	eq(t, "mounts", get(t, w, "containers", 0, "mounts"), jsonOf(t, `[{"mountPath":"/etc/app","configMap":"cfg"}]`))
	eq(t, "customResource", get(t, w, "customResource"), jsonOf(t, `{"kind":"AppOperator","name":"a","version":"1.0"}`))
	for _, s := range []string{dbtest.SecretEnv, dbtest.SecretConfigMap, dbtest.SecretSpec} {
		if strings.Contains(r.text, s) {
			t.Errorf("get_endpoint leaks %q", s)
		}
	}
}

func TestGetEndpointScanError(t *testing.T) {
	c := setup(t)
	b := c.call("get_endpoint", map[string]any{"key": dbtest.KeyNginx}).body
	eq(t, "error", []any{b["lastScanError"], b["scanFailures"]}, []any{"registry timeout", 1.0})
}

func TestGetEndpointUnknownKey(t *testing.T) {
	c := setup(t)
	r := c.call("get_endpoint", map[string]any{"key": "nope/nope"})
	if !r.isError || !strings.Contains(r.text, `No endpoint with key "nope/nope"`) {
		t.Errorf("unknown key: %+v", r)
	}
	if c.call("get_endpoint", map[string]any{"key": dbtest.KeyNginx}).isError {
		t.Error("the server stopped serving after a tool error")
	}
	if !c.call("get_endpoint", map[string]any{"key": ""}).isError {
		t.Error("an empty key was accepted")
	}
	if !c.call("get_endpoint", nil).isError {
		t.Error("a missing key was accepted")
	}
}

func TestSoftwareVersions(t *testing.T) {
	c := setup(t)
	b := c.call("software_versions", map[string]any{"name": " Tomcat "}).body
	eq(t, "head", []any{b["name"], b["identified"], b["displayNames"]}, []any{"tomcat", true, []any{"Apache Tomcat"}})
	var vs []any
	for _, v := range b["versions"].([]any) {
		vs = append(vs, v.(map[string]any)["version"])
	}
	eq(t, "versions", vs, []any{"9.0.85", "9.0.80"})
	eq(t, "9.0.85", get(t, b, "versions", 0, "endpoints"), jsonOf(t, `[{"key":"`+dbtest.KeyConfirmed+`","origin":"gitops","address":"https://a.example.org",
		"cluster":"tiger","namespace":"osg","container":"app","confidence":"high","unverified":false,"confirmed":true}]`))
	v80 := get(t, b, "versions", 1, "endpoints", 0).(map[string]any)
	eq(t, "9.0.80", []any{v80["key"], v80["unverified"], v80["confirmed"]}, []any{dbtest.KeyUnverified, true, false})
	eq(t, "versionUnknown", rowKeys(t, b["versionUnknown"]), []string{dbtest.KeyNoVersion})
	eq(t, "reason", get(t, b, "versionUnknown", 0, "reason"), "no version found (app)")
	eq(t, "notChecked", b["notChecked"], jsonOf(t, `[{"key":"`+dbtest.KeyUnscanned+`","origin":"gitops","address":"d.example.org","cluster":"edge",
		"namespace":"svc","image":"docker.io/library/tomcat:9"}]`))
	if _, has := b["similar"]; has {
		t.Error("an identified name has similar")
	}
}

func TestSoftwareVersionsUnknown(t *testing.T) {
	c := setup(t)
	b := c.call("software_versions", map[string]any{"name": "tomcat9"}).body
	eq(t, "unknown", []any{b["identified"], b["versions"], b["similar"]}, []any{false, []any{}, []any{"tomcat"}})
	b = c.call("software_versions", map[string]any{"name": "zzz"}).body
	eq(t, "no similar", b["similar"], []any{})
	// The image of the nginx endpoint mentions nginx, but nginx is listed: no "mentions" entry.
	b = c.call("software_versions", map[string]any{"name": "nginx"}).body
	eq(t, "nginx unknown", b["versionUnknown"], []any{})
}

func TestInventoryStatus(t *testing.T) {
	c := setup(t)
	b := c.call("inventory_status", nil).body
	run := get(t, b, "syncRuns", 0).(map[string]any)
	eq(t, "run", []any{run["commitSha"], run["status"], run["rootsFailed"]}, []any{"abc123", "ok", 1.0})
	eq(t, "roots.ok", get(t, b, "roots", "ok"), 1.0)
	eq(t, "roots.failed", get(t, b, "roots", "failed"), jsonOf(t,
		`[{"cluster":"tiger","namespace":"broken","path":"manifests/broken","origin":"entrypoint","status":"failed"}]`))
	eq(t, "renderErrors", len(b["renderErrors"].([]any)), 1)
	eq(t, "failedScans", b["failedScans"], jsonOf(t, `[{"key":"`+dbtest.KeyNginx+`","error":"registry timeout","at":"`+dbtest.T0String+`","failures":1}]`))
	eq(t, "scanDisabled", b["scanDisabled"], "NRP_MODEL is not set")
	eq(t, "coverage.total", get(t, b, "coverage", "total"), 5.0)
	eq(t, "scanQueue.due", get(t, b, "scanQueue", "due"), get(t, b, "coverage", "queued"))
	if _, has := b["scanQueue"].(map[string]any)["next"].([]any); !has {
		t.Error("scanQueue.next is not a list")
	}
}

func TestNoDatabaseYet(t *testing.T) {
	file := filepath.Join(t.TempDir(), "inventory.db")
	r := db.NewReader(file)
	t.Cleanup(func() { _ = r.Close() })
	c := connect(t, r.Get)
	for _, tool := range []string{"search_inventory", "inventory_status"} {
		res := c.call(tool, nil)
		if !res.isError || !strings.Contains(res.text, "no data yet") {
			t.Errorf("%s without a database: %+v", tool, res)
		}
	}
	// The worker creates the database: the next call sees it.
	d, err := db.Open(context.Background(), file)
	if err != nil {
		t.Fatal(err)
	}
	dbtest.Build(t, d)
	_ = d.Close()
	if res := c.call("search_inventory", nil); res.isError || get(t, res.body, "endpoints", "total") != 5.0 {
		t.Errorf("after the first sync: %+v", res)
	}
}

func TestSourceError(t *testing.T) {
	c := connect(t, func(context.Context) (*db.DB, error) { return nil, errors.New("disk on fire") })
	if res := c.call("inventory_status", nil); !res.isError || !strings.Contains(res.text, "disk on fire") {
		t.Errorf("source error: %+v", res)
	}
}

func TestOpenInventoryDB(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	t.Run("missing", func(t *testing.T) {
		_, err := OpenInventoryDB(ctx, filepath.Join(dir, "missing.db"))
		if err == nil || !strings.Contains(err.Error(), "no inventory database") || !errors.Is(err, db.ErrNoDatabase) {
			t.Errorf("missing: %v", err)
		}
	})
	t.Run("not an inventory", func(t *testing.T) {
		other := filepath.Join(dir, "other.db")
		o, err := db.Open(ctx, other)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.SQL().ExecContext(ctx, "DROP TABLE endpoints"); err != nil {
			// Foreign keys from other tables: drop the dependents first.
			for _, tbl := range []string{"components", "scans", "endpoints"} {
				if _, err := o.SQL().ExecContext(ctx, "DROP TABLE IF EXISTS "+tbl); err != nil {
					t.Fatal(err)
				}
			}
		}
		_ = o.Close()
		if _, err := OpenInventoryDB(ctx, other); err == nil || !strings.Contains(err.Error(), "not an inventory database") {
			t.Errorf("other: %v", err)
		}
	})
	t.Run("junk", func(t *testing.T) {
		junk := filepath.Join(dir, "junk.db")
		if err := os.WriteFile(junk, []byte("not sqlite at all, just some text that is long enough to have a header"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenInventoryDB(ctx, junk); err == nil {
			t.Error("junk opened")
		}
	})
	t.Run("live WAL database sees later writes and refuses writes", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "inventory.db")
		live, err := db.Open(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = live.Close() }()
		dbtest.Build(t, live)
		ro, err := OpenInventoryDB(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ro.Close() }()
		c := connect(t, fixed(ro))
		eq(t, "before", get(t, c.call("search_inventory", nil).body, "endpoints", "total"), 5.0)
		if _, err := live.UpsertEndpoints(ctx, []model.EndpointRecord{dbtest.Rec("tiger/osg/Ingress/f/f.example.org")}, dbtest.T0); err != nil {
			t.Fatal(err)
		}
		eq(t, "after", get(t, c.call("search_inventory", nil).body, "endpoints", "total"), 6.0)
		if _, err := ro.SQL().ExecContext(ctx, "DELETE FROM endpoints"); err == nil {
			t.Error("a read-only database accepted a delete")
		}
		if err := ro.SetState(ctx, "a", "b"); err == nil {
			t.Error("a read-only database accepted a write")
		}
	})
	t.Run("snapshot copy is not modified", func(t *testing.T) {
		sdir := t.TempDir()
		live, err := db.Open(ctx, filepath.Join(sdir, "live.db"))
		if err != nil {
			t.Fatal(err)
		}
		dbtest.Build(t, live)
		snap := filepath.Join(sdir, "snapshot.db")
		if err := live.VacuumInto(ctx, snap); err != nil {
			t.Fatal(err)
		}
		_ = live.Close()
		before, err := os.ReadFile(snap) //nolint:gosec // a test file
		if err != nil {
			t.Fatal(err)
		}
		ro, err := OpenInventoryDB(ctx, snap)
		if err != nil {
			t.Fatal(err)
		}
		c := connect(t, fixed(ro))
		eq(t, "confirmed", rowKeys(t, get(t, c.call("search_inventory", map[string]any{"query": "tomcat<9.0.90"}).body, "confirmed", "rows")),
			[]string{dbtest.KeyConfirmed})
		_ = ro.Close()
		after, _ := os.ReadFile(snap) //nolint:gosec // a test file
		if string(before) != string(after) {
			t.Error("reading the snapshot changed it")
		}
	})
	t.Run("WAL database in a read-only directory", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		wdir := t.TempDir()
		file := filepath.Join(wdir, "inventory.db")
		live, err := db.Open(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		_ = live.Close()
		if err := os.Chmod(wdir, 0o555); err != nil { //nolint:gosec // a read-only test directory
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(wdir, 0o755) }() //nolint:gosec // restore for cleanup
		ro, err := OpenInventoryDB(ctx, file)
		if err == nil {
			// SQLite may read a cleanly closed WAL database without its -shm file.
			_ = ro.Close()
			t.Skip("this SQLite reads a closed WAL database from a read-only directory")
		}
		if !strings.Contains(err.Error(), "WAL mode") || !strings.Contains(err.Error(), "snapshot copy") {
			t.Errorf("read-only directory: %v", err)
		}
	})
}

func TestRecentChanges(t *testing.T) {
	c := setup(t)
	kinds := func(args map[string]any) []string {
		t.Helper()
		res := c.call("recent_changes", args)
		if res.isError {
			t.Fatalf("recent_changes %v: %s", args, res.text)
		}
		out := []string{}
		for _, e := range get(t, res.body, "changes").([]any) {
			m := e.(map[string]any)
			out = append(out, m["kind"].(string)+" "+m["endpointKey"].(string))
		}
		return out
	}
	eq(t, "endpoint", kinds(map[string]any{"endpoint": dbtest.KeyNginx}),
		[]string{"first_scan " + dbtest.KeyNginx, "added " + dbtest.KeyNginx})
	eq(t, "kinds", kinds(map[string]any{"kinds": []string{"first_scan"}, "endpoint": dbtest.KeyConfirmed}),
		[]string{"first_scan " + dbtest.KeyConfirmed})
	eq(t, "since 1h", kinds(map[string]any{"since": "1h", "kinds": []string{"added"}}), []string{
		"added " + dbtest.KeyNginx, "added " + dbtest.KeyUnscanned, "added " + dbtest.KeyUnverified,
		"added " + dbtest.KeyNoVersion, "added " + dbtest.KeyConfirmed,
	})
	eq(t, "until", kinds(map[string]any{"until": "2026-11-18"}), []string{})

	res := c.call("recent_changes", map[string]any{"limit": 2})
	if get(t, res.body, "truncated") != true || get(t, res.body, "total") != 9.0 ||
		!strings.Contains(get(t, res.body, "note").(string), `offset=2 and until="2026-11-19T00:00:00.001Z"`) {
		t.Errorf("truncated: %s", res.text)
	}
	first := get(t, res.body, "changes", 0).(map[string]any)
	if first["kind"] != "first_scan" || first["source"] != "scan" || first["scanId"] == nil {
		t.Errorf("first scan event: %v", first)
	}
	all := c.call("recent_changes", map[string]any{"limit": 200})
	for _, secret := range []string{dbtest.SecretEnv, dbtest.SecretConfigMap, dbtest.SecretSpec} {
		if strings.Contains(all.text, secret) {
			t.Errorf("recent_changes shows %q", secret)
		}
	}
	if res := c.call("recent_changes", map[string]any{"since": "soon"}); !res.isError || !strings.Contains(res.text, "since: ") {
		t.Errorf("bad since: %+v", res)
	}
	eq(t, "unknown kind", kinds(map[string]any{"kinds": []string{"exploded"}}), []string{})
}
