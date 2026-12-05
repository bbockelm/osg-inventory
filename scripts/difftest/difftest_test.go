// Package difftest checks the Go database layer against the TypeScript implementation it
// replaces: same schema, each side opens the other's database, the same writes store the same
// rows, and the same database reads back (inventory, status, CSV and JSON exports) identically.
//
// It needs node and the npm dependencies (npm install at the repository root) and only runs when
// DIFFTEST=1:
//
//	DIFFTEST=1 go test ./scripts/difftest/ -v
//
// DIFFTEST_DB=<file> additionally compares the reads of an existing database (for example one
// the TypeScript worker built from the real GitOps repo). DIFFTEST_KEEP=<dir> keeps the
// generated databases and dumps there.
package difftest

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/model"
)

// dumpNow is the "now" both sides evaluate queues and coverage at.
const dumpNow = "2026-11-20T00:00:00.000Z"

// baseQueries are the inventory queries every database is read with; facet-derived queries are
// added per database.
var baseQueries = []map[string]string{
	{},
	{"q": "tomcat<9.0.90"},
	{"q": "tomcat>=9"},
	{"q": "nginx:1.25"},
	{"q": "nginx!=1.25.3"},
	{"q": "nginx>1.24"},
	{"q": "xrootd<5.8"},
	{"q": "xrootd>=5.6 tiger"},
	{"q": "redis=7.2.4"},
	{"q": "openjdk>11"},
	{"q": "pelican>=7.10"},
	{"q": "osdf-origin:v7.26.2"},
	{"q": "nosuchsoftware>1"},
	{"q": "tomcat<9.0.90 nosuchapp:1"},
	{"q": "example.org"},
	{"q": "CACHE"},
	{"q": "https://web.example.org"},
	{"q": "xrootd.example.org:1094"},
	{"q": "hub.opensciencegrid.org/pelican_platform/cache:v7.10.2"},
	{"q": "osg nginx:1"},
	{"q": "pelican>=7.10 xrootd>=5"},
	{"q": "  tomcat   web  "},
	{"q": "Tomcat:9.0"},
	{"q": "kibana:8 api"},
	{"cluster": "tiger"},
	{"cluster": "river"},
	{"cluster": "nowhere"},
	{"namespace": "svc"},
	{"type": "tcp"},
	{"type": "host"},
	{"cluster": "tiger", "namespace": "osg", "type": "http", "q": "nginx>=1.25"},
	{"cluster": "edge", "q": "xrootd:5"},
}

type harness struct {
	t    *testing.T
	root string
	dir  string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	if os.Getenv("DIFFTEST") == "" {
		t.Skip("set DIFFTEST=1 to compare against the TypeScript implementation (needs node and npm install)")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("npx"); err != nil {
		t.Skip("npx not found")
	}
	if _, err := os.Stat(filepath.Join(root, "node_modules", "better-sqlite3")); err != nil {
		t.Skip("run npm install at the repository root first")
	}
	dir := os.Getenv("DIFFTEST_KEEP")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o750); err != nil { // #nosec G703 -- the developer's DIFFTEST_KEEP
		t.Fatal(err)
	}
	return &harness{t: t, root: root, dir: dir}
}

func (h *harness) path(name string) string { return filepath.Join(h.dir, name) }

// ts runs the TypeScript side and returns its stdout.
func (h *harness) ts(args ...string) []byte {
	h.t.Helper()
	cmd := exec.CommandContext(h.t.Context(), "npx", append([]string{"tsx", "scripts/difftest/ts.ts"}, args...)...) // #nosec G204 G702 -- fixed program, test arguments
	cmd.Dir = h.root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatalf("ts.ts %v: %v\n%s", args, err, stderr.String())
	}
	return out
}

func (h *harness) write(name string, data []byte) string {
	h.t.Helper()
	p := h.path(name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

// schemaRow is one row of sqlite_master.
type schemaRow struct {
	Type    string  `json:"type"`
	Name    string  `json:"name"`
	TblName string  `json:"tbl_name"`
	SQL     *string `json:"sql"`
}

func readSchema(ctx context.Context, d *db.DB) ([]schemaRow, error) {
	rows, err := d.SQL().QueryContext(ctx, "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []schemaRow{}
	for rows.Next() {
		var r schemaRow
		var s sql.NullString
		if err := rows.Scan(&r.Type, &r.Name, &r.TblName, &s); err != nil {
			return nil, err
		}
		if s.Valid {
			r.SQL = &s.String
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type invDump struct {
	Params   map[string]string     `json:"params"`
	Result   model.InventoryResult `json:"result"`
	SlimRows []model.EndpointView  `json:"slimRows"`
	CSV      string                `json:"csv"`
	JSON     string                `json:"json"`
	CSVNoCtx string                `json:"csvNoCtx"`
}

type dump struct {
	UserVersion int                  `json:"userVersion"`
	Schema      []schemaRow          `json:"schema"`
	Views       []model.EndpointView `json:"views"`
	Inventory   []invDump            `json:"inventory"`
	Status      model.StatusView     `json:"status"`
}

// goDump reads a database with the Go code, the way ts.ts dump does.
func goDump(t *testing.T, file string, queries []map[string]string) dump {
	t.Helper()
	ctx := context.Background()
	d, err := db.OpenReadOnly(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	now, _ := model.ParseTime(dumpNow)
	var out dump
	if out.UserVersion, err = d.UserVersion(ctx); err != nil {
		t.Fatal(err)
	}
	if out.Schema, err = readSchema(ctx, d); err != nil {
		t.Fatal(err)
	}
	if out.Views, err = d.ListEndpointViews(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range queries {
		p := model.InventoryParams{Q: q["q"], Cluster: q["cluster"], Namespace: q["namespace"], Type: q["type"]}
		inv, err := d.GetInventory(ctx, p, now)
		if err != nil {
			t.Fatal(err)
		}
		ectx := export.Context{RepoURL: inv.Header.RepoURL, CommitSha: inv.Header.CommitSha}
		js, err := export.JSON(&inv, ectx)
		if err != nil {
			t.Fatal(err)
		}
		slim := make([]model.EndpointView, len(inv.Rows))
		for i, r := range inv.Rows {
			slim[i] = model.SlimEndpoint(r)
		}
		out.Inventory = append(out.Inventory, invDump{
			Params: q, Result: inv, SlimRows: slim, CSV: export.CSV(&inv, ectx), JSON: js, CSVNoCtx: export.CSV(&inv, export.Context{}),
		})
	}
	if out.Status, err = d.GetStatus(ctx, now); err != nil {
		t.Fatal(err)
	}
	return out
}

// queriesFor adds facet-derived queries (each cluster, namespace, type and software name with a
// few operators) to the base queries.
func queriesFor(t *testing.T, file string) []map[string]string {
	t.Helper()
	ctx := context.Background()
	d, err := db.OpenReadOnly(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	now, _ := model.ParseTime(dumpNow)
	inv, err := d.GetInventory(ctx, model.InventoryParams{}, now)
	if err != nil {
		t.Fatal(err)
	}
	qs := append([]map[string]string{}, baseQueries...)
	for _, c := range inv.Facets.Clusters {
		qs = append(qs, map[string]string{"cluster": c})
	}
	for _, n := range inv.Facets.Namespaces {
		qs = append(qs, map[string]string{"namespace": n})
	}
	for _, ty := range inv.Facets.Types {
		qs = append(qs, map[string]string{"type": ty})
	}
	for _, s := range inv.Facets.Software {
		qs = append(qs, map[string]string{"q": s}, map[string]string{"q": s + ">=1"}, map[string]string{"q": s + "<3.0"}, map[string]string{"q": s + ":1"})
	}
	return qs
}

// differ collects differences between two decoded JSON values.
type differ struct {
	diffs []string
}

func (df *differ) compare(path string, a, b any) {
	if len(df.diffs) > 40 {
		return
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			df.diffs = append(df.diffs, fmt.Sprintf("%s: TS %s, Go %s", path, brief(a), brief(b)))
			return
		}
		keys := map[string]bool{}
		for k := range av {
			keys[k] = true
		}
		for k := range bv {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			x, inA := av[k]
			y, inB := bv[k]
			switch {
			case !inA:
				df.diffs = append(df.diffs, fmt.Sprintf("%s.%s: only Go has it (%s)", path, k, brief(y)))
			case !inB:
				df.diffs = append(df.diffs, fmt.Sprintf("%s.%s: only TS has it (%s)", path, k, brief(x)))
			default:
				df.compare(path+"."+k, x, y)
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			df.diffs = append(df.diffs, fmt.Sprintf("%s: TS %s, Go %s", path, brief(a), brief(b)))
			return
		}
		for i := range av {
			df.compare(fmt.Sprintf("%s[%d]", path, i), av[i], bv[i])
		}
	default:
		if !reflect.DeepEqual(a, b) {
			df.diffs = append(df.diffs, fmt.Sprintf("%s: TS %s, Go %s", path, brief(a), brief(b)))
		}
	}
}

func brief(v any) string {
	b, _ := json.Marshal(v)
	if len(b) > 200 {
		return string(b[:200]) + "…"
	}
	return string(b)
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return v
}

// compareDumps compares a TypeScript dump with a Go dump of the same database and reports
// the number of compared cases.
func compareDumps(t *testing.T, label string, tsOut []byte, goOut dump) {
	t.Helper()
	goJSON, err := json.Marshal(goOut)
	if err != nil {
		t.Fatal(err)
	}
	tsv, gov := decode(t, tsOut), decode(t, goJSON)
	df := &differ{}
	cases := 0
	csvBytes, jsonBytes := 0, 0
	for _, section := range []string{"userVersion", "schema", "views", "status"} {
		df.compare(label+"."+section, tsv[section], gov[section])
		cases++
	}
	tsInv, _ := tsv["inventory"].([]any)
	goInv, _ := gov["inventory"].([]any)
	if len(tsInv) != len(goInv) {
		t.Fatalf("%s: %d TS queries, %d Go queries", label, len(tsInv), len(goInv))
	}
	for i := range tsInv {
		a, b := tsInv[i].(map[string]any), goInv[i].(map[string]any)
		where := fmt.Sprintf("%s.inventory[%d %v]", label, i, a["params"])
		for _, f := range []string{"result", "slimRows"} {
			df.compare(where+"."+f, a[f], b[f])
			cases++
		}
		for _, f := range []string{"csv", "csvNoCtx"} {
			cases++
			if a[f] == b[f] {
				csvBytes++
			} else {
				df.diffs = append(df.diffs, fmt.Sprintf("%s.%s differs:\nTS: %q\nGo: %q", where, f, a[f], b[f]))
			}
		}
		cases++
		if a["json"] == b["json"] {
			jsonBytes++
		}
		var ja, jb any
		if err := json.Unmarshal([]byte(a["json"].(string)), &ja); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(b["json"].(string)), &jb); err != nil {
			t.Fatal(err)
		}
		df.compare(where+".json", ja, jb)
	}
	for _, d := range df.diffs {
		t.Error(d)
	}
	t.Logf("%s: %d queries, %d compared cases, %d mismatches; CSV byte-identical %d/%d, JSON export byte-identical %d/%d",
		label, len(tsInv), cases, len(df.diffs), csvBytes, 2*len(tsInv), jsonBytes, len(tsInv))
}

// tableRows reads every row of every table, JSON columns decoded.
func tableRows(t *testing.T, file string) map[string][]map[string]any {
	t.Helper()
	ctx := context.Background()
	d, err := db.OpenReadOnly(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	schema, err := readSchema(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]map[string]any{}
	for _, s := range schema {
		if s.Type != "table" {
			continue
		}
		rows, err := d.SQL().QueryContext(ctx, "SELECT * FROM "+s.Name+" ORDER BY rowid") // #nosec G202 -- table names from sqlite_master
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		list := []map[string]any{}
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			m := map[string]any{}
			for i, c := range cols {
				v := vals[i]
				if b, ok := v.([]byte); ok {
					v = string(b)
				}
				if s, ok := v.(string); ok && strings.HasSuffix(c, "_json") {
					var parsed any
					if err := json.Unmarshal([]byte(s), &parsed); err != nil {
						t.Fatalf("%s.%s: %v", s, c, err)
					}
					m[c+" (raw)"] = s
					v = parsed
				}
				m[c] = v
			}
			list = append(list, m)
		}
		_ = rows.Close()
		out[s.Name] = list
	}
	return out
}

// applyOps replays the fixture's write operations with the Go code.
func applyOps(t *testing.T, file string, opsJSON []byte) {
	t.Helper()
	ctx := context.Background()
	var ops []map[string]json.RawMessage
	if err := json.Unmarshal(opsJSON, &ops); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	var runs []int64
	str := func(o map[string]json.RawMessage, k string) string {
		var s string
		if raw, ok := o[k]; ok {
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatalf("%s: %v", k, err)
			}
		}
		return s
	}
	num := func(o map[string]json.RawMessage, k string) int {
		var n int
		if err := json.Unmarshal(o[k], &n); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		return n
	}
	tm := func(o map[string]json.RawMessage, k string) time.Time {
		v, err := model.ParseTime(str(o, k))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	into := func(o map[string]json.RawMessage, k string, v any) {
		if err := json.Unmarshal(o[k], v); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
	id := func(o map[string]json.RawMessage) int64 {
		ep, err := d.GetEndpointByKey(ctx, str(o, "key"))
		if err != nil || ep == nil {
			t.Fatalf("endpoint %s: %v", str(o, "key"), err)
		}
		return ep.ID
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range ops {
		switch op := str(o, "op"); op {
		case "startSyncRun":
			r, err := d.StartSyncRun(ctx, str(o, "commit"), str(o, "configHash"), tm(o, "now"))
			check(err)
			runs = append(runs, r)
		case "finishSyncRun":
			check(d.FinishSyncRun(ctx, runs[num(o, "run")], db.SyncRunResult{
				Status: str(o, "status"), RootsOK: num(o, "rootsOk"), RootsFailed: num(o, "rootsFailed"), Error: str(o, "error"),
			}, tm(o, "now")))
		case "recordRoots":
			var roots []model.RootSummary
			into(o, "roots", &roots)
			check(d.RecordRoots(ctx, runs[num(o, "run")], roots))
		case "recordRenderErrors":
			var errs []model.RenderError
			into(o, "errors", &errs)
			check(d.RecordRenderErrors(ctx, runs[num(o, "run")], errs))
		case "setState":
			if string(o["value"]) == "null" {
				check(d.DeleteState(ctx, str(o, "key")))
			} else {
				check(d.SetState(ctx, str(o, "key"), str(o, "value")))
			}
		case "upsertEndpoints":
			var recs []model.EndpointRecord
			into(o, "recs", &recs)
			_, err := d.UpsertEndpoints(ctx, recs, tm(o, "now"))
			check(err)
		case "markRemoved":
			var seen, failed []string
			into(o, "seen", &seen)
			into(o, "failed", &failed)
			_, err := d.MarkRemoved(ctx, seen, failed, tm(o, "now"))
			check(err)
		case "noteStale":
			var seen, roots []string
			into(o, "seen", &seen)
			into(o, "roots", &roots)
			_, err := d.NoteStale(ctx, seen, roots, str(o, "note"))
			check(err)
		case "saveScanSuccess":
			var comps []model.Component
			var digests map[string]string
			into(o, "components", &comps)
			into(o, "digests", &digests)
			_, err := d.SaveScanSuccess(ctx, id(o), db.ScanSuccess{
				Model: str(o, "model"), ContextHash: str(o, "contextHash"), Digests: digests,
				Output:    model.ScanOutput{Summary: str(o, "summary"), Components: comps},
				StartedAt: tm(o, "startedAt"), FinishedAt: tm(o, "finishedAt"),
			}, time.Duration(num(o, "rescanAfterMs"))*time.Millisecond)
			check(err)
		case "saveScanFailure":
			check(d.SaveScanFailure(ctx, id(o), db.ScanFailure{
				Model: str(o, "model"), Error: str(o, "error"), StartedAt: tm(o, "startedAt"), FinishedAt: tm(o, "finishedAt"),
			}))
		case "markNeedsRescan":
			check(d.MarkNeedsRescan(ctx, id(o)))
		case "putImage":
			check(d.PutImage(ctx, str(o, "ref"), str(o, "digest"), tm(o, "now")))
		case "putSbom":
			check(d.PutSbom(ctx, str(o, "digest"), db.Sbom{SyftVersion: str(o, "syftVersion"), ImageConfig: o["imageConfig"], Packages: o["packages"]}, tm(o, "now")))
		default:
			t.Fatalf("unknown op %s", op)
		}
	}
}

func TestSchemaCompatibility(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tsFile, goFile := h.path("empty-ts.db"), h.path("empty-go.db")
	h.ts("empty", tsFile)
	gd, err := db.Open(ctx, goFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = gd.Close()

	schemas := map[string][]schemaRow{}
	versions := map[string]int{}
	for name, file := range map[string]string{"ts": tsFile, "go": goFile} {
		d, err := db.OpenReadOnly(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		if schemas[name], err = readSchema(ctx, d); err != nil {
			t.Fatal(err)
		}
		if versions[name], err = d.UserVersion(ctx); err != nil {
			t.Fatal(err)
		}
		_ = d.Close()
	}
	if versions["ts"] != versions["go"] || versions["go"] != db.SchemaVersion {
		t.Errorf("user_version: TS %d, Go %d", versions["ts"], versions["go"])
	}
	if !reflect.DeepEqual(schemas["ts"], schemas["go"]) {
		a, _ := json.MarshalIndent(schemas["ts"], "", " ")
		b, _ := json.MarshalIndent(schemas["go"], "", " ")
		t.Errorf("sqlite_master differs:\nTS %s\nGo %s", a, b)
	}
	t.Logf("schema: %d sqlite_master entries identical, user_version %d", len(schemas["go"]), versions["go"])

	// Go opens (and would migrate) the TypeScript database; TypeScript reads the Go one.
	d, err := db.Open(ctx, tsFile)
	if err != nil {
		t.Fatalf("Go cannot open the TS database: %v", err)
	}
	if v, _ := d.UserVersion(ctx); v != db.SchemaVersion {
		t.Errorf("TS database at version %d after Go opened it", v)
	}
	_ = d.Close()
	queries := h.write("queries-empty.json", []byte(`[{}]`))
	compareDumps(t, "go-created empty DB", h.ts("dump", goFile, queries, dumpNow), goDump(t, goFile, []map[string]string{{}}))
}

func TestDifferential(t *testing.T) {
	h := newHarness(t)
	ops := h.ts("fixture")
	opsFile := h.write("ops.json", ops)
	tsFile, goFile := h.path("fixture-ts.db"), h.path("fixture-go.db")
	for _, f := range []string{tsFile, goFile} {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			_ = os.Remove(f + suffix)
		}
	}
	h.ts("apply", opsFile, tsFile)
	applyOps(t, goFile, ops)

	// Writes: the same operations store the same rows.
	tsRows, goRows := tableRows(t, tsFile), tableRows(t, goFile)
	df := &differ{}
	nrows, rawSame, rawTotal := 0, 0, 0
	for table, rows := range tsRows {
		nrows += len(rows)
		for i, r := range rows {
			if i < len(goRows[table]) {
				for k, v := range r {
					if strings.HasSuffix(k, " (raw)") {
						rawTotal++
						if goRows[table][i][k] == v {
							rawSame++
						}
						delete(r, k)
						delete(goRows[table][i], k)
					}
				}
			}
		}
		df.compare("table "+table, map[string]any{"rows": toAny(rows)}, map[string]any{"rows": toAny(goRows[table])})
	}
	for _, d := range df.diffs {
		t.Error(d)
	}
	t.Logf("writes: %d tables, %d rows compared, %d mismatches; JSON columns byte-identical %d/%d", len(tsRows), nrows, len(df.diffs), rawSame, rawTotal)

	// Reads: TS and Go read each database identically.
	for name, file := range map[string]string{"ts-written fixture": tsFile, "go-written fixture": goFile} {
		queries := queriesFor(t, file)
		qf := h.write("queries-"+filepath.Base(file)+".json", mustJSON(t, queries))
		tsOut := h.ts("dump", file, qf, dumpNow)
		h.write("dump-ts-"+filepath.Base(file)+".json", tsOut)
		compareDumps(t, name, tsOut, goDump(t, file, queries))
	}
}

func TestDifferentialExistingDB(t *testing.T) {
	h := newHarness(t)
	file := os.Getenv("DIFFTEST_DB")
	if file == "" {
		t.Skip("set DIFFTEST_DB to compare the reads of an existing database")
	}
	queries := queriesFor(t, file)
	qf := h.write("queries-existing.json", mustJSON(t, queries))
	compareDumps(t, filepath.Base(file), h.ts("dump", file, qf, dumpNow), goDump(t, file, queries))
	reencodeStoredJSON(t, file)
}

// reencodeStoredJSON reads every endpoint into the Go model and encodes its JSON columns again:
// the bytes must equal what the TypeScript worker stored, so the Go model loses nothing and
// orders fields as the TypeScript code builds them.
func reencodeStoredJSON(t *testing.T, file string) {
	t.Helper()
	ctx := context.Background()
	d, err := db.OpenReadOnly(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	rows, err := d.SQL().QueryContext(ctx, "SELECT key, detail_json, backend_json, notes_json, root_chain_json FROM endpoints ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n, same, semantic := 0, 0, 0
	for rows.Next() {
		var key string
		cols := make([]string, 4)
		if err := rows.Scan(&key, &cols[0], &cols[1], &cols[2], &cols[3]); err != nil {
			t.Fatal(err)
		}
		targets := []any{&model.EndpointDetail{}, &model.Backend{}, &[]string{}, &[]string{}}
		for i, raw := range cols {
			n++
			if err := json.Unmarshal([]byte(raw), targets[i]); err != nil {
				t.Fatalf("%s: %v", key, err)
			}
			again, err := model.MarshalJSON(targets[i])
			if err != nil {
				t.Fatal(err)
			}
			if string(again) == raw {
				same++
				continue
			}
			var a, b any
			_ = json.Unmarshal([]byte(raw), &a)
			_ = json.Unmarshal(again, &b)
			if reflect.DeepEqual(a, b) {
				semantic++
				continue
			}
			t.Errorf("%s column %d re-encodes differently:\nTS %s\nGo %s", key, i, raw, again)
		}
	}
	t.Logf("stored JSON: %d columns re-encoded, %d byte-identical, %d equal up to key order", n, same, semantic)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func toAny(rows []map[string]any) []any {
	out := make([]any, len(rows))
	for i, r := range rows {
		out[i] = r
	}
	return out
}
