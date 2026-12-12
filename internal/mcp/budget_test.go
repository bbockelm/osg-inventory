package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/eol"
	"github.com/djw8605/osg-inventory/internal/model"
)

// largeEndpoints is how many endpoints (and checks, observations, Topology resources, ...) the
// large fixture has: enough that every list is over the budget at the largest limit.
const largeEndpoints = 300

// listSpec reads one list of a tool's result: its rows and how many matched.
type listSpec struct {
	name  string
	rows  func(t *testing.T, b map[string]any) []any
	total func(t *testing.T, b map[string]any) int
}

func rowsAt(path ...any) func(*testing.T, map[string]any) []any {
	return func(t *testing.T, b map[string]any) []any {
		t.Helper()
		v := get(t, b, path...)
		if v == nil {
			return nil
		}
		return v.([]any)
	}
}

func totalAt(path ...any) func(*testing.T, map[string]any) int {
	return func(t *testing.T, b map[string]any) int {
		t.Helper()
		return int(get(t, b, path...).(float64))
	}
}

func simpleList(name string, rows, total []any) listSpec {
	return listSpec{name: name, rows: rowsAt(rows...), total: totalAt(total...)}
}

// pagedTool is a list tool call and the lists of its result.
type pagedTool struct {
	tool  string
	args  map[string]any
	lists []listSpec
}

// versionedRows flattens software_versions' version groups.
func versionedRows(t *testing.T, b map[string]any) []any {
	t.Helper()
	var out []any
	for _, g := range get(t, b, "versions").([]any) {
		for _, e := range get(t, g, "endpoints").([]any) {
			row := maps.Clone(e.(map[string]any))
			row["version"] = get(t, g, "version")
			out = append(out, row)
		}
	}
	return out
}

var pagedTools = []pagedTool{
	{"search_inventory", nil, []listSpec{simpleList("endpoints", []any{"endpoints", "rows"}, []any{"endpoints", "total"})}},
	{"search_inventory", map[string]any{"query": "tomcat>=9"}, []listSpec{
		simpleList("confirmed", []any{"confirmed", "rows"}, []any{"confirmed", "total"}),
		simpleList("versionUnknown", []any{"versionUnknown", "rows"}, []any{"versionUnknown", "total"}),
		simpleList("notChecked", []any{"notChecked", "rows"}, []any{"notChecked", "total"}),
	}},
	{"software_versions", map[string]any{"name": "tomcat"}, []listSpec{
		{name: "versions", rows: versionedRows, total: totalAt("counts", "versioned")},
		simpleList("versionUnknown", []any{"versionUnknown"}, []any{"counts", "versionUnknown"}),
		simpleList("notChecked", []any{"notChecked"}, []any{"counts", "notChecked"}),
	}},
	{"inventory_status", nil, []listSpec{
		simpleList("roots.failed", []any{"roots", "failed"}, []any{"roots", "failedTotal"}),
		simpleList("renderErrors", []any{"renderErrors"}, []any{"renderErrorsTotal"}),
		simpleList("failedScans", []any{"failedScans"}, []any{"failedScansTotal"}),
	}},
	{"recent_changes", nil, []listSpec{simpleList("changes", []any{"changes"}, []any{"total"})}},
	{"exposure_checks", nil, []listSpec{simpleList("checks", []any{"checks"}, []any{"matched"})}},
	{"exposure_checks", map[string]any{"detail": true}, []listSpec{simpleList("checks", []any{"checks"}, []any{"matched"})}},
	{"eol_report", nil, []listSpec{simpleList("items", []any{"items"}, []any{"total"})}},
	{"service_versions", map[string]any{"query": "bulk"}, []listSpec{
		simpleList("observations", []any{"observations", "rows"}, []any{"observations", "total"}),
		simpleList("census groups", []any{"census", "groups"}, []any{"census", "groupsTotal"}),
	}},
	{"topology_search", nil, []listSpec{
		simpleList("resources", []any{"resources", "rows"}, []any{"resources", "total"}),
		simpleList("resourceGroups", []any{"resourceGroups", "rows"}, []any{"resourceGroups", "total"}),
		simpleList("sites", []any{"sites", "rows"}, []any{"sites", "total"}),
		simpleList("facilities", []any{"facilities", "rows"}, []any{"facilities", "total"}),
		simpleList("vos", []any{"vos", "rows"}, []any{"vos", "total"}),
		simpleList("projects", []any{"projects", "rows"}, []any{"projects", "total"}),
	}},
	{"topology_services", nil, []listSpec{simpleList("services", []any{"services"}, []any{"total"})}},
	{"topology_downtimes", map[string]any{"when": "all"}, []listSpec{simpleList("downtimes", []any{"downtimes"}, []any{"total"})}},
	{"topology_links", nil, []listSpec{
		simpleList("links", []any{"links"}, []any{"linksTotal"}),
		simpleList("unmatched", []any{"unmatched"}, []any{"unmatchedTotal"}),
	}},
}

// largeDB is the large fixture, with end-of-life evaluations.
func largeDB(t *testing.T) *db.DB {
	t.Helper()
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.Large(t, d, largeEndpoints)
	dbtest.EOLCatalog(t, d)
	if _, err := eol.Recompute(context.Background(), d, dbtest.T0); err != nil {
		t.Fatal(err)
	}
	return d
}

func withArgs(base map[string]any, extra map[string]any) map[string]any {
	out := maps.Clone(base)
	if out == nil {
		out = map[string]any{}
	}
	maps.Copy(out, extra)
	return out
}

// walk pages through a tool's result from offset 0 at the largest limit and returns each
// list's rows as JSON, in order, checking every page against the budget.
func walk(t *testing.T, c *client, pt pagedTool, budget int) map[string][]string {
	t.Helper()
	got := map[string][]string{}
	extra := map[string]any{"limit": MaxListLimit}
	for offset, pages := 0, 0; ; pages++ {
		if pages > 2*largeEndpoints {
			t.Fatalf("%s: no end in sight at offset %d", pt.tool, offset)
		}
		r := c.call(pt.tool, withArgs(pt.args, extra))
		if r.isError {
			t.Fatalf("%s offset %d: %s", pt.tool, offset, r.text)
		}
		if len(r.text) > budget {
			t.Errorf("%s offset %d: %d characters, over the budget of %d", pt.tool, offset, len(r.text), budget)
		}
		most := 0
		for _, l := range pt.lists {
			rows := l.rows(t, r.body)
			most = max(most, len(rows))
			for _, row := range rows {
				b, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				got[l.name] = append(got[l.name], string(b))
			}
		}
		if r.body["truncated"] != true {
			if r.body["nextOffset"] != nil {
				t.Errorf("%s offset %d: nextOffset %v on the last page", pt.tool, offset, r.body["nextOffset"])
			}
			break
		}
		next := int(r.body["nextOffset"].(float64))
		if next != offset+most || most == 0 {
			t.Fatalf("%s offset %d: nextOffset %d after %d rows", pt.tool, offset, next, most)
		}
		if note, _ := r.body["note"].(string); !strings.Contains(note, fmt.Sprintf("offset=%d", next)) {
			t.Errorf("%s offset %d: note %q does not give offset=%d", pt.tool, offset, note, next)
		}
		offset = next
		extra["offset"] = offset
		if u, ok := r.body["until"]; ok {
			extra["until"] = u // recent_changes: pages share one bound
		}
	}
	return got
}

// TestLargeResults runs the checks that need the large fixture on one copy of it.
func TestLargeResults(t *testing.T) {
	d := largeDB(t)
	t.Run("budget", func(t *testing.T) { testKeepToTheBudget(t, d) })
	t.Run("order", func(t *testing.T) { testPagesAreOrdered(t, d) })
	t.Run("default limits", func(t *testing.T) { testDefaultLimitsFit(t, d) })
}

// testKeepToTheBudget checks that every list tool at the largest limit returns at most the
// budget, says where the next page starts, and that walking the pages returns every row once,
// in the order an unbudgeted walk does.
func testKeepToTheBudget(t *testing.T, d *db.DB) {
	c := connect(t, fixed(d))
	unbounded := connectBudget(t, fixed(d), 1<<30)
	for _, pt := range pagedTools {
		name := pt.tool
		if pt.args != nil {
			b, _ := json.Marshal(pt.args)
			name += string(b)
		}
		t.Run(name, func(t *testing.T) {
			// The whole of the first page, uncut, is over the budget.
			full := unbounded.call(pt.tool, withArgs(pt.args, map[string]any{"limit": MaxListLimit}))
			if full.isError || len(full.text) <= ResultBudget {
				t.Fatalf("the fixture is too small for %s: %d characters", name, len(full.text))
			}

			first := c.call(pt.tool, withArgs(pt.args, map[string]any{"limit": MaxListLimit}))
			if first.isError {
				t.Fatal(first.text)
			}
			if len(first.text) > ResultBudget || first.body["truncated"] != true {
				t.Errorf("first page: %d characters, truncated %v", len(first.text), first.body["truncated"])
			}
			note, _ := first.body["note"].(string)
			if !strings.Contains(note, "result budget") || !strings.Contains(note, fmt.Sprintf("offset=%v", first.body["nextOffset"])) {
				t.Errorf("first page note: %q", note)
			}

			got := walk(t, c, pt, ResultBudget)
			want := walk(t, unbounded, pt, 1<<30)
			for _, l := range pt.lists {
				total := l.total(t, first.body)
				rows := got[l.name]
				if len(rows) != total {
					t.Errorf("%s: walked %d rows, %d match", l.name, len(rows), total)
				}
				seen := map[string]bool{}
				for _, r := range rows {
					if seen[r] {
						t.Errorf("%s: row twice: %s", l.name, r)
					}
					seen[r] = true
				}
				if !slices.Equal(rows, want[l.name]) {
					t.Errorf("%s: the budgeted pages differ from the unbudgeted ones", l.name)
				}
			}
		})
	}
}

// testPagesAreOrdered checks the orders the tools promise, which paging relies on.
func testPagesAreOrdered(t *testing.T, d *db.DB) {
	c := connectBudget(t, fixed(d), 1<<30)
	keys := func(rows []any, field string) []string {
		var out []string
		for _, r := range rows {
			out = append(out, r.(map[string]any)[field].(string))
		}
		return out
	}
	b := c.call("search_inventory", map[string]any{"limit": MaxListLimit}).body
	if k := keys(get(t, b, "endpoints", "rows").([]any), "key"); !slices.IsSorted(k) {
		t.Errorf("search_inventory rows are not by key: %v", k)
	}
	b = c.call("topology_links", map[string]any{"limit": MaxListLimit}).body
	if k := keys(get(t, b, "links").([]any), "endpointKey"); !slices.IsSorted(k) {
		t.Errorf("links are not by endpoint key: %v", k)
	}
	b = c.call("topology_search", map[string]any{"limit": MaxListLimit}).body
	var groups []string
	for _, g := range get(t, b, "resourceGroups", "rows").([]any) {
		m := g.(map[string]any)
		groups = append(groups, fmt.Sprint(m["name"], "/", m["facility"], "/", m["site"]))
	}
	if !slices.IsSorted(groups) {
		t.Errorf("resource groups are not by name, facility and site: %v", groups)
	}
	b = c.call("inventory_status", map[string]any{"limit": MaxListLimit}).body
	var scans []string
	for _, s := range get(t, b, "failedScans").([]any) {
		m := s.(map[string]any)
		scans = append(scans, m["at"].(string)+" "+m["key"].(string))
	}
	if !slices.IsSortedFunc(scans, func(a, b string) int {
		if c := strings.Compare(b[:24], a[:24]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	}) {
		t.Errorf("failed scans are not newest first, then by key: %v", scans)
	}
}

// testDefaultLimitsFit checks every list tool called with no arguments but the ones it needs.
func testDefaultLimitsFit(t *testing.T, d *db.DB) {
	c := connect(t, fixed(d))
	for _, pt := range pagedTools {
		r := c.call(pt.tool, pt.args)
		if r.isError || len(r.text) > ResultBudget {
			t.Errorf("%s %v: error %v, %d characters", pt.tool, pt.args, r.isError, len(r.text))
		}
	}
}

func TestOversizedRow(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	huge := "nginx/1.25.3 " + strings.Repeat("x", 2*ResultBudget)
	for i, key := range []string{dbtest.KeyConfirmed, dbtest.KeyNoVersion, dbtest.KeyUnverified} {
		server := "nginx/1.25.3"
		if i == 1 {
			server = huge
		}
		saveCheck(t, d, key, model.LiveCheckResult{
			Host: "h.example.org", Port: 443 + i, Probe: model.ProbeHTTPS, Status: model.CheckOK,
			DNS:  model.LiveDNS{A: []string{}, AAAA: []string{}},
			TLS:  &model.LiveTLS{Version: "TLS 1.3", SANs: []string{}, ChainValid: true, HostnameMatch: true, NotAfter: "2030-01-01T00:00:00.000Z"},
			HTTP: &model.LiveHTTP{URL: "https://h.example.org/", Status: 200, Headers: map[string]string{"Server": server}},
		})
	}
	c := connect(t, fixed(d))
	var subjects []any
	for offset, page := 0, 0; page < 5; page++ {
		r := c.call("exposure_checks", map[string]any{"offset": offset})
		checks := r.body["checks"].([]any)
		if r.isError || len(checks) == 0 {
			t.Fatalf("offset %d: %s", offset, r.text)
		}
		for _, ch := range checks {
			subjects = append(subjects, ch.(map[string]any)["subject"])
		}
		note, _ := r.body["note"].(string)
		if offset == 1 {
			if len(checks) != 1 || len(r.text) <= ResultBudget || !strings.Contains(note, "alone is over the result budget") ||
				r.body["nextOffset"] != 2.0 {
				t.Errorf("the oversized row: %d checks, note %q, nextOffset %v", len(checks), note, r.body["nextOffset"])
			}
		} else if len(r.text) > ResultBudget {
			t.Errorf("offset %d: %d characters", offset, len(r.text))
		}
		if r.body["truncated"] != true {
			break
		}
		offset = int(r.body["nextOffset"].(float64))
	}
	eq(t, "subjects", subjects, []any{dbtest.KeyConfirmed, dbtest.KeyNoVersion, dbtest.KeyUnverified})
}

func TestPastTheEnd(t *testing.T) {
	c := setup(t)
	r := c.call("search_inventory", map[string]any{"offset": 10})
	if r.isError || len(get(t, r.body, "endpoints", "rows").([]any)) != 0 || r.body["truncated"] != nil ||
		!strings.Contains(r.body["note"].(string), "past the end") || get(t, r.body, "endpoints", "total") != 5.0 {
		t.Errorf("past the end: %s", r.text)
	}
	r = c.call("search_inventory", map[string]any{"offset": 3, "limit": 1})
	eq(t, "offset 3", []any{rowKeys(t, get(t, r.body, "endpoints", "rows")), r.body["offset"], r.body["nextOffset"]},
		[]any{rowKeys(t, get(t, c.call("search_inventory", nil).body, "endpoints", "rows"))[3:4], 3.0, 4.0})
}

func TestToolDescriptionsTellOfPaging(t *testing.T) {
	c := setup(t)
	res, err := c.session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, pt := range pagedTools {
		listed[pt.tool] = true
	}
	for _, tool := range res.Tools {
		if !listed[tool.Name] {
			continue
		}
		b, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		props := jsonOf(t, string(b)).(map[string]any)["properties"].(map[string]any)
		if _, ok := props["offset"]; !ok {
			t.Errorf("%s has no offset", tool.Name)
		}
		if limit, ok := props["limit"].(map[string]any); !ok || limit["maximum"] != float64(MaxListLimit) {
			t.Errorf("%s limit %v", tool.Name, props["limit"])
		}
		if !strings.Contains(tool.Description, "Narrow the filters rather than raising limit") {
			t.Errorf("%s description does not tell of paging", tool.Name)
		}
		delete(listed, tool.Name)
	}
	if len(listed) > 0 {
		t.Errorf("tools not listed: %v", listed)
	}
}
