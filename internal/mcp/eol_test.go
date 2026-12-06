package mcp

import (
	"context"
	"testing"

	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/eol"
)

func TestEOLReport(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.EOLCatalog(t, d)
	if _, err := eol.Recompute(context.Background(), d, dbtest.T0); err != nil {
		t.Fatal(err)
	}
	c := connect(t, fixed(d))
	r := c.call("eol_report", map[string]any{"status": "eol,approaching", "kind": "component"})
	if r.isError {
		t.Fatalf("error: %s", r.text)
	}
	items, _ := r.body["items"].([]any)
	if r.body["total"] != 1.0 || len(items) != 1 {
		t.Fatalf("report: %s", r.text)
	}
	item := items[0].(map[string]any)
	if item["name"] != "nginx" || item["status"] != "eol" || item["basis"] != "upstream" || item["eolDate"] != "2024-05-29" {
		t.Errorf("item: %v", item)
	}
	all := c.call("eol_report", map[string]any{"limit": 2})
	if all.body["truncated"] != true || len(all.body["items"].([]any)) != 2 {
		t.Errorf("limit: %s", all.text)
	}
	counts := all.body["counts"].(map[string]any)
	if counts["supported"] != 1.0 || counts["eol"] != 1.0 {
		t.Errorf("counts: %v", counts)
	}
}
