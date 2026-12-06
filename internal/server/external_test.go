package server

import (
	"context"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

func TestExternalAPI(t *testing.T) {
	f := newFixture(t, true)
	d, err := db.Open(context.Background(), f.file)
	if err != nil {
		t.Fatal(err)
	}
	dbtest.External(t, d)
	_ = d.Close()

	_, body := f.get("/api/inventory?origin=external")
	inv := decode[model.InventoryResult](t, body)
	if len(inv.Rows) != 7 || inv.Header.External != 7 || inv.Header.Total != 12 {
		t.Fatalf("origin=external: %d rows, header %+v", len(inv.Rows), inv.Header)
	}
	for _, r := range inv.Rows {
		if r.Origin != model.OriginExternal || r.Cluster != "external" {
			t.Errorf("row %s origin %q cluster %q", r.Key, r.Origin, r.Cluster)
		}
	}
	_, body = f.get("/api/inventory?origin=gitops")
	if inv := decode[model.InventoryResult](t, body); len(inv.Rows) != 5 || inv.Rows[0].Origin != model.OriginGitOps {
		t.Errorf("origin=gitops: %v", keys(inv.Rows))
	}
	// The cluster filter reaches them too, and the raw JSON carries origin and the external detail.
	_, body = f.get("/api/inventory?cluster=external&q=ce1.example.org")
	if !strings.Contains(body, `"origin":"external"`) || !strings.Contains(body, `"observed":{"source":"ce"`) {
		t.Errorf("external row JSON: %s", body)
	}
	_, body = f.get("/api/changes?endpoint=" + dbtest.KeyExternalCE1)
	if !strings.Contains(body, `"kind":"added"`) || !strings.Contains(body, `"kind":"first_scan"`) {
		t.Errorf("changes of an external endpoint: %s", body)
	}
	_, body = f.get("/api/topology/links?endpoint=" + dbtest.KeyExternalCE)
	if !strings.Contains(body, `"resource":"TOPO-CE"`) {
		t.Errorf("topology link of an external endpoint: %s", body)
	}
	_, body = f.get("/api/status")
	if st := decode[model.StatusView](t, body); st.External == nil || st.External.Endpoints != 7 || st.External.TopologyCommit != dbtest.TopologyCommit {
		t.Errorf("status external = %+v", st.External)
	}
	_, body = f.get("/export?origin=external&format=json")
	if !strings.Contains(body, `"origin": "external"`) || strings.Contains(body, `"origin": "gitops"`) {
		t.Errorf("export: %.300s", body)
	}
}
