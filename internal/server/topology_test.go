package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/topology"
)

func topologyFixture(t *testing.T) *fixture {
	t.Helper()
	d, file := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.Topology(t, d)
	f := &fixture{t: t, file: file, reader: db.NewReader(file)}
	t.Cleanup(func() { _ = f.reader.Close() })
	f.srv = New(Options{DB: f.reader, Logger: quiet(), Now: func() time.Time { return dbtest.T0 }})
	return f
}

func TestTopologyAPI(t *testing.T) {
	f := topologyFixture(t)

	res, body := f.get("/api/topology/status")
	eq(t, "status code", res.Code, 200)
	st := decode[model.TopologyStatus](t, body)
	eq(t, "commit", *st.Commit, dbtest.TopologyCommit)
	eq(t, "counts", st.Counts, model.TopologyCounts{Facilities: 1, Sites: 1, ResourceGroups: 1, Resources: 2, Services: 2, Downtimes: 2, VOs: 1, Projects: 1})

	res, body = f.get("/api/topology/search?q=ce.example&limit=5")
	eq(t, "search code", res.Code, 200)
	sr := decode[topology.SearchResult](t, body)
	eq(t, "search resources", sr.Resources.Total, 1)
	eq(t, "search source", *sr.Source.Commit, dbtest.TopologyCommit)

	res, body = f.get("/api/topology/resource?name=a.example.org")
	eq(t, "resource code", res.Code, 200)
	rd := decode[topology.ResourceDetail](t, body)
	eq(t, "resource", rd.Resource.Name, "TOPO-WEB")
	eq(t, "inventory endpoints", len(rd.InventoryEndpoints), 1)
	eq(t, "endpoint", rd.InventoryEndpoints[0].EndpointKey, dbtest.KeyConfirmed)
	eq(t, "ports", rd.InventoryEndpoints[0].Ports, []int{443})

	res, body = f.get("/api/topology/resource?name=missing")
	eq(t, "missing code", res.Code, 404)
	if !strings.Contains(body, "no such topology resource") {
		t.Errorf("missing body %s", body)
	}
	res, _ = f.get("/api/topology/resource")
	eq(t, "no name code", res.Code, 400)

	res, body = f.get("/api/topology/services?type=CE&vo=osg&active=true")
	eq(t, "services code", res.Code, 200)
	sv := decode[topology.ServicesResult](t, body)
	eq(t, "services", sv.Total, 1)
	eq(t, "service port", *sv.Services[0].Port, 9619)
	res, _ = f.get("/api/topology/services?active=maybe")
	eq(t, "bad bool code", res.Code, 400)
	res, _ = f.get("/api/topology/services?limit=0")
	eq(t, "bad limit code", res.Code, 400)

	res, body = f.get("/api/topology/downtimes")
	eq(t, "downtimes code", res.Code, 200)
	dt := decode[topology.DowntimesResult](t, body)
	eq(t, "upcoming", []any{dt.When, dt.Total, dt.Downtimes[0].ID, dt.Downtimes[0].Timeframe}, []any{"upcoming", 1, "1", "current"})
	res, body = f.get("/api/topology/downtimes?when=all&resource=TOPO-CE")
	eq(t, "all code", res.Code, 200)
	eq(t, "all", decode[topology.DowntimesResult](t, body).Total, 2)
	res, _ = f.get("/api/topology/downtimes?when=soon")
	eq(t, "bad when code", res.Code, 400)

	res, body = f.get("/api/topology/links")
	eq(t, "links code", res.Code, 200)
	lr := decode[topology.LinksResult](t, body)
	eq(t, "links", len(lr.Links), 1)
	eq(t, "unmatched", len(lr.Unmatched), 4)
	_, body = f.get("/api/topology/links?endpoint=" + dbtest.KeyNginx)
	lr = decode[topology.LinksResult](t, body)
	eq(t, "filtered", []int{len(lr.Links), len(lr.Unmatched)}, []int{0, 1})

	res = f.do(http.MethodPost, "/api/topology/status")
	eq(t, "post code", res.Code, 405)
}

func TestTopologyAPINoData(t *testing.T) {
	f := newFixture(t, false)
	res, _ := f.get("/api/topology/status")
	eq(t, "status before the worker", res.Code, 503)
}
