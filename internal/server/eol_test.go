package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/eol"
)

func TestEOLAPI(t *testing.T) {
	d, file := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.EOLCatalog(t, d)
	if _, err := eol.Recompute(context.Background(), d, dbtest.T0); err != nil {
		t.Fatal(err)
	}
	reader := db.NewReader(file)
	t.Cleanup(func() { _ = reader.Close() })
	f := &fixture{t: t, file: file, reader: reader,
		srv: New(Options{DB: reader, Logger: quiet(), Now: func() time.Time { return dbtest.T0 }})}

	res, body := f.get("/api/eol?status=eol&kind=component")
	if res.Code != http.StatusOK {
		t.Fatalf("status %d: %s", res.Code, body)
	}
	rep := decode[eol.Report](t, body)
	if rep.Total != 1 || rep.Items[0].Name != "nginx" || rep.Items[0].Endpoint.Key != dbtest.KeyNginx || rep.Catalog.Products != 2 {
		t.Errorf("report: %s", body)
	}
	if res, _ := f.get("/api/eol?limit=0"); res.Code != http.StatusBadRequest {
		t.Errorf("limit=0: %d", res.Code)
	}
	if res := f.do(http.MethodPost, "/api/eol"); res.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", res.Code)
	}
	if res, _ := newFixture(t, false).get("/api/eol"); res.Code != http.StatusServiceUnavailable {
		t.Errorf("before the first sync: %d", res.Code)
	}
}
