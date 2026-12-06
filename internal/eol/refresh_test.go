package eol

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// fakeAPI serves the fixture catalogue at /api/v1/products/full, or fails while failing is set.
func fakeAPI(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Bool) {
	t.Helper()
	body, err := os.ReadFile("testdata/products-full.json")
	ok(t, err)
	var calls atomic.Int32
	var failing atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/products/full" || r.Header.Get("User-Agent") != userAgent {
			http.NotFound(w, r)
			return
		}
		if failing.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &failing
}

func state(t *testing.T, d *db.DB, key string) string {
	t.Helper()
	v, err := d.GetState(context.Background(), key)
	ok(t, err)
	if v == nil {
		return ""
	}
	return *v
}

func TestRefresh(t *testing.T) {
	ctx := context.Background()
	d, _ := dbtest.Open(t)
	srv, calls, failing := fakeAPI(t)
	clock := now
	deps := Deps{API: srv.URL + "/api/v1", RefreshEvery: 24 * time.Hour, HTTP: srv.Client(), Now: func() time.Time { return clock }, Log: slog.New(slog.DiscardHandler)}

	done, err := Refresh(ctx, d, deps)
	ok(t, err)
	if !done || calls.Load() != 1 {
		t.Fatalf("first refresh: %v, %d calls", done, calls.Load())
	}
	cat, err := LoadCatalog(ctx, d)
	ok(t, err)
	if r := Cycle(cat.Product("rhel"), "8.10"); cat.Size < 50 || r == nil || r.EOLFrom != "2029-05-31" || !r.IsMaintained {
		t.Fatalf("stored catalogue: %d products, rhel 8 %+v", cat.Size, r)
	}
	if state(t, d, db.StateEOLFetchedAt) != model.FormatTime(now) || state(t, d, db.StateEOLGeneratedAt) == "" {
		t.Error("fetch state not recorded")
	}

	// Not due yet: no request.
	clock = now.Add(23 * time.Hour)
	done, err = Refresh(ctx, d, deps)
	ok(t, err)
	if done || calls.Load() != 1 {
		t.Fatalf("refresh before due: %v, %d calls", done, calls.Load())
	}

	// Due, but the API fails: the cache stays, the error is recorded, retried after RetryAfter.
	clock = now.Add(25 * time.Hour)
	failing.Store(true)
	done, err = Refresh(ctx, d, deps)
	ok(t, err)
	if done || !strings.Contains(state(t, d, db.StateEOLLastError), "HTTP 502") {
		t.Fatalf("failed refresh: %v, last error %q", done, state(t, d, db.StateEOLLastError))
	}
	if cat, _ := LoadCatalog(ctx, d); cat.Size < 50 {
		t.Fatal("a failed refresh dropped the cache")
	}
	clock = clock.Add(RetryAfter / 2)
	if done, _ := Refresh(ctx, d, deps); done || calls.Load() != 2 {
		t.Fatalf("retried before RetryAfter: %d calls", calls.Load())
	}
	clock = clock.Add(RetryAfter)
	failing.Store(false)
	done, err = Refresh(ctx, d, deps)
	ok(t, err)
	if !done || state(t, d, db.StateEOLLastError) != "" || state(t, d, db.StateEOLNextFetch) != "" {
		t.Fatalf("recovery: %v, error %q", done, state(t, d, db.StateEOLLastError))
	}
}

// seed builds the dbtest inventory (every scan's container "app" is image sha256:abc) and makes
// that image RHEL 8 with RHEL's openssl and tomcat from upstream.
func seed(t *testing.T) *db.DB {
	t.Helper()
	ctx := context.Background()
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	cat, err := fixture()
	ok(t, err)
	ok(t, d.ReplaceEOLCatalog(ctx, cat.Products, db.EOLCatalogMeta{Source: "test", GeneratedAt: cat.GeneratedAt, FetchedAt: now}))
	pkgs, _ := json.Marshal([]sbomPackage{{Name: "redhat-release", Version: "8.10-0.3.el8", Type: "rpm"}, {Name: "openssl", Version: "1:1.1.1k-14.el8_6", Type: "rpm"}})
	ok(t, d.PutSbom(ctx, "sha256:abc", db.Sbom{SyftVersion: "1.57.2", ImageConfig: json.RawMessage(`{}`), Packages: pkgs}, now))
	ok(t, d.PutOSFacts(ctx, "sha256:abc", *rhel8.Facts, now))
	return d
}

func TestRecompute(t *testing.T) {
	ctx := context.Background()
	d := seed(t)
	changed, err := Recompute(ctx, d, now)
	ok(t, err)
	if !changed {
		t.Fatal("first recompute did nothing")
	}
	if changed, _ := Recompute(ctx, d, now.Add(time.Hour)); changed {
		t.Error("recomputed with unchanged inputs")
	}
	if changed, _ := Recompute(ctx, d, now.Add(24*time.Hour)); !changed {
		t.Error("did not recompute on a new day")
	}
	ok(t, d.PutOSFacts(ctx, "sha256:abc", *centos7.Facts, now.Add(25*time.Hour)))
	if changed, _ := Recompute(ctx, d, now.Add(25*time.Hour)); !changed {
		t.Error("did not recompute after new OS facts")
	}
}

func TestReport(t *testing.T) {
	ctx := context.Background()
	d := seed(t)
	_, err := Recompute(ctx, d, now)
	ok(t, err)
	rep, err := BuildReport(ctx, d, Query{})
	ok(t, err)
	// 4 scanned endpoints: an OS row each, plus tomcat x3, openjdk and nginx.
	if rep.Total != 9 || len(rep.Items) != 9 || rep.Catalog.Products < 50 || rep.ComputedAt == nil || rep.Catalog.Source == nil {
		t.Fatalf("report: total %d, catalog %+v", rep.Total, rep.Catalog)
	}
	if rep.Items[0].Status != StatusEOL {
		t.Errorf("items not ordered eol first: %+v", rep.Items[0])
	}
	byName := map[string]model.EOLEvaluation{}
	for _, e := range rep.Items {
		if e.Endpoint.Key == dbtest.KeyConfirmed || e.Name == "nginx" {
			byName[e.Name] = e
		}
	}
	if e := byName["tomcat"]; e.Status != StatusApproaching || e.Basis != BasisUpstream || deref2(e.Cycle) != "9.0" {
		t.Errorf("tomcat 9.0.85: %+v", e)
	}
	// nginx 1.25.3 is not the image's nginx.org rpm (1.29.1), so it came from elsewhere.
	if e := byName["nginx"]; e.Status != StatusEOL || e.Basis != BasisUpstream || deref2(e.Cycle) != "1.25" || !strings.Contains(e.Reason, "different version") {
		t.Errorf("nginx: %+v", e)
	}
	if e := byName["Red Hat Enterprise Linux"]; e.Kind != KindOS || e.Status != StatusSupported || e.Endpoint.Address != "https://a.example.org" {
		t.Errorf("os: %+v", e)
	}
	if rep.Counts[StatusEOL] == 0 || len(rep.Groups) == 0 {
		t.Errorf("counts %v groups %v", rep.Counts, rep.Groups)
	}

}

func TestReportFilters(t *testing.T) {
	ctx := context.Background()
	d := seed(t)
	_, err := Recompute(ctx, d, now)
	ok(t, err)
	only, err := BuildReport(ctx, d, Query{Status: "eol, approaching", Kind: "component", Limit: 1})
	ok(t, err)
	if only.Total < 2 || len(only.Items) != 1 || !only.Truncated {
		t.Errorf("filtered: total %d items %d truncated %v", only.Total, len(only.Items), only.Truncated)
	}
	for _, e := range only.Items {
		if e.Kind != KindComponent || (e.Status != StatusEOL && e.Status != StatusApproaching) {
			t.Errorf("filter let through %+v", e)
		}
	}
	ep, err := BuildReport(ctx, d, Query{Endpoint: dbtest.KeyNginx, Name: "NGINX"})
	ok(t, err)
	if ep.Total != 1 || ep.Items[0].Name != "nginx" {
		t.Errorf("endpoint+name filter: %+v", ep.Items)
	}
}
