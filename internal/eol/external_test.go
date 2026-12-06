package eol

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

func TestEvaluateExternal(t *testing.T) {
	c := catalog(t)
	alma := "AlmaLinux8"
	ep := &model.EndpointView{}
	ep.ID, ep.CurrentScanID, ep.Origin = 7, model.Ptr(int64(9)), model.OriginExternal
	ep.Detail.Observed = &model.ExternalObserved{Service: "htcondor-ce", OS: &alma}
	ep.Components = []model.Component{
		comp("htcondor-ce", "25.7.0", func(c *model.Component) { c.Container = "htcondor-ce" }),
		comp("htcondor", "25.15.16", func(c *model.Component) { c.Container = "htcondor-ce" }),
	}
	evs := c.EvaluateExternal(ep, now)
	if len(evs) != 3 {
		t.Fatalf("evaluations = %+v", evs)
	}
	os := evs[0]
	if os.Kind != KindOS || os.Name != "AlmaLinux8" || os.Container != "htcondor-ce" || os.EndpointID != 7 || os.ScanID != 9 ||
		os.Status != StatusSupported || os.Basis != BasisDistro || deref2(os.Product) != "almalinux" || deref2(os.Cycle) != "8" ||
		deref2(os.Distro) != "almalinux 8" || os.EOLDate == nil {
		t.Errorf("os = %+v", os)
	}
	for _, e := range evs[1:] {
		if e.Kind != KindComponent || e.Status != StatusUnknown || e.Basis != BasisNone || e.Product != nil ||
			!strings.HasPrefix(e.Reason, "Version the service advertises") {
			t.Errorf("%s = %+v", e.Name, e)
		}
	}
	// Without an observation there is nothing to evaluate; without a scan the OS still is.
	if evs := c.EvaluateExternal(&model.EndpointView{}, now); evs != nil {
		t.Errorf("unobserved = %+v", evs)
	}
	ep.CurrentScanID, ep.Components = nil, nil
	if evs := c.EvaluateExternal(ep, now); len(evs) != 1 || evs[0].ScanID != 0 {
		t.Errorf("unscanned = %+v", evs)
	}
}

func TestRecomputeExternalAndEvents(t *testing.T) {
	ctx := context.Background()
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.External(t, d)
	cat, err := fixture()
	ok(t, err)
	ok(t, d.ReplaceEOLCatalog(ctx, cat.Products, db.EOLCatalogMeta{Source: "test", GeneratedAt: cat.GeneratedAt, FetchedAt: now}))
	if _, err := Recompute(ctx, d, now); err != nil {
		t.Fatal(err)
	}
	osEvals, err := d.ListEOLEvaluations(ctx, db.EOLFilter{Kind: []string{KindOS}, Endpoint: dbtest.KeyExternalCE1})
	ok(t, err)
	if len(osEvals) != 1 || osEvals[0].Status != StatusSupported || osEvals[0].Name != "AlmaLinux9" || osEvals[0].Endpoint.Cluster != "external" {
		t.Errorf("ce1 OS = %+v", osEvals)
	}
	first, err := d.ListChanges(ctx, db.ChangeQuery{Kinds: []string{model.EventEOLChanged}, Limit: 100})
	ok(t, err)
	if len(first.Changes) != 0 {
		t.Errorf("the first evaluation recorded %d events", len(first.Changes))
	}

	// AlmaLinux 9 reaches its end of life: one event per host reporting it.
	products := slices.Clone(cat.Products)
	for i := range products {
		if products[i].Name == "almalinux" {
			products[i].Releases = slices.Clone(products[i].Releases)
			for j := range products[i].Releases {
				if products[i].Releases[j].Name == "9" {
					products[i].Releases[j].EOLFrom = "2026-06-01"
				}
			}
		}
	}
	later := now.Add(time.Hour)
	ok(t, d.ReplaceEOLCatalog(ctx, products, db.EOLCatalogMeta{Source: "test", GeneratedAt: cat.GeneratedAt, FetchedAt: later}))
	if changed, err := Recompute(ctx, d, later); err != nil || !changed {
		t.Fatalf("recompute: %v, %v", changed, err)
	}
	res, err := d.ListChanges(ctx, db.ChangeQuery{Kinds: []string{model.EventEOLChanged}, Limit: 100})
	ok(t, err)
	var keys []string
	for _, e := range res.Changes {
		keys = append(keys, e.EndpointKey)
		if e.Source != model.EventSourceEOL || e.Component != "AlmaLinux9" || e.Summary != "end of life: OS AlmaLinux9 supported -> eol" ||
			len(e.Changes) < 1 || e.Changes[0].Field != "status" || string(e.Changes[0].After) != `"eol"` {
			t.Errorf("event = %+v", e)
		}
	}
	slices.Sort(keys)
	want := []string{dbtest.KeyExternalAP, dbtest.KeyExternalCE1, dbtest.KeyExternalCE2}
	if !slices.Equal(keys, want) {
		t.Errorf("eol_changed endpoints = %q, want %q", keys, want)
	}

	// The search's eol: and origin: terms read the evaluations.
	inv, err := d.GetInventory(ctx, model.InventoryParams{Q: "eol:yes origin:external"}, later)
	ok(t, err)
	var found []string
	for _, r := range inv.Rows {
		found = append(found, r.Key)
	}
	slices.Sort(found)
	if !slices.Equal(found, want) {
		t.Errorf("eol:yes origin:external = %q, want %q", found, want)
	}
	inv, err = d.GetInventory(ctx, model.InventoryParams{Q: "eol:yes", Origin: model.OriginGitOps}, later)
	ok(t, err)
	for _, r := range inv.Rows {
		if r.Origin != model.OriginGitOps || !slices.Contains(r.EOLStatuses, StatusEOL) {
			t.Errorf("eol:yes with origin=gitops listed %s (%s, %q)", r.Key, r.Origin, r.EOLStatuses)
		}
	}
}
