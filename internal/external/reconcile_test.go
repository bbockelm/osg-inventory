package external_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/external"
	"github.com/djw8605/osg-inventory/internal/model"
)

var ctx = context.Background()

func at(d time.Duration) func() time.Time { return func() time.Time { return dbtest.T0.Add(d) } }

func events(t *testing.T, d *db.DB, since time.Time) []model.ChangeEvent {
	t.Helper()
	res, err := d.ListChanges(ctx, db.ChangeQuery{Since: since, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return res.Changes
}

func countKinds(evs []model.ChangeEvent) map[string]int {
	m := map[string]int{}
	for _, e := range evs {
		m[e.Source+"/"+e.Kind]++
	}
	return m
}

func listed(t *testing.T, d *db.DB) map[string]model.EndpointView {
	t.Helper()
	views, err := d.ListEndpointViews(ctx)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]model.EndpointView{}
	for _, v := range views {
		m[v.Key] = v
	}
	return m
}

func TestReconcile(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.Topology(t, d)
	dbtest.Observe(t, d)
	start := dbtest.T0.Add(time.Hour)

	checkFirstRun(t, d, start)
	checkNotImageScanned(t, d)
	checkReconcileIdempotent(t, d)
	checkVersionChange(t, d)
	checkRemoval(t, d)
}

// checkFirstRun checks what the first reconcile of the fixture lists and records.
func checkFirstRun(t *testing.T, d *db.DB, start time.Time) {
	t.Helper()
	run, err := external.Reconcile(ctx, d, external.Options{Now: at(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if run == nil || run.Endpoints != 7 || run.Registered != 2 || run.Observed != 0 || run.Unregistered != 5 || run.Added != 7 ||
		run.VersionScans != 5 || run.TopologyCommit != dbtest.TopologyCommit {
		t.Fatalf("first run = %+v", run)
	}
	eps := listed(t, d)
	for _, k := range []string{dbtest.KeyExternalCE, dbtest.KeyExternalOrigin, dbtest.KeyExternalCE1, dbtest.KeyExternalCE2,
		dbtest.KeyExternalAP, dbtest.KeyExternalPOrigin, dbtest.KeyExternalCache, dbtest.KeyConfirmed} {
		if _, ok := eps[k]; !ok {
			t.Errorf("%s not listed", k)
		}
	}
	ce1 := eps[dbtest.KeyExternalCE1]
	if ce1.Origin != model.OriginExternal || !ce1.Scanned || ce1.Model == nil || *ce1.Model != external.ScanModel ||
		len(ce1.Components) != 2 || ce1.PrimaryImage != "" {
		t.Errorf("ce1 = %+v", ce1)
	}
	if eps[dbtest.KeyConfirmed].Origin != model.OriginGitOps {
		t.Errorf("gitops endpoint origin = %q", eps[dbtest.KeyConfirmed].Origin)
	}
	evs := events(t, d, start)
	if got := countKinds(evs); got["external/added"] != 7 || got["scan/first_scan"] != 5 || len(got) != 2 {
		t.Errorf("first run events = %v", got)
	}
	for _, e := range evs {
		if e.Kind == model.EventAdded && e.Commit != dbtest.TopologyCommit {
			t.Errorf("added event commit = %q", e.Commit)
		}
	}
}

// checkNotImageScanned checks that the image scanner never picks an external endpoint and how
// the coverage header counts them.
func checkNotImageScanned(t *testing.T, d *db.DB) {
	t.Helper()
	q, err := d.PeekQueue(ctx, dbtest.T0.Add(30*24*time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range q {
		if e.Origin == model.OriginExternal {
			t.Errorf("external endpoint %s queued for an image scan", e.Key)
		}
	}
	inv, err := d.GetInventory(ctx, model.InventoryParams{}, dbtest.T0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	h := inv.Header
	if h.External != 7 || h.Total != 12 || h.Scanned != 4+5 || h.NotScannable != 2 {
		t.Errorf("header = %+v", h)
	}
}

// checkReconcileIdempotent checks that unchanged inputs (and a new Topology commit) change nothing.
func checkReconcileIdempotent(t *testing.T, d *db.DB) {
	t.Helper()
	// Unchanged inputs: nothing to do; forced: nothing changes.
	if run, err := external.Reconcile(ctx, d, external.Options{Now: at(2 * time.Hour)}); err != nil || run != nil {
		t.Fatalf("unchanged inputs: %+v, %v", run, err)
	}
	run, err := external.Reconcile(ctx, d, external.Options{Force: true, Now: at(2 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if run.Added+run.Changed+run.Removed+run.VersionScans != 0 {
		t.Errorf("second run = %+v", run)
	}
	if evs := events(t, d, dbtest.T0.Add(2*time.Hour)); len(evs) != 0 {
		t.Errorf("second run recorded %v", countKinds(evs))
	}

	// A new Topology commit with the same services changes nothing.
	if err := d.SetState(ctx, db.StateTopologyCommit, "beefcafe"); err != nil {
		t.Fatal(err)
	}
	run, err = external.Reconcile(ctx, d, external.Options{Now: at(2 * time.Hour)})
	if err != nil || run == nil || run.TopologyCommit != "beefcafe" || run.Added+run.Changed+run.Removed+run.VersionScans != 0 {
		t.Fatalf("new topology commit: %+v, %v", run, err)
	}
	if evs := events(t, d, dbtest.T0.Add(2*time.Hour)); len(evs) != 0 {
		t.Errorf("a new topology commit recorded %v", countKinds(evs))
	}
}

// checkVersionChange checks that a new advertised version is a scan event, not an endpoint change.
func checkVersionChange(t *testing.T, d *db.DB) {
	t.Helper()
	// A new CE version: one version_changed event, no endpoint change.
	alma, x86 := "AlmaLinux9", "x86_64"
	err := d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "ce", Target: "collector.example.org:9619", StartedAt: dbtest.T0.Add(3 * time.Hour), FinishedAt: dbtest.T0.Add(3 * time.Hour),
		Status: db.ObserveOK, Observations: []model.ServiceObservation{
			{FQDN: "ce1.example.org", Port: 9619, Service: "htcondor-ce", Name: "ce1.example.org", OS: &alma, Arch: &x86,
				Software: []model.AdvertisedSoftware{{Name: "htcondor-ce", Version: "25.8.0"}, {Name: "htcondor", Version: "25.15.16"}},
				Attrs:    map[string]string{"resource": "CE1"}},
			{FQDN: "ce2.example.org", Port: 9619, Service: "htcondor-ce", Name: "ce2.example.org", OS: &alma, Arch: &x86,
				Software: []model.AdvertisedSoftware{{Name: "htcondor-ce", Version: "24.0.1"}, {Name: "htcondor", Version: "25.15.16"}},
				Attrs:    map[string]string{"resource": "CE2"}},
		},
	}, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	run, err := external.Reconcile(ctx, d, external.Options{Now: at(3 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if run.VersionScans != 1 || run.Changed != 0 {
		t.Errorf("version run = %+v", run)
	}
	evs := events(t, d, dbtest.T0.Add(3*time.Hour))
	if len(evs) != 1 || evs[0].Kind != model.EventVersionChanged || evs[0].EndpointKey != dbtest.KeyExternalCE1 ||
		evs[0].Component != "htcondor-ce" || evs[0].Summary != "HTCondor-CE 25.7.0 -> 25.8.0 (htcondor-ce)" {
		t.Errorf("version events = %+v", evs)
	}
}

// checkRemoval checks that an observation gone for longer than the grace removes its endpoint.
func checkRemoval(t *testing.T, d *db.DB) {
	t.Helper()
	// A day and more later the cache was not seen again: it is removed.
	err := d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "pelican", Target: "https://director.example.org", StartedAt: dbtest.T0.Add(50 * time.Hour), FinishedAt: dbtest.T0.Add(50 * time.Hour),
		Status: db.ObserveOK, Observations: []model.ServiceObservation{{FQDN: "origin1.example.org", Port: 8443, Service: "origin",
			Name: "origin1.example.org", Software: []model.AdvertisedSoftware{{Name: "pelican", Version: "7.27.2"}},
			Attrs: map[string]string{"storageType": "posix"}}},
	}, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	run, err := external.Reconcile(ctx, d, external.Options{Now: at(50 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if run.Removed != 1 {
		t.Errorf("removal run = %+v", run)
	}
	evs := events(t, d, dbtest.T0.Add(50*time.Hour))
	if len(evs) != 1 || evs[0].Kind != model.EventRemoved || evs[0].EndpointKey != dbtest.KeyExternalCache || evs[0].Source != model.EventSourceExternal {
		t.Errorf("removal events = %+v", evs)
	}
	// The access point (polled at T0 only, its source not since) is older than the grace too,
	// but its source has not polled again, so it is still current.
	if _, ok := listed(t, d)[dbtest.KeyExternalAP]; !ok {
		t.Error("access point removed")
	}
}

func TestReconcileOriginsDoNotRemoveEachOther(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.External(t, d)
	gitops := []string{dbtest.KeyConfirmed, dbtest.KeyNoVersion, dbtest.KeyUnverified, dbtest.KeyUnscanned, dbtest.KeyNginx}
	// A GitOps sync that saw its endpoints removes no external one.
	n, err := d.MarkRemovedFor(ctx, db.SyncCause{RunID: 1, Commit: "abc"}, gitops, nil, dbtest.T0.Add(5*time.Hour))
	if err != nil || n != 0 {
		t.Fatalf("gitops removal = %d, %v", n, err)
	}
	// Notes for failed roots touch only GitOps endpoints.
	if n, err := d.NoteStaleFor(ctx, db.SyncCause{}, nil, []string{"topology/x/EX-Grid.yaml", "observe:ce"}, "stale: x", dbtest.T0); err != nil || n != 0 {
		t.Errorf("gitops stale note = %d, %v", n, err)
	}
	// The reconcile with nothing derived removes only external endpoints.
	n, err = d.MarkRemovedFor(ctx, db.ExternalCause(dbtest.TopologyCommit), nil, nil, dbtest.T0.Add(5*time.Hour))
	if err != nil || n != 7 {
		t.Fatalf("external removal = %d, %v", n, err)
	}
	eps := listed(t, d)
	if len(eps) != len(gitops) {
		t.Errorf("listed after removing external: %d", len(eps))
	}
	for _, k := range gitops {
		if _, ok := eps[k]; !ok {
			t.Errorf("%s removed", k)
		}
	}
	// Neither writer may take over the other's keys.
	if _, err := d.UpsertEndpointsFor(ctx, db.ExternalCause(""), []model.EndpointRecord{dbtest.Rec(dbtest.KeyConfirmed)}, dbtest.T0); err == nil {
		t.Error("the reconcile overwrote a GitOps endpoint")
	}
	ext := dbtest.Rec(dbtest.KeyExternalCE)
	if _, err := d.UpsertEndpointsFor(ctx, db.SyncCause{}, []model.EndpointRecord{ext}, dbtest.T0); err == nil {
		t.Error("the sync overwrote an external endpoint")
	}
	ext.Origin = model.OriginExternal
	if _, err := d.UpsertEndpointsFor(ctx, db.SyncCause{}, []model.EndpointRecord{ext}, dbtest.T0); err == nil {
		t.Error("the sync wrote an external record")
	}
}

func TestReconcileWaitsForTopology(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Observe(t, d)
	run, err := external.Reconcile(ctx, d, external.Options{WaitForTopology: true, Now: at(time.Hour)})
	if err != nil || run != nil {
		t.Fatalf("without topology: %+v, %v", run, err)
	}
	run, err = external.Reconcile(ctx, d, external.Options{Now: at(time.Hour)})
	if err != nil || run == nil || run.Unregistered != 5 {
		t.Fatalf("observations only: %+v, %v", run, err)
	}
	empty, _ := dbtest.Open(t)
	if run, err := external.Reconcile(ctx, empty, external.Options{Now: at(time.Hour)}); err != nil || run != nil {
		t.Fatalf("empty database: %+v, %v", run, err)
	}
	n, err := external.RemoveAll(ctx, d, dbtest.T0.Add(2*time.Hour))
	if err != nil || n != 5 {
		t.Fatalf("remove all = %d, %v", n, err)
	}
	if last, err := d.ExternalLastRun(ctx); err != nil || last != nil {
		t.Errorf("last run after RemoveAll = %+v, %v", last, err)
	}
	if !slices.ContainsFunc(events(t, d, dbtest.T0.Add(2*time.Hour)), func(e model.ChangeEvent) bool { return e.Kind == model.EventRemoved }) {
		t.Error("RemoveAll recorded no removed events")
	}
}
