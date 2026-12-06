package db

import (
	"context"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

func TestObserveRetention(t *testing.T) {
	ctx := context.Background()
	d := openMem(t)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	const day = 24 * time.Hour
	poll := func(at time.Time, status string, fqdns ...string) {
		t.Helper()
		var obs []model.ServiceObservation
		for _, f := range fqdns {
			obs = append(obs, model.ServiceObservation{FQDN: f, Port: 9618, Service: "schedd", Name: f})
		}
		var census []model.CensusGroup
		if status != ObserveFailed {
			census = []model.CensusGroup{{Site: "S", Startds: 1, Slots: 1, Cpus: 1}}
		}
		ok(t, d.RecordObservePoll(ctx, ObservePollRecord{Source: "ospool", Target: "cm", StartedAt: at, FinishedAt: at,
			Status: status, Observations: obs, Census: census}, 10*day))
	}
	poll(t0, ObserveOK, "old.example.org", "kept.example.org")
	poll(t0.Add(5*day), ObserveOK, "kept.example.org")
	if n := queryInt(t, d, "SELECT count(*) FROM observe_polls"); n != 2 {
		t.Fatalf("%d polls", n)
	}
	// Twelve days on: the first poll and old.example.org (last seen at t0) age out.
	poll(t0.Add(12*day), ObserveOK, "kept.example.org")
	if n := queryInt(t, d, "SELECT count(*) FROM observe_polls"); n != 2 {
		t.Errorf("%d polls after pruning, want 2", n)
	}
	if n := queryInt(t, d, "SELECT count(*) FROM startd_census"); n != 2 {
		t.Errorf("%d census rows after pruning, want 2 (cascade)", n)
	}
	if n := queryInt(t, d, "SELECT count(*) FROM service_observations WHERE fqdn='old.example.org'"); n != 0 {
		t.Error("an observation older than the retention survived")
	}
	// Failed polls long after: the latest usable poll and its census stay.
	poll(t0.Add(40*day), ObserveFailed)
	poll(t0.Add(41*day), ObserveFailed)
	if n := queryInt(t, d, "SELECT count(*) FROM observe_polls WHERE status='ok'"); n != 1 {
		t.Errorf("%d ok polls kept, want the latest one", n)
	}
	res, err := d.GetObservations(ctx, model.ObservationsParams{})
	ok(t, err)
	if res.Census == nil || res.Census.PolledAt != model.FormatTime(t0.Add(12*day)) {
		t.Errorf("census %+v", res.Census)
	}
	if len(res.Sources) != 1 || res.Sources[0].Latest.Status != ObserveFailed || res.Sources[0].LastOK == nil {
		t.Errorf("sources %+v", res.Sources)
	}
	// kept.example.org was last seen 29 days before the latest poll: pruned with retention 10d.
	if len(res.Observations) != 0 {
		t.Errorf("observations %+v", res.Observations)
	}
}
