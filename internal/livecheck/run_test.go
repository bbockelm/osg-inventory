package livecheck

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

func endpoint(key, address string, typ model.EndpointType, ports ...model.PortInfo) model.EndpointRecord {
	if ports == nil {
		ports = []model.PortInfo{}
	}
	return model.EndpointRecord{
		Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Service", SourceName: "x", SourcePath: "p",
		Type: typ, Address: address,
		Detail:  model.EndpointDetail{Hosts: []string{}, Paths: []string{}, Ports: ports},
		Backend: model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}},
		Notes:   []string{}, ContextHash: "h",
	}
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func subjects(rep model.LiveCheckReport) [][2]any {
	var out [][2]any
	for _, c := range rep.Checks {
		out = append(out, [2]any{c.Subject, c.Result.Port})
	}
	return out
}

func TestRunStoresPrunesAndReports(t *testing.T) {
	ctx := context.Background()
	d, _ := dbtest.Open(t)
	ca := newCA(t)
	cert := ca.leaf(t, []string{host}, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	tlsPort := tlsServer(t, cert, tls.VersionTLS12, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=1")
	}))
	closed := closedPort(t)
	a := endpoint("tiger/osg/Service/a", host, model.TypeLoadBalancer,
		model.PortInfo{Port: tlsPort, Protocol: "TCP", Name: "https"}, model.PortInfo{Port: closed, Protocol: "TCP"})
	b := endpoint("tiger/osg/Service/b", host, model.TypeHost, model.PortInfo{Port: tlsPort, Protocol: "TCP", Name: "https"})
	c := endpoint("tiger/osg/Service/c", "(dynamic IP)", model.TypeLoadBalancer)
	t0 := time.Now()
	must[db.UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{a, b, c}, t0))

	clock := t0
	deps := Deps{Prober: prober(ca), Concurrency: 2, HostPause: -1, Now: func() time.Time { return clock }, Log: slog.New(slog.DiscardHandler)}
	run := must[model.LiveCheckRun](t)(Run(ctx, d, deps))
	if run.Endpoints != 3 || run.Targets != 2 || run.NoAddress != 1 || run.Changed != 3 || run.FinishedAt == "" {
		t.Errorf("run %+v", run)
	}
	rep := must[model.LiveCheckReport](t)(Report(ctx, d, Filter{}, t0))
	if rep.Total != 3 || rep.LastRun == nil || rep.LastRun.Targets != 2 || rep.Counts[model.FindingUnreachable] != 1 {
		t.Errorf("report %+v", rep)
	}
	want := [][2]any{{a.Key, tlsPort}, {a.Key, closed}, {b.Key, tlsPort}}
	if closed < tlsPort {
		want[0], want[1] = want[1], want[0]
	}
	if got := subjects(rep); !reflect.DeepEqual(got, want) {
		t.Errorf("checks %v, want %v", got, want)
	}
	if c := rep.Checks[2]; c.Address != host || c.Type != model.TypeHost || len(c.Findings) != 0 {
		t.Errorf("b's check %+v", c)
	}
	if c := rep.Checks[slices.IndexFunc(rep.Checks, func(c model.LiveCheck) bool { return c.Result.Port == tlsPort })]; c.Address != host || c.Cluster != "tiger" || c.Type != model.TypeLoadBalancer || len(c.Findings) != 0 {
		t.Errorf("first check %+v", c)
	}

	checkFilters(t, d, a.Key, b.Key, tlsPort, closed, t0)

	// The same results again: nothing changes, changedAt stays.
	clock = t0.Add(time.Hour)
	run = must[model.LiveCheckRun](t)(Run(ctx, d, deps))
	if run.Changed != 0 {
		t.Errorf("second run changed %d", run.Changed)
	}
	rep = must[model.LiveCheckReport](t)(Report(ctx, d, Filter{}, clock))
	if c := rep.Checks[2]; c.ChangedAt != model.FormatTime(t0) || c.CheckedAt != model.FormatTime(clock) {
		t.Errorf("times %s %s", c.ChangedAt, c.CheckedAt)
	}

	// a drops the closed port and b is removed: their rows go.
	a.Detail.Ports = a.Detail.Ports[:1]
	must[db.UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{a, c}, clock))
	must[int](t)(d.MarkRemoved(ctx, []string{a.Key, c.Key}, nil, clock))
	run = must[model.LiveCheckRun](t)(Run(ctx, d, deps))
	if run.Endpoints != 2 || run.Targets != 1 {
		t.Errorf("third run %+v", run)
	}
	rep = must[model.LiveCheckReport](t)(Report(ctx, d, Filter{}, clock))
	if got := subjects(rep); !reflect.DeepEqual(got, [][2]any{{a.Key, tlsPort}}) {
		t.Errorf("after prune %v", got)
	}

	// The step waits out the interval after a run.
	step := Step(d, time.Hour, deps)
	wait := must[time.Duration](t)(step(ctx))
	if wait <= 50*time.Minute || wait > time.Hour {
		t.Errorf("step wait %v", wait)
	}
}

func TestRunCancelledKeepsRows(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	d, _ := dbtest.Open(t)
	must[db.UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{
		endpoint("k/a", "a.example.test", model.TypeHost),
	}, time.Now()))
	must[bool](t)(d.SaveLiveCheck(ctx, db.LiveCheckRecord{
		LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: "k/old", Host: "h", Port: 1},
		Probe:        model.ProbeTCP, Status: model.CheckOK, ResultJSON: `{"host":"h","port":1}`, Hash: "x",
	}, time.Now()))
	cancel()
	if _, err := Run(ctx, d, Deps{Prober: &Prober{Resolver: fakeResolver{}}, Log: slog.New(slog.DiscardHandler)}); err == nil {
		t.Fatal("cancelled run returned no error")
	}
	var n int
	if err := d.SQL().QueryRowContext(context.Background(), "SELECT count(*) FROM live_checks").Scan(&n); err != nil || n != 1 {
		t.Errorf("rows %d %v", n, err)
	}
}

func checkFilters(t *testing.T, d *db.DB, aKey, bKey string, tlsPort, closed int, t0 time.Time) {
	t.Helper()
	ctx := context.Background()
	only := must[model.LiveCheckReport](t)(Report(ctx, d, Filter{Finding: "any"}, t0))
	if got := subjects(only); !reflect.DeepEqual(got, [][2]any{{aKey, closed}}) || only.Matched != 1 || only.Total != 3 {
		t.Errorf("finding=any %v", got)
	}
	byEndpoint := must[model.LiveCheckReport](t)(Report(ctx, d, Filter{Endpoint: "SERVICE/B"}, t0))
	if got := subjects(byEndpoint); !reflect.DeepEqual(got, [][2]any{{bKey, tlsPort}}) {
		t.Errorf("endpoint filter %v", got)
	}
	expiring := must[model.LiveCheckReport](t)(Report(ctx, d, Filter{Finding: model.FindingCertExpiring, Days: 120}, t0))
	if expiring.Matched != 2 || expiring.ExpiringDays != 120 {
		t.Errorf("expiring %+v", expiring)
	}

}

func TestRunScopeExcludesExternal(t *testing.T) {
	ctx := context.Background()
	d, _ := dbtest.Open(t)
	closed := closedPort(t)
	g := endpoint("tiger/osg/Service/g", host, model.TypeHost, model.PortInfo{Port: closed, Protocol: "TCP"})
	x := endpoint("external/ce/"+host, host, model.TypeHost, model.PortInfo{Port: closed, Protocol: "TCP"})
	x.Origin, x.Cluster, x.Namespace = model.OriginExternal, "external", "unregistered"
	x.Detail.Hosts = []string{host}
	now := time.Now()
	must[db.UpsertResult](t)(d.UpsertEndpoints(ctx, []model.EndpointRecord{g}, now))
	must[db.UpsertResult](t)(d.UpsertEndpointsFor(ctx, db.SyncCause{Origin: model.OriginExternal}, []model.EndpointRecord{x}, now))
	deps := Deps{Prober: prober(newCA(t)), HostPause: -1, Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler)}

	byScope := func(external bool) (model.LiveCheckRun, []string) {
		t.Helper()
		deps.External = external
		run := must[model.LiveCheckRun](t)(Run(ctx, d, deps))
		var keys []string
		for _, c := range must[model.LiveCheckReport](t)(Report(ctx, d, Filter{}, now)).Checks {
			keys = append(keys, c.Subject)
		}
		slices.Sort(keys)
		return run, keys
	}
	if run, keys := byScope(false); run.Excluded != 1 || run.Targets != 1 || !reflect.DeepEqual(keys, []string{g.Key}) {
		t.Errorf("gitops scope: run %+v, checks %v", run, keys)
	}
	if run, keys := byScope(true); run.Excluded != 0 || !reflect.DeepEqual(keys, []string{x.Key, g.Key}) {
		t.Errorf("all: run %+v, checks %v", run, keys)
	}
	// Narrowing the scope again prunes the external endpoint's stored check.
	if run, keys := byScope(false); run.Excluded != 1 || !reflect.DeepEqual(keys, []string{g.Key}) {
		t.Errorf("narrowed: run %+v, checks %v", run, keys)
	}
}
