package observe

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

// loadAds parses a testdata file of new-syntax ClassAds separated by blank lines.
func loadAds(t *testing.T, name string) []*classad.ClassAd {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	var out []*classad.ClassAd
	for _, chunk := range strings.Split(string(b), "\n\n") {
		if strings.TrimSpace(chunk) == "" {
			continue
		}
		ad, err := classad.Parse(chunk)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, chunk)
		}
		out = append(out, ad)
	}
	return out
}

// fakeCollector answers queries from canned ads keyed by "address/adType"; an error keyed the
// same way refuses the query. It records the projections it was asked for.
type fakeCollector struct {
	mu          sync.Mutex
	ads         map[string][]*classad.ClassAd
	errs        map[string]error
	projections map[string][]string
}

func (f *fakeCollector) Query(ctx context.Context, address, adType string, projection []string, each func(*classad.ClassAd) error) error {
	key := address + "/" + adType
	f.mu.Lock()
	if f.projections == nil {
		f.projections = map[string][]string{}
	}
	f.projections[key] = projection
	err, ads := f.errs[key], f.ads[key]
	f.mu.Unlock()
	if err != nil {
		return err
	}
	for _, ad := range ads {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := each(ad); err != nil {
			return err
		}
	}
	return nil
}

const (
	ceAddr     = "ce-collector.example.org:9619"
	ospoolAddr = "cm.example.org:9618"
)

func newFake(t *testing.T) *fakeCollector {
	return &fakeCollector{ads: map[string][]*classad.ClassAd{
		ceAddr + "/Schedd":     loadAds(t, "ce-schedds.ads"),
		ospoolAddr + "/Schedd": loadAds(t, "ospool-schedds.ads"),
		ospoolAddr + "/Startd": loadAds(t, "ospool-startds.ads"),
	}, errs: map[string]error{}}
}

// director serves the testdata server list with a Pelican Server header; status overrides 200.
func director(t *testing.T, status *int) *httptest.Server {
	body, err := os.ReadFile(filepath.Join("testdata", "director-servers.json")) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != directorServersPath || r.Header.Get("User-Agent") != UserAgent {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "pelican/26.0.0")
		if status != nil && *status != http.StatusOK {
			w.WriteHeader(*status)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func clock(start time.Time) func() time.Time {
	var mu sync.Mutex
	now := start
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(time.Second)
		return now
	}
}

func cfg(directors ...string) *config.ObserveConfig {
	return &config.ObserveConfig{Interval: time.Hour, Retention: 30 * 24 * time.Hour,
		CECollector: ceAddr, OSPoolCollector: ospoolAddr, PelicanDirectors: directors}
}

func get(t *testing.T, d *db.DB, p model.ObservationsParams) model.ObservationsResult {
	t.Helper()
	res, err := d.GetObservations(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func find(res model.ObservationsResult, service, fqdn string) *model.ServiceObservation {
	for i := range res.Observations {
		if res.Observations[i].Service == service && res.Observations[i].FQDN == fqdn {
			return &res.Observations[i]
		}
	}
	return nil
}

func TestOnceRecordsEverySource(t *testing.T) {
	d, _ := dbtest.Open(t)
	fake := newFake(t)
	dir := director(t, nil)
	var logs bytes.Buffer
	r := New(cfg(dir.URL), Deps{Collector: fake, Now: clock(dbtest.T0), Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err := r.Once(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	res := get(t, d, model.ObservationsParams{})
	if len(res.Sources) != 3 {
		t.Fatalf("sources %+v", res.Sources)
	}
	for _, s := range res.Sources {
		if s.Latest.Status != db.ObserveOK || s.LastOK == nil || s.Latest.Error != nil {
			t.Errorf("source %s: %+v", s.Source, s)
		}
	}
	if n := len(res.Observations); n != 2+2+1+3 {
		t.Errorf("%d observations", n)
	}
	checkCEs(t, res)
	checkAccessPoints(t, res)
	checkPelican(t, res, dir.URL)
	checkCensus(t, res.Census)

	// Explicit projections on every query.
	for key, want := range map[string][]string{
		ceAddr + "/Schedd": ceProjection, ospoolAddr + "/Schedd": scheddProjection, ospoolAddr + "/Startd": startdProjection,
	} {
		if got := fake.projections[key]; len(got) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("projection of %s = %v", key, got)
		}
	}
	if !strings.Contains(logs.String(), "observe.poll") {
		t.Errorf("logs: %s", logs.String())
	}
}

func checkCEs(t *testing.T, res model.ObservationsResult) {
	t.Helper()
	ce := find(res, "htcondor-ce", "ce1.example.org")
	if ce == nil {
		t.Fatalf("ce1 missing: %+v", res.Observations)
	}
	wantCE := model.ServiceObservation{
		Source: "ce", FQDN: "ce1.example.org", Port: 9619, Service: "htcondor-ce", Name: "ce1.example.org",
		OS: model.Ptr("AlmaLinux9"), Arch: model.Ptr("x86_64"),
		Software: []model.AdvertisedSoftware{{Name: "htcondor-ce", Version: "25.7.0"}, {Name: "htcondor", Version: "25.15.16"}},
		Attrs:    map[string]string{"resource": "EXAMPLE-CE1", "resourceGroup": "EXAMPLE", "batchSystems": "SLURM", "hosted": "true"},
		Current:  true,
	}
	wantCE.FirstSeen, wantCE.LastSeen, wantCE.ChangedAt = ce.FirstSeen, ce.FirstSeen, ce.FirstSeen
	if !reflect.DeepEqual(*ce, wantCE) {
		t.Errorf("ce1 = %+v\nwant %+v", *ce, wantCE)
	}
	// No CollectorHost: Machine and the port of MyAddress.
	if ce2 := find(res, "htcondor-ce", "ce2.example.org"); ce2 == nil || ce2.Port != 9620 || *ce2.OS != "Ubuntu22" || *ce2.Arch != "aarch64" ||
		ce2.Attrs["hosted"] != "false" || ce2.Name != "CE2.Example.org" {
		t.Errorf("ce2 = %+v", ce2)
	}
	if find(res, "htcondor-ce", "noname.example.org") != nil {
		t.Error("an ad without Name must be skipped")
	}
}

func checkAccessPoints(t *testing.T, res model.ObservationsResult) {
	t.Helper()
	if ap := find(res, "schedd", "ap1.example.edu"); ap == nil || ap.Port != 9618 || *ap.OS != "AlmaLinux8" ||
		!reflect.DeepEqual(ap.Software, []model.AdvertisedSoftware{{Name: "htcondor", Version: "25.0.12"}}) {
		t.Errorf("ap1 = %+v", ap)
	}
	if ap := find(res, "schedd", "ap2.example.edu"); ap == nil || ap.Port != 9618 || ap.OS != nil || ap.Name != "hub@ap2.example.edu" {
		t.Errorf("ap2 = %+v", ap)
	}
}

func checkPelican(t *testing.T, res model.ObservationsResult, dirURL string) {
	t.Helper()
	hostName, _, _ := strings.Cut(strings.TrimPrefix(dirURL, "http://"), ":")
	if dirObs := find(res, "director", hostName); dirObs == nil || dirObs.Software[0].Version != "26.0.0" || dirObs.Attrs["url"] != dirURL {
		t.Errorf("director = %+v", dirObs)
	}
	if o := find(res, "origin", "origin1.example.org"); o == nil || o.Port != 8443 || o.Software[0].Version != "7.27.2" ||
		o.Attrs["storageType"] != "posix" || o.Attrs["director"] != dirURL || o.OS != nil {
		t.Errorf("origin1 = %+v", o)
	}
	if c := find(res, "cache", "cache1.example.org"); c == nil || c.Name != "CACHE-1" || c.Attrs["healthStatus"] != "Error" {
		t.Errorf("cache1 = %+v", c)
	}
	if o := find(res, "origin", "xrootd.example.edu"); o == nil || o.Port != 1094 || len(o.Software) != 0 || o.Attrs["fromTopology"] != "true" {
		t.Errorf("topology origin = %+v", o)
	}
}

func checkCensus(t *testing.T, c *model.CensusView) {
	t.Helper()
	if c == nil {
		t.Fatal("no census")
	}
	wantGroups := []model.CensusGroup{
		{Site: "SiteA", Resource: "SiteA-CE1", OS: "AlmaLinux9", CondorVersion: "26.2.1", Kernel: "5.14.0-570.el9.x86_64", Arch: "X86_64", Startds: 2, Slots: 4, Cpus: 24},
		{Site: "", Resource: "", OS: "Ubuntu24", CondorVersion: "25.0.1", Kernel: "", Arch: "aarch64", Startds: 1, Slots: 1, Cpus: 2},
		{Site: "SiteB", Resource: "SiteB-CE", OS: "CentOS7", CondorVersion: "23.10.36", Kernel: "3.10.0-1160.el7.x86_64", Arch: "X86_64", Startds: 1, Slots: 2, Cpus: 4},
	}
	if !reflect.DeepEqual(c.Groups, wantGroups) {
		t.Errorf("groups = %+v\nwant %+v", c.Groups, wantGroups)
	}
	if c.Totals.Startds != 4 || c.Totals.Slots != 7 || c.Totals.Cpus != 30 || c.Target != ospoolAddr {
		t.Errorf("totals %+v target %s", c.Totals, c.Target)
	}
	if c.ByOS[0] != (model.CensusCount{Value: "AlmaLinux9", Startds: 2, Slots: 4, Cpus: 24}) || len(c.ByKernel) != 3 || len(c.BySite) != 3 {
		t.Errorf("rollups %+v %+v %+v", c.ByOS, c.ByKernel, c.BySite)
	}
}

func TestFilters(t *testing.T) {
	d, _ := dbtest.Open(t)
	dir := director(t, nil)
	if err := New(cfg(dir.URL), Deps{Collector: newFake(t), Now: clock(dbtest.T0)}).Once(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		p    model.ObservationsParams
		want int
	}{
		{model.ObservationsParams{Source: "CE"}, 2},
		{model.ObservationsParams{Service: "schedd"}, 2},
		{model.ObservationsParams{Software: "HTCondor-CE"}, 2},
		{model.ObservationsParams{Software: "pelican"}, 3},
		{model.ObservationsParams{Q: "example-ce1"}, 1},
		{model.ObservationsParams{Q: "AP2"}, 1},
		{model.ObservationsParams{Source: "pelican", Service: "cache"}, 1},
	}
	for _, c := range cases {
		if got := len(get(t, d, c.p).Observations); got != c.want {
			t.Errorf("%+v: %d observations, want %d", c.p, got, c.want)
		}
	}
}

func TestFailuresAndChanges(t *testing.T) {
	d, _ := dbtest.Open(t)
	fake := newFake(t)
	status := http.StatusOK
	dir := director(t, &status)
	now := clock(dbtest.T0)
	r := New(cfg(dir.URL), Deps{Collector: fake, Now: now})
	ctx := context.Background()
	if err := r.Once(ctx, d); err != nil {
		t.Fatal(err)
	}
	first := get(t, d, model.ObservationsParams{})

	// The CE collector refuses, the OSPool census fails, the director errors.
	fake.errs[ceAddr+"/Schedd"] = errors.New("DENIED")
	fake.errs[ospoolAddr+"/Startd"] = errors.New("connection reset")
	status = http.StatusInternalServerError
	// ap1 upgrades.
	ads := loadAds(t, "ospool-schedds.ads")
	if err := ads[0].Set("CondorVersion", "$CondorVersion: 25.0.13 2026-08-01 BuildID: 4 $"); err != nil {
		t.Fatal(err)
	}
	fake.ads[ospoolAddr+"/Schedd"] = ads
	if err := r.Once(ctx, d); err != nil {
		t.Fatal(err)
	}
	res := get(t, d, model.ObservationsParams{IncludeStale: true})
	byName := map[string]model.ObserveSourceStatus{}
	for _, s := range res.Sources {
		byName[s.Source] = s
	}
	if s := byName["ce"]; s.Latest.Status != db.ObserveFailed || s.Latest.Error == nil || !strings.Contains(*s.Latest.Error, "DENIED") ||
		s.LastOK == nil || s.LastOK.StartedAt == s.Latest.StartedAt {
		t.Errorf("ce source %+v", s)
	}
	if s := byName["ospool"]; s.Latest.Status != db.ObservePartial || !strings.Contains(*s.Latest.Error, "connection reset") {
		t.Errorf("ospool source %+v", s)
	}
	if s := byName["pelican"]; s.Latest.Status != db.ObserveFailed || !strings.Contains(*s.Latest.Error, "500") {
		t.Errorf("pelican source %+v", s)
	}
	// A failed poll keeps what the last good one saw as current; nothing is lost.
	if ce := find(res, "htcondor-ce", "ce1.example.org"); ce == nil || !ce.Current {
		t.Errorf("ce1 after a failed poll: %+v", ce)
	}
	ap1, before := find(res, "schedd", "ap1.example.edu"), find(first, "schedd", "ap1.example.edu")
	if ap1.Software[0].Version != "25.0.13" || ap1.ChangedAt == before.ChangedAt || ap1.FirstSeen != before.FirstSeen || !ap1.Current {
		t.Errorf("ap1 after upgrade %+v (before %+v)", ap1, before)
	}
	if ap2a, ap2b := find(res, "schedd", "ap2.example.edu"), find(first, "schedd", "ap2.example.edu"); ap2a.ChangedAt != ap2b.ChangedAt || ap2a.LastSeen == ap2b.LastSeen {
		t.Errorf("ap2 unchanged: %+v vs %+v", ap2a, ap2b)
	}
	// The census of the earlier poll is still the latest one.
	if res.Census == nil || res.Census.PolledAt != first.Census.PolledAt {
		t.Errorf("census %+v", res.Census)
	}

	// ap2 disappears from the OSPool: stale, listed only with IncludeStale.
	fake.ads[ospoolAddr+"/Schedd"] = ads[:1]
	delete(fake.errs, ospoolAddr+"/Startd")
	if err := r.Once(ctx, d); err != nil {
		t.Fatal(err)
	}
	if find(get(t, d, model.ObservationsParams{}), "schedd", "ap2.example.edu") != nil {
		t.Error("ap2 is no longer advertised but listed as current")
	}
	if ap2 := find(get(t, d, model.ObservationsParams{IncludeStale: true}), "schedd", "ap2.example.edu"); ap2 == nil || ap2.Current {
		t.Errorf("stale ap2 = %+v", ap2)
	}
}

func TestDirectorErrors(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"not json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, "parse server list"},
		{"forbidden", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, "403 Forbidden"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := httptest.NewServer(c.handler)
			defer s.Close()
			r := New(&config.ObserveConfig{PelicanDirectors: []string{s.URL}}, Deps{})
			_, err := r.director(context.Background(), s.URL)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want %s", err, c.want)
			}
		})
	}
}

func TestParsers(t *testing.T) {
	versions := map[string]string{
		"$CondorVersion: 25.15.16 2026-11-26 BuildID: 984621 PackageID: 25.15.16-1 $":       "25.15.16",
		"$CondorVersion: 26.2.1 2026-11-27 BuildID: 984680 PackageID: 26.2.1-0.984680 RC $": "26.2.1",
		" 25.7.0 ": "25.7.0",
		"":         "",
	}
	for in, want := range versions {
		if got := condorVersion(in); got != want {
			t.Errorf("condorVersion(%q) = %q, want %q", in, got, want)
		}
	}
	platforms := []struct{ in, arch, os string }{
		{"$CondorPlatform: x86_64_AlmaLinux9 $", "x86_64", "AlmaLinux9"},
		{"$CondorPlatform: aarch64_Ubuntu24 $", "aarch64", "Ubuntu24"},
		{"$CondorPlatform: X86_64-CentOS_7.9 $", "X86_64", "CentOS_7.9"},
		{"$CondorPlatform: weird $", "", ""},
		{"", "", ""},
	}
	for _, p := range platforms {
		if a, o := condorPlatform(p.in); a != p.arch || o != p.os {
			t.Errorf("condorPlatform(%q) = %q, %q", p.in, a, o)
		}
	}
	ports := map[string]int{
		"<192.0.2.1:9618?addrs=192.0.2.1-9618&noUDP&sock=schedd_1_a>": 9618,
		"<[2001:db8::1]:9619>": 9619,
		"<192.0.2.1>":          0,
		"":                     0,
	}
	for in, want := range ports {
		if got := sinfulPort(in); got != want {
			t.Errorf("sinfulPort(%q) = %d, want %d", in, got, want)
		}
	}
	if h, p := hostPort("CE.Example.org:9619", 1); h != "ce.example.org" || p != 9619 {
		t.Errorf("hostPort = %s %d", h, p)
	}
	if h, p := hostPort("ce.example.org", 1); h != "ce.example.org" || p != 1 {
		t.Errorf("hostPort without port = %s %d", h, p)
	}
	if v := directorVersion("pelican/7.27.2"); v != "7.27.2" {
		t.Errorf("directorVersion = %q", v)
	}
	if v := directorVersion("nginx"); v != "" {
		t.Errorf("directorVersion(nginx) = %q", v)
	}
	if h, p, ok := urlHostPort("https://Origin.example.org"); !ok || h != "origin.example.org" || p != 443 {
		t.Errorf("urlHostPort = %s %d %v", h, p, ok)
	}
	if _, _, ok := urlHostPort(""); ok {
		t.Error("urlHostPort of an empty URL")
	}
}

func TestQuietLibraryLogs(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var buf bytes.Buffer
	QuietLibraryLogs(&buf)
	slog.Info("handshake", "destination", "cedar")
	slog.Warn("session refused", "destination", "cedar")
	slog.Info("other library")
	slog.With("k", "v").Info("handshake 2", "destination", "cedar")
	out := buf.String()
	if strings.Contains(out, "handshake") || !strings.Contains(out, "session refused") || !strings.Contains(out, "other library") {
		t.Errorf("filtered log:\n%s", out)
	}
}

// TestLive queries the real default sources once. It runs only with OBSERVE_LIVE=1.
func TestLive(t *testing.T) {
	if os.Getenv("OBSERVE_LIVE") != "1" {
		t.Skip("set OBSERVE_LIVE=1 to query the real OSG services")
	}
	env, err := config.LoadWorkerEnv(config.MapEnv(map[string]string{"INVENTORY_CONFIG": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := dbtest.Open(t)
	var logs bytes.Buffer
	r := New(env.Observe, Deps{Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err := r.Once(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	t.Log(logs.String())
	res := get(t, d, model.ObservationsParams{IncludeStale: true})
	for _, s := range res.Sources {
		e := ""
		if s.Latest.Error != nil {
			e = *s.Latest.Error
		}
		t.Logf("source %s target %s: %s, %d observed %s", s.Source, s.Latest.Target, s.Latest.Status, s.Latest.Observed, e)
	}
	counts := map[string]int{}
	for _, o := range res.Observations {
		for _, sw := range o.Software {
			counts[o.Service+" "+sw.Name+" "+sw.Version]++
		}
	}
	for k, n := range counts {
		t.Logf("%5d %s", n, k)
	}
	if res.Census != nil {
		t.Logf("census: %d groups, totals %+v", len(res.Census.Groups), res.Census.Totals)
		for _, c := range res.Census.ByOS {
			t.Logf("  os %-12s startds %6d slots %6d cpus %7d", c.Value, c.Startds, c.Slots, c.Cpus)
		}
		for _, c := range res.Census.ByCondorVersion {
			t.Logf("  htcondor %-10s startds %6d", c.Value, c.Startds)
		}
		for _, c := range res.Census.ByKernel[:min(8, len(res.Census.ByKernel))] {
			t.Logf("  kernel %-40s startds %6d", c.Value, c.Startds)
		}
	}
}
