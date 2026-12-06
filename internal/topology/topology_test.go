package topology

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

func findResource(t *testing.T, rs []model.TopologyResource, name string) *model.TopologyResource {
	t.Helper()
	i := slices.IndexFunc(rs, func(r model.TopologyResource) bool { return r.Name == name })
	if i < 0 {
		t.Fatalf("no resource %s", name)
	}
	return &rs[i]
}

func findService(t *testing.T, r *model.TopologyResource, typ string) model.TopologyService {
	t.Helper()
	i := slices.IndexFunc(r.Services, func(s model.TopologyService) bool { return s.ServiceType == typ })
	if i < 0 {
		t.Fatalf("%s has no %s service", r.Name, typ)
	}
	return r.Services[i]
}

func loadFixture(t *testing.T) (*model.TopologySnapshot, []string) {
	t.Helper()
	snap, warnings, err := Load(fixtureFS())
	if err != nil {
		t.Fatal(err)
	}
	return snap, warnings
}

func TestLoadStructure(t *testing.T) {
	snap, warnings := loadFixture(t)
	if len(snap.Facilities) != 1 || snap.Facilities[0].Name != "Example University" || *snap.Facilities[0].ID != 10001 ||
		!reflect.DeepEqual(snap.Facilities[0].Sites, []string{"EX-CHTC", "EX-Other"}) {
		t.Errorf("facilities = %+v", snap.Facilities)
	}
	if len(snap.Sites) != 2 || snap.Sites[0].City != "Madison" || *snap.Sites[0].Latitude != 43.07 {
		t.Errorf("sites = %+v", snap.Sites)
	}
	// EX-Broken does not parse; EX-Dup keeps EX-ITB only.
	var groups []string
	for _, g := range snap.ResourceGroups {
		groups = append(groups, g.Name)
	}
	if !reflect.DeepEqual(groups, []string{"EX-Grid", "EX-Dup"}) {
		t.Errorf("groups = %v", groups)
	}
	var names []string
	for _, r := range snap.Resources {
		names = append(names, r.Name)
	}
	if !reflect.DeepEqual(names, []string{"EX-CE1", "EX-ORIGIN", "EX-PS", "EX-SUBMIT", "EX-ITB"}) {
		t.Errorf("resources = %v", names)
	}
	for _, want := range []string{"EX-Broken.yaml", "EX-NOFQDN has no FQDN", "resource EX-CE1 is already defined", "downtime 1004 StartTime"} {
		if !slices.ContainsFunc(warnings, func(w string) bool { return strings.Contains(w, want) }) {
			t.Errorf("no warning with %q in %q", want, warnings)
		}
	}
}

func TestLoadResourceCE(t *testing.T) {
	snap, _ := loadFixture(t)
	ce := findResource(t, snap.Resources, "EX-CE1")
	if ce.FQDN != "ce1.example.edu" || !reflect.DeepEqual(ce.FQDNAliases, []string{"ce-alias.example.edu"}) || !ce.Active ||
		ce.Disabled || !ce.Production || *ce.ID != 501 || ce.DN == "" || !reflect.DeepEqual(ce.Tags, []string{"OSPool"}) {
		t.Errorf("EX-CE1 = %+v", ce)
	}
	wantContacts := []model.TopologyContact{
		{Type: "Administrative Contact", Rank: "Primary", Name: "Alice Admin", ID: "OSG1000001"},
		{Type: "Administrative Contact", Rank: "Secondary", Name: "Bob Admin", ID: "OSG1000002"},
		{Type: "Security Contact", Rank: "Primary", Name: "Sam Security", ID: "OSG1000003"},
	}
	if !reflect.DeepEqual(ce.Contacts, wantContacts) {
		t.Errorf("contacts = %+v", ce.Contacts)
	}
	if string(ce.WLCG) != `{"AccountingName":"T3_EX"}` {
		t.Errorf("wlcg = %s", ce.WLCG)
	}
	cs := findService(t, ce, "CE")
	if cs.FQDN != "ce1.example.edu" || *cs.Port != 9619 || cs.PortSource != model.PortConventional || cs.URI != "ce1.example.edu:9619" ||
		cs.Hidden || !reflect.DeepEqual(cs.VOs, []string{"CMS", "OSG", "LIGO"}) || cs.Site != "EX-CHTC" || cs.Facility != "Example University" {
		t.Errorf("CE service = %+v", cs)
	}
}

func TestLoadServiceOverrides(t *testing.T) {
	snap, _ := loadFixture(t)
	origin := findResource(t, snap.Resources, "EX-ORIGIN")
	if origin.Active || origin.Description != "An origin, described twice" {
		t.Errorf("EX-ORIGIN = %+v (repeated keys: the last one wins)", origin)
	}
	xs := findService(t, origin, "XRootD origin server")
	if xs.FQDN != "origin-data.example.edu" || *xs.Port != 1095 || xs.PortSource != model.PortFromTopology || xs.URI != "origin-data.example.edu:1095" {
		t.Errorf("origin service = %+v", xs)
	}
	if ps := findService(t, origin, "Pelican origin"); ps.Port != nil || ps.URI != "origin.example.edu" || ps.PortSource != "" {
		t.Errorf("pelican service = %+v", ps)
	}

	psr := findResource(t, snap.Resources, "EX-PS")
	lat := findService(t, psr, "net.perfSONAR.Latency")
	var det map[string]any
	if err := json.Unmarshal(lat.Details, &det); err != nil || det["endpoint"] != "ps-lt.example.edu" {
		t.Errorf("string Details = %s (%v)", lat.Details, err)
	}
	if sq := findService(t, psr, "Squid"); !sq.Hidden || *sq.Port != 3128 {
		t.Errorf("squid = %+v", sq)
	}

	sub := findResource(t, snap.Resources, "EX-SUBMIT")
	ss := findService(t, sub, "Submit Node")
	if !sub.Disabled || !ss.Disabled || ss.FQDN != "login.example.edu" || ss.Port != nil || ss.URI != "osgconnect@login.example.edu/condor" {
		t.Errorf("submit = %+v / %+v", sub, ss)
	}
	if itb := findResource(t, snap.Resources, "EX-ITB"); !itb.Disabled || itb.Production {
		t.Errorf("EX-ITB inherits the group's Disable and Production: %+v", itb)
	}
}

func TestLoadDowntimesVOsProjects(t *testing.T) {
	snap, _ := loadFixture(t)
	if len(snap.Downtimes) != 3 {
		t.Fatalf("downtimes = %+v", snap.Downtimes)
	}
	dt := snap.Downtimes[0]
	if dt.Start != "2026-03-07T08:00:00.000Z" || dt.End != "2026-03-08T08:00:00.000Z" || dt.Created == nil ||
		*dt.Created != "2026-03-01T12:00:00.000Z" || dt.ResourceGroup != "EX-Grid" || !reflect.DeepEqual(dt.Services, []string{"CE"}) {
		t.Errorf("downtime 1001 = %+v", dt)
	}
	if snap.Downtimes[1].Start != "2026-11-19T08:00:00.000Z" || snap.Downtimes[1].End != "2026-12-31T18:30:00.000Z" {
		t.Errorf("downtime 1002 = %+v", snap.Downtimes[1])
	}

	if len(snap.VOs) != 1 || snap.VOs[0].Name != "OSG" || *snap.VOs[0].ID != 30 ||
		!reflect.DeepEqual(snap.VOs[0].FieldsOfScience, []string{"Multi-Science Community", "Physics"}) ||
		snap.VOs[0].Contacts[0].Name != "Victor Manager" {
		t.Errorf("vos = %+v", snap.VOs)
	}
	if len(snap.Projects) != 1 || snap.Projects[0].ID != "42" || snap.Projects[0].PIName != "Pat Investigator" {
		t.Errorf("projects = %+v", snap.Projects)
	}
}

func TestLoadNeedsTopologyDir(t *testing.T) {
	fs := fixtureFS()
	for k := range fs {
		if strings.HasPrefix(k, "topology/") {
			delete(fs, k)
		}
	}
	if _, _, err := Load(fs); err == nil {
		t.Fatal("no error without topology/")
	}
}

func TestSplitAddress(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"Host.Example.org", "host.example.org", 0},
		{"host.example.org.", "host.example.org", 0},
		{"host.example.org:8443", "host.example.org", 8443},
		{"https://host.example.org/path?x", "host.example.org", 0},
		{"htcondor://ce.example.org:9619", "ce.example.org", 9619},
		{"osgconnect@login.example.org/condor", "login.example.org", 0},
		{"[2001:db8::1]:443", "2001:db8::1", 443},
		{"host:99999", "host", 0},
		{"", "", 0},
	}
	for _, c := range cases {
		if h, p := SplitAddress(c.in); h != c.host || p != c.port {
			t.Errorf("SplitAddress(%q) = %q, %d; want %q, %d", c.in, h, p, c.host, c.port)
		}
	}
}

func TestParseDowntimeTime(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Mar 7, 2017 03:00 -0500", "2017-03-07T08:00:00.000Z"},
		{"Mar 7, 2017 03:00 UTC", "2017-03-07T03:00:00.000Z"},
		{"Mar 7, 2017 3:00", "2017-03-07T03:00:00.000Z"},
		{"Mar 7, 2017 15:00 PM UTC", "2017-03-07T15:00:00.000Z"},
		{"Mar  7,  2017 03:00 AM UTC", "2017-03-07T03:00:00.000Z"},
	}
	for _, c := range cases {
		got, err := parseDowntimeTime(c.in)
		if err != nil || got != c.want {
			t.Errorf("parseDowntimeTime(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	if _, err := parseDowntimeTime("2017-03-07"); err == nil {
		t.Error("ISO date accepted")
	}
}

var t0 = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "inventory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestSyncClonesUpdatesAndSkips(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "upstream")
	first := writeRepo(t, src, fixture, t0.Add(-time.Hour))
	d := openDB(t)
	o := Options{RepoURL: src, Branch: DefaultBranch, Dir: filepath.Join(t.TempDir(), "work", "topology"), Now: func() time.Time { return t0 }}

	r, err := Sync(ctx, d, o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Commit != first || r.Skipped || r.Resources != 5 || r.Services != 7 || r.Downtimes != 3 || r.Warnings != 4 {
		t.Errorf("first sync = %+v", r)
	}
	st, err := d.GetTopologyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *st.Commit != first || *st.CommitTime != model.FormatTime(t0.Add(-time.Hour)) || *st.IngestedAt != model.FormatTime(t0) ||
		st.RepoURL != src || len(st.Warnings) != 4 || st.LastError != nil ||
		st.Counts != (model.TopologyCounts{Facilities: 1, Sites: 2, ResourceGroups: 2, Resources: 5, Services: 7, Downtimes: 3, VOs: 1, Projects: 1}) {
		t.Errorf("status = %+v", st)
	}

	if r, err = Sync(ctx, d, o); err != nil || !r.Skipped || r.Commit != first {
		t.Errorf("unchanged sync = %+v, %v", r, err)
	}

	second := writeRepo(t, src, map[string]string{
		"topology/Example University/EX-Other/EX-Broken.yaml": "Resources:\n  EX-FIXED:\n    FQDN: fixed.example.edu\n    Services:\n      Squid: {Description: s}\n",
	}, t0)
	if r, err = Sync(ctx, d, o); err != nil || r.Skipped || r.Commit != second || r.Resources != 6 || r.Warnings != 3 {
		t.Errorf("updated sync = %+v, %v", r, err)
	}
}

func TestSyncFailureKeepsData(t *testing.T) {
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "upstream")
	commit := writeRepo(t, src, fixture, t0)
	d := openDB(t)
	if _, err := Sync(ctx, d, Options{RepoPath: src, Now: func() time.Time { return t0 }}); err != nil {
		t.Fatal(err)
	}
	_, err := Sync(ctx, d, Options{RepoURL: filepath.Join(t.TempDir(), "missing"), Branch: DefaultBranch, Dir: filepath.Join(t.TempDir(), "w")})
	if err == nil {
		t.Fatal("no error for a missing repository")
	}
	if err := d.RecordTopologyError(ctx, err, t0); err != nil {
		t.Fatal(err)
	}
	st, err := d.GetTopologyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *st.Commit != commit || st.Counts.Resources != 5 || st.LastError == nil {
		t.Errorf("status after failure = %+v", st)
	}
	// An empty repository never replaces the stored data.
	empty := filepath.Join(t.TempDir(), "empty")
	writeRepo(t, empty, map[string]string{"topology/services.yaml": "CE: 1\n"}, t0)
	if _, err := Sync(ctx, d, Options{RepoPath: empty}); err == nil || !strings.Contains(err.Error(), "no resources") {
		t.Errorf("empty repository: %v", err)
	}
	if st, _ := d.GetTopologyStatus(ctx); st.Counts.Resources != 5 {
		t.Errorf("data replaced by an empty commit: %+v", st.Counts)
	}
}

// ingested returns a database holding the fixture and three inventory endpoints: one on
// EX-CE1's FQDN, one on the origin's service host, one on an unregistered host, plus one
// with no host name.
func ingested(t *testing.T) *db.DB {
	t.Helper()
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "upstream")
	writeRepo(t, src, fixture, t0)
	d := openDB(t)
	if _, err := Sync(ctx, d, Options{RepoPath: src, Now: func() time.Time { return t0 }}); err != nil {
		t.Fatal(err)
	}
	rec := func(key, address string, hosts []string, ports ...int) model.EndpointRecord {
		r := model.EndpointRecord{
			Key: key, Cluster: "tiger", Namespace: "osg", SourceKind: "Service", SourceName: "x", SourcePath: "p",
			Type: model.TypeLoadBalancer, Address: address, Detail: model.EndpointDetail{Hosts: hosts, Paths: []string{}},
			Backend: model.Backend{Services: []model.ServiceRef{}, Workloads: []model.BackendWorkload{}}, Notes: []string{}, ContextHash: "h",
		}
		for _, p := range ports {
			r.Detail.Ports = append(r.Detail.Ports, model.PortInfo{Port: p, Protocol: "TCP"})
		}
		return r
	}
	_, err := d.UpsertEndpoints(ctx, []model.EndpointRecord{
		rec("tiger/osg/Service/ce/ce", "CE1.example.edu", []string{"ce1.example.edu"}, 9619, 9618),
		rec("tiger/osg/Service/origin/o", "https://origin-data.example.edu:1095/", nil, 1095),
		rec("tiger/osg/Service/alias/a", "ce-alias.example.edu", []string{"ce-alias.example.edu"}),
		rec("tiger/osg/Service/web/w", "https://web.example.edu", []string{"web.example.edu", "*.example.edu"}),
		rec("tiger/osg/Service/lb/l", "(dynamic IP)", nil),
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLinks(t *testing.T) {
	d := ingested(t)
	res, err := Links(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	type got struct{ key, host, resource, match, types string }
	var links []got
	for _, l := range res.Links {
		links = append(links, got{l.EndpointKey, l.Host, l.Resource, l.Match, strings.Join(l.ServiceTypes, ",")})
		if l.EndpointKey == "tiger/osg/Service/ce/ce" && !reflect.DeepEqual(l.Ports, []int{9619}) {
			t.Errorf("ce ports = %v", l.Ports)
		}
		if l.EndpointKey == "tiger/osg/Service/origin/o" && !reflect.DeepEqual(l.Ports, []int{1095}) {
			t.Errorf("origin ports = %v", l.Ports)
		}
	}
	slices.SortFunc(links, func(a, b got) int { return strings.Compare(a.key, b.key) })
	want := []got{
		{"tiger/osg/Service/alias/a", "ce-alias.example.edu", "EX-CE1", model.MatchAlias, "CE"},
		{"tiger/osg/Service/ce/ce", "ce1.example.edu", "EX-CE1", model.MatchFQDN, "CE"},
		{"tiger/osg/Service/origin/o", "origin-data.example.edu", "EX-ORIGIN", model.MatchService, "XRootD origin server"},
	}
	if !reflect.DeepEqual(links, want) {
		t.Errorf("links = %+v\nwant %+v", links, want)
	}
	if len(res.Unmatched) != 1 || res.Unmatched[0].EndpointKey != "tiger/osg/Service/web/w" ||
		!reflect.DeepEqual(res.Unmatched[0].Hosts, []string{"web.example.edu"}) {
		t.Errorf("unmatched = %+v", res.Unmatched)
	}
	if res.Source.Commit == nil {
		t.Error("no source commit")
	}
}

func TestServices(t *testing.T) {
	d := ingested(t)
	ctx := context.Background()
	yes, no := true, false
	cases := []struct {
		name string
		f    ServiceFilter
		want []string // resource/type
	}{
		{"all visible", ServiceFilter{}, []string{"EX-CE1/CE", "EX-ITB/CE", "EX-ORIGIN/Pelican origin", "EX-ORIGIN/XRootD origin server",
			"EX-PS/net.perfSONAR.Latency", "EX-SUBMIT/Submit Node"}},
		{"hidden too", ServiceFilter{Type: "squid", IncludeHidden: true}, []string{"EX-PS/Squid"}},
		{"type", ServiceFilter{Type: "ce"}, []string{"EX-CE1/CE", "EX-ITB/CE"}},
		{"vo", ServiceFilter{VO: "ligo"}, []string{"EX-CE1/CE"}},
		{"site", ServiceFilter{Site: "EX-Other"}, []string{"EX-ITB/CE"}},
		{"active", ServiceFilter{Active: &no}, []string{"EX-ORIGIN/Pelican origin", "EX-ORIGIN/XRootD origin server"}},
		{"enabled CEs", ServiceFilter{Type: "CE", Disabled: &no, Active: &yes}, []string{"EX-CE1/CE"}},
		{"host", ServiceFilter{Host: "login"}, []string{"EX-SUBMIT/Submit Node"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := Services(ctx, d, c.f, 0)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range res.Services {
				got = append(got, s.Resource+"/"+s.ServiceType)
			}
			if !reflect.DeepEqual(got, c.want) || res.Total != len(c.want) {
				t.Errorf("got %v (total %d), want %v", got, res.Total, c.want)
			}
		})
	}
	res, err := Services(ctx, d, ServiceFilter{}, 2)
	if err != nil || len(res.Services) != 2 || res.Total != 6 || res.Types["CE"] != 2 {
		t.Errorf("limited = %+v, %v", res, err)
	}
}

func TestDowntimes(t *testing.T) {
	d := ingested(t)
	ctx := context.Background()
	cases := []struct {
		f    DowntimeFilter
		want []string // id/timeframe
	}{
		{DowntimeFilter{}, []string{"1003/future", "1002/current"}},
		{DowntimeFilter{When: "current"}, []string{"1002/current"}},
		{DowntimeFilter{When: "future"}, []string{"1003/future"}},
		{DowntimeFilter{When: "past"}, []string{"1001/past"}},
		{DowntimeFilter{When: "all"}, []string{"1003/future", "1002/current", "1001/past"}},
		{DowntimeFilter{When: "all", Resource: "ex-origin"}, []string{"1003/future"}},
		{DowntimeFilter{When: "all", Host: "CE-ALIAS.example.edu"}, []string{"1002/current", "1001/past"}},
		{DowntimeFilter{When: "all", Site: "EX-Other"}, nil},
	}
	for _, c := range cases {
		res, err := Downtimes(ctx, d, c.f, t0, 0)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, dt := range res.Downtimes {
			got = append(got, dt.ID+"/"+dt.Timeframe)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%+v: got %v, want %v", c.f, got, c.want)
		}
	}
	if _, err := Downtimes(ctx, d, DowntimeFilter{When: "soon"}, t0, 0); !errors.Is(err, ErrBadWhen) {
		t.Errorf("bad when: %v", err)
	}
}

func TestResource(t *testing.T) {
	d := ingested(t)
	ctx := context.Background()
	for _, key := range []string{"EX-CE1", "ex-ce1", "ce-alias.example.edu", "ce1-sam.example.edu", "CE1.EXAMPLE.EDU."} {
		res, err := Resource(ctx, d, key, t0)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if res.Resource.Name != "EX-CE1" {
			t.Errorf("%s: got %s", key, res.Resource.Name)
		}
		if len(res.Downtimes) != 2 || res.Downtimes[0].Timeframe != model.TimeframeCurrent || res.Downtimes[1].Timeframe != model.TimeframePast {
			t.Errorf("%s: downtimes %+v", key, res.Downtimes)
		}
		if len(res.InventoryEndpoints) != 2 {
			t.Errorf("%s: inventory endpoints %+v", key, res.InventoryEndpoints)
		}
	}
	if _, err := Resource(ctx, d, "nope.example.edu", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

func TestSearch(t *testing.T) {
	d := ingested(t)
	ctx := context.Background()
	res, err := Search(ctx, d, "example CE", 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.Resources.Total != 3 || !res.Resources.Truncated || len(res.Resources.Rows) != 1 || res.Resources.Rows[0].Name != "EX-CE1" {
		t.Errorf("resources = %+v", res.Resources)
	}
	res, err = Search(ctx, d, "madison", 10)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sites.Total != 1 || res.Resources.Total != 0 {
		t.Errorf("madison: sites %+v resources %+v", res.Sites, res.Resources)
	}
	res, err = Search(ctx, d, "investigator", 10)
	if err != nil || res.Projects.Total != 1 || res.VOs.Total != 0 {
		t.Errorf("investigator: %+v, %v", res.Projects, err)
	}
	res, err = Search(ctx, d, "", 100)
	if err != nil || res.Resources.Total != 5 || res.Facilities.Total != 1 || res.VOs.Total != 1 || res.ResourceGroups.Total != 2 {
		t.Errorf("everything: %+v, %v", res, err)
	}
}

func TestRegisteredServices(t *testing.T) {
	d := ingested(t)
	all, err := d.RegisteredServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 7 {
		t.Fatalf("services = %d", len(all))
	}
	s := all[slices.IndexFunc(all, func(s model.TopologyService) bool { return s.ServiceType == "Submit Node" })]
	want := model.TopologyService{
		Resource: "EX-SUBMIT", ResourceGroup: "EX-Grid", Site: "EX-CHTC", Facility: "Example University", ServiceType: "Submit Node",
		FQDN: "login.example.edu", URI: "osgconnect@login.example.edu/condor", Active: true, Disabled: true, Production: true,
		Description: "OSG submit", ResourceFQDN: "submit.example.edu", VOs: []string{},
		Details: json.RawMessage(`{"uri_override":"osgconnect@login.example.edu/condor"}`),
		File:    "topology/Example University/EX-CHTC/EX-Grid.yaml",
	}
	if !reflect.DeepEqual(s, want) {
		t.Errorf("submit service = %+v\nwant %+v", s, want)
	}
}
