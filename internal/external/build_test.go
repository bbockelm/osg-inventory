package external

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func svc(resource, typ, host string, mods ...func(*model.TopologyService)) model.TopologyService {
	s := model.TopologyService{
		Resource: resource, ResourceGroup: resource + "-RG", Site: "Site-" + resource, Facility: "Example University", ServiceType: typ,
		FQDN: host, ResourceFQDN: host, Active: true, Production: true, File: "topology/Example University/" + resource + ".yaml",
	}
	for _, m := range mods {
		m(&s)
	}
	return s
}

func port(p int, source string) func(*model.TopologyService) {
	return func(s *model.TopologyService) { s.Port, s.PortSource = &p, source }
}

func obs(source, service, host string, p int, name string, sw ...string) model.ServiceObservation {
	o := model.ServiceObservation{
		Source: source, FQDN: host, Port: p, Service: service, Name: name, Attrs: map[string]string{},
		FirstSeen: "2026-11-01T00:00:00.000Z", LastSeen: model.FormatTime(now.Add(-time.Hour)), Current: true,
	}
	for i := 0; i+1 < len(sw); i += 2 {
		o.Software = append(o.Software, model.AdvertisedSoftware{Name: sw[i], Version: sw[i+1]})
	}
	return o
}

func byKey(t *testing.T, eps []Endpoint) map[string]Endpoint {
	t.Helper()
	m := map[string]Endpoint{}
	for _, e := range eps {
		if _, dup := m[e.Record.Key]; dup {
			t.Fatalf("duplicate key %s", e.Record.Key)
		}
		m[e.Record.Key] = e
	}
	return m
}

func keysOf(eps []Endpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.Record.Key)
	}
	return out
}

// matchingFixture builds the endpoints of a Topology and observation mix that exercises each
// matching rule.
func matchingFixture(t *testing.T) ([]Endpoint, map[string]Endpoint) {
	t.Helper()
	alma := "AlmaLinux9"
	ceObs := obs("ce", "htcondor-ce", "ce1.example.org", 9619, "ce1.example.org", "htcondor-ce", "25.7.0", "htcondor", "25.15.16")
	ceObs.OS = &alma
	ceObs.Attrs["resource"] = "EX-CE1"
	// The CE ad names its resource; Topology registers it under an alias host.
	ceByName := svc("EX-CE1", "CE", "ce1-alias.example.org", port(9619, model.PortConventional))
	// Two origins on one host: matched by the port Topology gives.
	o1 := obs("pelican", "origin", "multi.example.org", 8443, "A_ORIGIN", "pelican", "7.27.2")
	o1.Attrs["url"] = "https://multi.example.org:8443"
	o2 := obs("pelican", "origin", "multi.example.org", 8444, "B_ORIGIN", "pelican", "7.27.2")
	o2.Attrs["url"] = "https://multi.example.org:8444"
	o2.Attrs["healthStatus"] = "OK"
	originByPort := svc("EX-ORIGIN-B", "XRootD origin server", "multi.example.org", port(8444, model.PortFromTopology))
	// One observation on a host: every service of its role there joins it, Pelican type first.
	cache := obs("pelican", "cache", "cache.example.org", 8443, "SOMETHING_ELSE", "pelican", "26.0.2")
	cacheX := svc("EX-CACHE-X", "XRootD cache server", "cache.example.org", port(8000, model.PortConventional))
	cacheP := svc("EX-CACHE-P", "Pelican cache", "cache.example.org")
	// Not in Topology.
	ap := obs("ospool", "schedd", "ap.example.edu", 9618, "ap.example.edu", "htcondor", "25.0.12")
	// Topology only.
	squid := svc("EX-SQUID", "Squid", "squid.example.org", port(3128, model.PortConventional))
	ce2 := svc("EX-CE2", "CE", "ce2.example.org", port(9619, model.PortConventional))
	// Topology services outside the roles, or not live, are left out.
	perf := svc("EX-PERF", "net.perfSONAR.Latency", "perf.example.org")
	inactive := svc("EX-OLD", "CE", "old.example.org", port(9619, model.PortConventional), func(s *model.TopologyService) { s.Active = false })
	hidden := svc("EX-HIDDEN", "Squid", "hidden.example.org", func(s *model.TopologyService) { s.Hidden = true })
	disabledObserved := svc("EX-GONE", "Submit Node", "gone.example.edu", port(9618, model.PortConventional), func(s *model.TopologyService) { s.Disabled = true })
	goneObs := obs("ospool", "schedd", "gone.example.edu", 9618, "gone.example.edu", "htcondor", "24.0.1")
	// An observation the latest poll missed long ago is dropped.
	stale := obs("pelican", "origin", "stale.example.org", 8443, "STALE", "pelican", "7.0.0")
	stale.Current, stale.LastSeen = false, model.FormatTime(now.Add(-48*time.Hour))
	recent := obs("pelican", "origin", "recent.example.org", 8443, "RECENT", "pelican", "7.0.0")
	recent.Current = false

	eps := Build(
		[]model.TopologyService{ceByName, originByPort, cacheX, cacheP, squid, ce2, perf, inactive, hidden, disabledObserved},
		[]model.ServiceObservation{ceObs, o1, o2, cache, ap, goneObs, stale, recent},
		"c0ffee", now)
	return eps, byKey(t, eps)
}

func TestBuildMatching(t *testing.T) {
	eps, _ := matchingFixture(t)
	want := []string{
		"external/ap/ap.example.edu", "external/ap/gone.example.edu", "external/cache/cache.example.org", "external/ce/ce1.example.org",
		"external/ce/ce2.example.org", "external/origin/multi.example.org:8443", "external/origin/multi.example.org:8444",
		"external/origin/recent.example.org", "external/squid/squid.example.org",
	}
	if k := keysOf(eps); !slices.Equal(k, want) {
		t.Fatalf("keys = %q\nwant %q", k, want)
	}
}

func TestBuildCE(t *testing.T) {
	_, got := matchingFixture(t)
	ce := got["external/ce/ce1.example.org"]
	r := ce.Record
	if r.Origin != model.OriginExternal || r.Cluster != "external" || r.Namespace != "Site-EX-CE1" || r.SourceKind != "CE" ||
		r.SourceName != "EX-CE1" || r.SourcePath != "topology/Example University/EX-CE1.yaml" || r.Type != model.TypeHost ||
		r.Address != "ce1.example.org:9619" || !ce.Registered || !ce.Observed {
		t.Errorf("ce record = %+v", r)
	}
	if r.Detail.Topology == nil || r.Detail.Topology.Commit != "c0ffee" || len(r.Detail.Topology.Services) != 1 ||
		r.Detail.Observed == nil || *r.Detail.Observed.OS != "AlmaLinux9" || r.Detail.Observed.Attrs["resource"] != "EX-CE1" {
		t.Errorf("ce detail = %+v %+v", r.Detail.Topology, r.Detail.Observed)
	}
	if len(ce.Components) != 2 || ce.Components[0].Name != "htcondor-ce" || *ce.Components[0].Version != "25.7.0" ||
		ce.Components[0].Container != "htcondor-ce" || ce.Components[0].Confidence != model.ConfidenceHigh ||
		!strings.Contains(ce.Components[0].Evidence, "HTCondorCEVersion") || !strings.Contains(ce.Components[1].Evidence, "CondorVersion") {
		t.Errorf("ce components = %+v", ce.Components)
	}
	if ce.Summary != "Advertised to the HTCondor-CE collector: htcondor-ce 25.7.0, htcondor 25.15.16." {
		t.Errorf("ce summary = %q", ce.Summary)
	}
}

func TestBuildOrigins(t *testing.T) {
	_, got := matchingFixture(t)
	b := got["external/origin/multi.example.org:8444"]
	if !b.Registered || b.Record.SourceName != "EX-ORIGIN-B" || b.Record.SourceKind != "XRootD origin server" ||
		!b.Record.Detail.TLS || b.Record.Detail.Ports[0] != (model.PortInfo{Port: 8444, Protocol: "TCP", Name: PortNameHTTPS}) {
		t.Errorf("origin B = %+v", b.Record)
	}
	if _, has := b.Record.Detail.Observed.Attrs["healthStatus"]; has {
		t.Error("volatile attribute kept")
	}
	if a := got["external/origin/multi.example.org:8443"]; a.Registered || a.Record.Namespace != NamespaceUnregistered ||
		a.Record.SourceKind != "Pelican origin" || a.Record.SourceName != "A_ORIGIN" || a.Record.SourcePath != "observe:pelican" {
		t.Errorf("origin A = %+v", a.Record)
	}
}

func TestBuildOthers(t *testing.T) {
	_, got := matchingFixture(t)
	c := got["external/cache/cache.example.org"].Record
	if c.SourceKind != "Pelican cache" || c.SourceName != "EX-CACHE-P" || len(c.Detail.Topology.Services) != 2 ||
		c.Address != "cache.example.org:8443" || c.Detail.TLS {
		t.Errorf("cache = %+v", c)
	}

	if a := got["external/ap/ap.example.edu"].Record; a.Namespace != NamespaceUnregistered || a.SourceKind != "Access Point" {
		t.Errorf("ap = %+v", a)
	}
	if g := got["external/ap/gone.example.edu"].Record; len(g.Notes) != 1 || !strings.Contains(g.Notes[0], "disabled") {
		t.Errorf("disabled but observed: notes = %q", g.Notes)
	}
	if s := got["external/squid/squid.example.org"]; s.Observed || s.Record.Address != "squid.example.org:3128" ||
		s.Record.Detail.Observed != nil || s.Components != nil {
		t.Errorf("squid = %+v", s)
	}
}

func TestBuildKeysStable(t *testing.T) {
	// A Topology-only service keeps its key when observe first sees it on another port.
	reg := []model.TopologyService{svc("EX-ORIGIN", "Pelican origin", "origin.example.org")}
	before := Build(reg, nil, "c1", now)
	o := obs("pelican", "origin", "origin.example.org", 8443, "EX-ORIGIN", "pelican", "7.27.2")
	after := Build(reg, []model.ServiceObservation{o}, "c2", now)
	if len(before) != 1 || len(after) != 1 || before[0].Record.Key != after[0].Record.Key || before[0].Record.Key != "external/origin/origin.example.org" {
		t.Errorf("keys %q -> %q", keysOf(before), keysOf(after))
	}
	if before[0].Record.Address != "origin.example.org" || after[0].Record.Address != "origin.example.org:8443" {
		t.Errorf("addresses %q -> %q", before[0].Record.Address, after[0].Record.Address)
	}
	// So does an observed service when it is registered.
	unreg := Build(nil, []model.ServiceObservation{o}, "", now)
	if unreg[0].Record.Key != after[0].Record.Key {
		t.Errorf("registering changed the key: %q -> %q", unreg[0].Record.Key, after[0].Record.Key)
	}
}

func TestContextHashIgnoresVolatileFields(t *testing.T) {
	reg := []model.TopologyService{svc("EX-CE", "CE", "ce.example.org", port(9619, model.PortConventional))}
	o := obs("ce", "htcondor-ce", "ce.example.org", 9619, "ce.example.org", "htcondor-ce", "25.7.0")
	a := Build(reg, []model.ServiceObservation{o}, "c1", now)[0].Record
	o.LastSeen = model.FormatTime(now)
	o.Software[0].Version = "25.8.0"
	b := Build(reg, []model.ServiceObservation{o}, "c2", now)[0].Record
	if a.ContextHash == "" || a.ContextHash != b.ContextHash {
		t.Errorf("context hash moved with last seen, commit or software: %s -> %s", a.ContextHash, b.ContextHash)
	}
	alma := "AlmaLinux9"
	o.OS = &alma
	if c := Build(reg, []model.ServiceObservation{o}, "c2", now)[0].Record; c.ContextHash == a.ContextHash {
		t.Error("context hash ignores the OS")
	}
}
