package livecheck

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/external"
	"github.com/djw8605/osg-inventory/internal/model"
)

func TestExternalTargets(t *testing.T) {
	ext := func(host string, ports ...model.PortInfo) *model.EndpointRecord {
		r := endpoint("external/x/"+host, host+":1", model.TypeHost, ports...)
		r.Origin, r.Detail.Hosts = model.OriginExternal, []string{host}
		return &r
	}
	cases := []struct {
		name string
		ep   *model.EndpointRecord
		want []Target
	}{
		{"pelican https", ext("origin.example.org", model.PortInfo{Port: 8443, Protocol: "TCP", Name: external.PortNameHTTPS}),
			[]Target{{Host: "origin.example.org", Port: 8443, Probe: model.ProbeHTTPS}}},
		// 8443 or 443 named by role, not https: TCP only (no TLS sent to a service not known to speak it).
		{"ce", ext("CE.example.org", model.PortInfo{Port: 9619, Protocol: "TCP", Name: "ce"}),
			[]Target{{Host: "ce.example.org", Port: 9619, Probe: model.ProbeTCP}}},
		{"squid", ext("squid.example.org", model.PortInfo{Port: 3128, Protocol: "TCP", Name: "squid"}),
			[]Target{{Host: "squid.example.org", Port: 3128, Probe: model.ProbeTCP}}},
		{"xrootd on 443 by role", ext("x.example.org", model.PortInfo{Port: 443, Protocol: "TCP", Name: "xrootd"}),
			[]Target{{Host: "x.example.org", Port: 443, Probe: model.ProbeTCP}}},
		{"no port", ext("cache.example.org"), []Target{{Host: "cache.example.org", Probe: model.ProbeDNS}}},
		{"no host", ext("(unknown host)"), nil},
	}
	for _, c := range cases {
		if got := TargetsFor(c.ep); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: targets = %+v, want %+v", c.name, got, c.want)
		}
	}
}

func result(status string, tlsVersion string, server string) *model.LiveCheckResult {
	r := &model.LiveCheckResult{Host: "origin.example.org", Port: 8443, Probe: model.ProbeHTTPS, Status: status}
	if tlsVersion != "" {
		r.TLS = &model.LiveTLS{Version: tlsVersion, ChainValid: true, HostnameMatch: true, NotAfter: "2027-06-01T00:00:00.000Z"}
		r.HTTP = &model.LiveHTTP{Status: 200, Headers: map[string]string{"Server": server}}
	}
	return r
}

func TestCompareResults(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	js := func(r *model.LiveCheckResult) string {
		b, err := model.MarshalJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ok := result(model.CheckOK, "TLS 1.3", "nginx")
	// Same status and findings: not a change even though the result differs.
	other := result(model.CheckOK, "TLS 1.2", "nginx")
	if c := CompareResults(js(ok), other, now); c != nil {
		t.Errorf("same findings: %+v", c)
	}
	c := CompareResults(js(ok), result(model.CheckUnreachable, "", ""), now)
	if c == nil || c.Summary != "live check origin.example.org:8443 (https): status ok -> unreachable; new unreachable" ||
		len(c.Changes) != 2 || c.Changes[0].Field != "status" || string(c.Changes[1].Before) != `[]` || string(c.Changes[1].After) != `["unreachable"]` {
		t.Errorf("unreachable: %+v", c)
	}
	c = CompareResults(js(ok), result(model.CheckOK, "TLS 1.3", "nginx/1.25.3"), now)
	if c == nil || c.Summary != "live check origin.example.org:8443 (https): new version_header" || len(c.Changes) != 1 {
		t.Errorf("version header: %+v", c)
	}
	c = CompareResults(js(result(model.CheckOK, "TLS 1.3", "nginx/1.25.3")), ok, now)
	if c == nil || c.Summary != "live check origin.example.org:8443 (https): cleared version_header" {
		t.Errorf("version header gone: %+v", c)
	}
	// A stored result from before no_hsts was dropped: a missing HSTS header is no change.
	noHSTS := result(model.CheckOK, "TLS 1.3", "nginx")
	if c := CompareResults(js(noHSTS), ok, now); c != nil {
		t.Errorf("missing HSTS gave a change: %+v", c)
	}
	if CompareResults("not json", ok, now) != nil {
		t.Error("an unreadable stored result gave a change")
	}
}

func TestCheckChangedEvents(t *testing.T) {
	ctx := context.Background()
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	now := dbtest.T0.Add(time.Hour)
	save := func(r *model.LiveCheckResult, at time.Time) bool {
		t.Helper()
		b, err := model.MarshalJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		changed, err := d.SaveLiveCheck(ctx, db.LiveCheckRecord{
			LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: dbtest.KeyConfirmed, Host: r.Host, Port: r.Port},
			Probe:        r.Probe, Status: r.Status, ResultJSON: string(b), Hash: string(b),
			Compare: func(prev string) *db.LiveCheckChange { return CompareResults(prev, r, at) },
		}, at)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	list := func() []model.ChangeEvent {
		res, err := d.ListChanges(ctx, db.ChangeQuery{Kinds: []string{model.EventCheckChanged}, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return res.Changes
	}
	if !save(result(model.CheckOK, "TLS 1.3", "max-age=1"), now) || len(list()) != 0 {
		t.Fatal("a first result recorded an event")
	}
	if !save(result(model.CheckOK, "TLS 1.2", "max-age=1"), now.Add(time.Hour)) || len(list()) != 0 {
		t.Fatal("a result with the same findings recorded an event")
	}
	save(result(model.CheckUnreachable, "", ""), now.Add(2*time.Hour))
	evs := list()
	if len(evs) != 1 || evs[0].EndpointKey != dbtest.KeyConfirmed || evs[0].EndpointID == nil || evs[0].Source != model.EventSourceLiveCheck ||
		evs[0].SourceRef != "origin.example.org:8443/https" || evs[0].At != model.FormatTime(now.Add(2*time.Hour)) {
		t.Errorf("events = %+v", evs)
	}
	if save(result(model.CheckUnreachable, "", ""), now.Add(3*time.Hour)) || len(list()) != 1 {
		t.Error("an unchanged result recorded an event")
	}
}
