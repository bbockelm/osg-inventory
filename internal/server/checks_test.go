package server

import (
	"context"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

// saveCheck stores a live check result for an endpoint of the dbtest fixture.
func saveCheck(t *testing.T, d *db.DB, subject string, r model.LiveCheckResult) {
	t.Helper()
	b, err := model.MarshalJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.SaveLiveCheck(context.Background(), db.LiveCheckRecord{
		LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: subject, Host: r.Host, Port: r.Port},
		Probe:        r.Probe, Status: r.Status, ResultJSON: string(b), Hash: string(b),
	}, dbtest.T0)
	if err != nil {
		t.Fatal(err)
	}
}

func TestChecksAPI(t *testing.T) {
	d, file := dbtest.Open(t)
	dbtest.Build(t, d)
	yes := true
	saveCheck(t, d, dbtest.KeyConfirmed, model.LiveCheckResult{
		Host: "a.example.org", Port: 443, Probe: model.ProbeTLS, Status: model.CheckOK,
		DNS: model.LiveDNS{A: []string{"128.104.1.1"}, AAAA: []string{}},
		TLS: &model.LiveTLS{Version: "TLS 1.2", SANs: []string{"a.example.org"}, ChainValid: true, HostnameMatch: true,
			NotAfter: model.FormatTime(dbtest.T0.Add(10 * 24 * time.Hour)), TLS10: &yes, TLS11: &yes},
	})
	saveCheck(t, d, dbtest.KeyNginx, model.LiveCheckResult{
		Host: "e.example.org", Port: 443, Probe: model.ProbeHTTPS, Status: model.CheckUnreachable, Error: "timeout",
		DNS: model.LiveDNS{A: []string{"128.104.1.2"}, AAAA: []string{}},
	})
	f := &fixture{t: t, file: file, reader: db.NewReader(file)}
	t.Cleanup(func() { _ = f.reader.Close() })
	f.srv = New(Options{DB: f.reader, Logger: quiet(), Now: func() time.Time { return dbtest.T0 }})

	res, body := f.get("/api/checks")
	eq(t, "status", res.Code, 200)
	rep := decode[model.LiveCheckReport](t, body)
	eq(t, "total", rep.Total, 2)
	eq(t, "counts", []int{rep.Counts[model.FindingCertExpiring], rep.Counts[model.FindingLegacyTLS], rep.Counts[model.FindingUnreachable]}, []int{1, 1, 1})
	eq(t, "first", []any{rep.Checks[0].Subject, rep.Checks[0].Address, rep.Checks[0].Findings},
		[]any{dbtest.KeyConfirmed, "https://a.example.org", []string{model.FindingCertExpiring, model.FindingLegacyTLS}})
	eq(t, "lastRun", rep.LastRun == nil, true)

	_, body = f.get("/api/checks?finding=unreachable")
	rep = decode[model.LiveCheckReport](t, body)
	eq(t, "unreachable", []any{rep.Matched, rep.Checks[0].Subject}, []any{1, dbtest.KeyNginx})
	_, body = f.get("/api/checks?days=5")
	rep = decode[model.LiveCheckReport](t, body)
	eq(t, "days=5", []any{rep.ExpiringDays, rep.Counts[model.FindingCertExpiring]}, []any{5, 0})
	_, body = f.get("/api/checks?endpoint=e.example")
	eq(t, "endpoint filter", decode[model.LiveCheckReport](t, body).Matched, 1)

	for _, q := range []string{"finding=nope", "status=nope", "days=0", "days=x"} {
		if res, _ := f.get("/api/checks?" + q); res.Code != 400 {
			t.Errorf("%s: status %d", q, res.Code)
		}
	}
	if res := f.do("POST", "/api/checks"); res.Code != 405 {
		t.Errorf("POST: %d", res.Code)
	}
}

func TestChecksAPINoData(t *testing.T) {
	f := newFixture(t, false)
	res, _ := f.get("/api/checks")
	eq(t, "status", res.Code, 503)
}
