package mcp

import (
	"context"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

func TestExposureChecks(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	ctx := context.Background()
	for i, key := range []string{dbtest.KeyConfirmed, dbtest.KeyNoVersion, dbtest.KeyUnverified} {
		r := model.LiveCheckResult{
			Host: "h.example.org", Port: 443 + i, Probe: model.ProbeHTTPS, Status: model.CheckOK,
			DNS: model.LiveDNS{A: []string{}, AAAA: []string{}},
			TLS: &model.LiveTLS{Version: "TLS 1.3", SANs: []string{}, ChainValid: true, HostnameMatch: true,
				NotAfter: model.FormatTime(dbtest.T0.Add(time.Duration(i*40) * 24 * time.Hour))},
			HTTP: &model.LiveHTTP{URL: "https://h.example.org/", Status: 200, Headers: map[string]string{"Server": "nginx/1.25.3"}, HSTS: "max-age=1"},
		}
		b, err := model.MarshalJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.SaveLiveCheck(ctx, db.LiveCheckRecord{
			LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: key, Host: r.Host, Port: r.Port},
			Probe:        r.Probe, Status: r.Status, ResultJSON: string(b), Hash: string(b),
		}, dbtest.T0); err != nil {
			t.Fatal(err)
		}
	}
	c := connect(t, fixed(d))

	res := c.call("exposure_checks", nil)
	if res.isError || res.body["total"] != 3.0 || res.body["lastRun"] != nil {
		t.Fatalf("all: %s", res.text)
	}
	counts := res.body["counts"].(map[string]any)
	if counts["cert_expired"] != 1.0 || counts["cert_expiring"] != 0.0 || counts["version_header"] != 3.0 {
		t.Errorf("counts %v", counts)
	}

	res = c.call("exposure_checks", map[string]any{"finding": "cert_expiring", "days": 90})
	checks := res.body["checks"].([]any)
	if len(checks) != 2 || checks[0].(map[string]any)["subject"] != dbtest.KeyNoVersion {
		t.Errorf("expiring in 90 days: %s", res.text)
	}

	res = c.call("exposure_checks", map[string]any{"limit": 1})
	if res.body["truncated"] != true || len(res.body["checks"].([]any)) != 1 || res.body["matched"] != 3.0 {
		t.Errorf("limit: %s", res.text)
	}

	if res = c.call("exposure_checks", map[string]any{"finding": "bogus"}); !res.isError {
		t.Errorf("bogus finding accepted: %s", res.text)
	}
}
