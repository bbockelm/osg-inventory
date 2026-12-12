package mcp

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/livecheck"
	"github.com/djw8605/osg-inventory/internal/model"
)

// saveCheck stores r as the live check of the endpoint key at T0.
func saveCheck(t *testing.T, d *db.DB, key string, r model.LiveCheckResult) {
	t.Helper()
	b, err := model.MarshalJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SaveLiveCheck(context.Background(), db.LiveCheckRecord{
		LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: key, Host: r.Host, Port: r.Port},
		Probe:        r.Probe, Status: r.Status, ResultJSON: string(b), Hash: string(b),
	}, dbtest.T0); err != nil {
		t.Fatal(err)
	}
}

func TestExposureChecks(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	for i, key := range []string{dbtest.KeyConfirmed, dbtest.KeyNoVersion, dbtest.KeyUnverified} {
		saveCheck(t, d, key, model.LiveCheckResult{
			Host: "h.example.org", Port: 443 + i, Probe: model.ProbeHTTPS, Status: model.CheckOK,
			DNS: model.LiveDNS{A: []string{}, AAAA: []string{}},
			TLS: &model.LiveTLS{Version: "TLS 1.3", SANs: []string{}, ChainValid: true, HostnameMatch: true,
				NotAfter: model.FormatTime(dbtest.T0.Add(time.Duration(i*40) * 24 * time.Hour))},
			HTTP: &model.LiveHTTP{URL: "https://h.example.org/", Status: 200, Headers: map[string]string{"Server": "nginx/1.25.3"}, HSTS: "max-age=1"},
		})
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

// findingCase is a live check result with one finding, and what its compact row keeps.
type findingCase struct {
	finding string
	result  model.LiveCheckResult
	want    string
}

// findingCases has one case per finding (and one with none), each on its own port of
// h.example.org.
func findingCases() []findingCase {
	okTLS := func(mod func(*model.LiveTLS)) *model.LiveTLS {
		f := false
		tl := &model.LiveTLS{Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", Subject: "CN=h.example.org", SANs: []string{"h.example.org"},
			Issuer: "CN=Example CA", NotBefore: "2026-01-01T00:00:00.000Z", NotAfter: "2027-06-01T00:00:00.000Z", ChainValid: true,
			HostnameMatch: true, TLS10: &f, TLS11: &f}
		if mod != nil {
			mod(tl)
		}
		return tl
	}
	okHTTP := func(mod func(*model.LiveHTTP)) *model.LiveHTTP {
		h := &model.LiveHTTP{URL: "https://h.example.org/", Status: 200, FinalStatus: 200, Headers: map[string]string{"Server": "nginx"}, HSTS: "max-age=1"}
		if mod != nil {
			mod(h)
		}
		return h
	}
	dns := model.LiveDNS{A: []string{"192.0.2.1"}, AAAA: []string{}}
	https := func(status string, tl *model.LiveTLS, h *model.LiveHTTP) model.LiveCheckResult {
		return model.LiveCheckResult{Probe: model.ProbeHTTPS, Status: status, IP: "192.0.2.1", DNS: dns, TLS: tl, HTTP: h}
	}
	return []findingCase{
		{"", https(model.CheckOK, okTLS(nil), okHTTP(nil)), `{}`},
		{model.FindingDNSError, model.LiveCheckResult{Probe: model.ProbeHTTPS, Status: model.CheckDNSError,
			DNS: model.LiveDNS{A: []string{}, AAAA: []string{}, Error: "no such host"}}, `{"dns":{"error":"no such host"}}`},
		{model.FindingNotPublic, model.LiveCheckResult{Probe: model.ProbeHTTPS, Status: model.CheckNotPublic,
			DNS: model.LiveDNS{CNAME: "internal.example.org", A: []string{"10.0.0.1"}, AAAA: []string{"fd00::1"}}},
			`{"dns":{"cname":"internal.example.org","a":["10.0.0.1"],"aaaa":["fd00::1"]}}`},
		{model.FindingUnreachable, model.LiveCheckResult{Probe: model.ProbeHTTPS, Status: model.CheckUnreachable, IP: "192.0.2.1",
			Error: "connection refused", DNS: dns}, `{"ip":"192.0.2.1","error":"connection refused"}`},
		{model.FindingTLSError, https(model.CheckTLSError, &model.LiveTLS{Error: "tls alert: handshake failure", SANs: []string{}}, nil),
			`{"tls":{"error":"tls alert: handshake failure"}}`},
		{model.FindingHTTPError, https(model.CheckHTTPError, okTLS(nil), &model.LiveHTTP{URL: "https://h.example.org/", Error: "timeout", Headers: map[string]string{}}),
			`{"http":{"url":"https://h.example.org/","error":"timeout"}}`},
		{model.FindingCertExpired, https(model.CheckOK, okTLS(func(tl *model.LiveTLS) { tl.NotAfter = "2026-11-01T00:00:00.000Z" }), okHTTP(nil)),
			`{"tls":{"subject":"CN=h.example.org","issuer":"CN=Example CA","notAfter":"2026-11-01T00:00:00.000Z"}}`},
		{model.FindingCertExpiring, https(model.CheckOK, okTLS(func(tl *model.LiveTLS) { tl.NotAfter = "2026-12-01T00:00:00.000Z" }), okHTTP(nil)),
			`{"tls":{"subject":"CN=h.example.org","issuer":"CN=Example CA","notAfter":"2026-12-01T00:00:00.000Z"}}`},
		{model.FindingCertUntrusted, https(model.CheckOK, okTLS(func(tl *model.LiveTLS) { tl.ChainValid, tl.ChainError = false, "x509: unknown authority" }), okHTTP(nil)),
			`{"tls":{"subject":"CN=h.example.org","issuer":"CN=Example CA","chainError":"x509: unknown authority"}}`},
		{model.FindingCertNameWrong, https(model.CheckOK, okTLS(func(tl *model.LiveTLS) { tl.HostnameMatch, tl.SANs = false, []string{"other.example.org"} }), okHTTP(nil)),
			`{"tls":{"subject":"CN=h.example.org","sans":["other.example.org"]}}`},
		{model.FindingLegacyTLS, https(model.CheckOK, okTLS(func(tl *model.LiveTLS) { tl.TLS10 = model.Ptr(true) }), okHTTP(nil)),
			`{"tls":{"version":"TLS 1.3","tls10":true,"tls11":false}}`},
		{model.FindingOldTLS, https(model.CheckOK, okTLS(func(tl *model.LiveTLS) { tl.Version = "TLS 1.1" }), okHTTP(nil)),
			`{"tls":{"version":"TLS 1.1"}}`},
		{model.FindingVersionHeader, https(model.CheckOK, okTLS(nil), okHTTP(func(h *model.LiveHTTP) { h.Headers["X-Powered-By"] = "PHP/8.1" })),
			`{"http":{"url":"https://h.example.org/","headers":{"Server":"nginx","X-Powered-By":"PHP/8.1"}}}`},
		{model.FindingPlainHTTP, model.LiveCheckResult{Probe: model.ProbeHTTP, Status: model.CheckOK, IP: "192.0.2.1", DNS: dns,
			HTTP: &model.LiveHTTP{URL: "http://h.example.org/", Status: 200, FinalStatus: 200, Headers: map[string]string{}}},
			`{"http":{"url":"http://h.example.org/","status":200}}`},
		{model.FindingRedirectToHTTP, https(model.CheckOK, okTLS(nil), okHTTP(func(h *model.LiveHTTP) { h.Status, h.Location = 301, "http://h.example.org/" })),
			`{"http":{"url":"https://h.example.org/","status":301,"location":"http://h.example.org/"}}`},
	}
}

func TestExposureChecksEvidence(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	cases := findingCases()
	covered := map[string]bool{}
	for i := range cases {
		cases[i].result.Host, cases[i].result.Port = "h.example.org", 1000+i
		saveCheck(t, d, dbtest.KeyConfirmed, cases[i].result)
		covered[cases[i].finding] = true
	}
	for _, f := range livecheck.Findings {
		if !covered[f] {
			t.Errorf("no case for %s", f)
		}
	}
	c := connect(t, fixed(d))
	all := c.call("exposure_checks", nil)
	checks := all.body["checks"].([]any)
	if all.isError || len(checks) != len(cases) {
		t.Fatalf("checks: %s", all.text)
	}
	for i, tc := range cases {
		row := checks[i].(map[string]any)
		wantFindings := []any{}
		if tc.finding != "" {
			wantFindings = []any{tc.finding}
		}
		eq(t, tc.finding+" findings", row["findings"], wantFindings)
		want := jsonOf(t, tc.want).(map[string]any)
		want["host"], want["port"], want["probe"], want["status"] = "h.example.org", float64(1000+i), tc.result.Probe, tc.result.Status
		eq(t, tc.finding+" result", row["result"], want)
		for _, k := range []string{"source", "subject", "address", "cluster", "namespace", "type", "checkedAt", "changedAt"} {
			if _, ok := row[k]; !ok {
				t.Errorf("%s: compact row has no %s", tc.finding, k)
			}
		}
	}

	detail := c.call("exposure_checks", map[string]any{"detail": true})
	for i, tc := range cases {
		b, err := json.Marshal(tc.result)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, tc.finding+" detail", get(t, detail.body, "checks", i, "result"), jsonOf(t, string(b)))
	}
	if len(detail.text) <= len(all.text) {
		t.Errorf("detail is no larger (%d) than compact (%d)", len(detail.text), len(all.text))
	}

	// Counts, total and matched cover every check, whatever the page.
	page := c.call("exposure_checks", map[string]any{"finding": "any", "limit": 2, "offset": 3})
	for _, k := range []string{"counts", "total"} {
		eq(t, k, page.body[k], all.body[k])
	}
	eq(t, "page", []any{page.body["matched"], page.body["offset"], page.body["nextOffset"], len(page.body["checks"].([]any))},
		[]any{float64(len(cases) - 1), 3.0, 5.0, 2})
	if !strings.Contains(page.body["note"].(string), "finding, status or endpoint") {
		t.Errorf("note %v", page.body["note"])
	}
	var findings []string
	for _, ch := range page.body["checks"].([]any) {
		findings = append(findings, ch.(map[string]any)["findings"].([]any)[0].(string))
	}
	if !slices.Equal(findings, []string{cases[4].finding, cases[5].finding}) {
		t.Errorf("page findings %v", findings)
	}
}
