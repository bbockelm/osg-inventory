package server

import (
	"net/url"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/model"
)

func TestChangesAPI(t *testing.T) {
	f := newFixture(t, true)
	kinds := func(target string) []string {
		t.Helper()
		res, body := f.get(target)
		eq(t, target+" status", res.Code, 200)
		out := []string{}
		for _, e := range decode[model.ChangesResult](t, body).Changes {
			out = append(out, e.Kind+" "+e.EndpointKey)
		}
		return out
	}
	tests := []struct {
		target string
		want   []string
	}{
		{"/api/changes?endpoint=" + url.QueryEscape(dbtest.KeyConfirmed),
			[]string{"first_scan " + dbtest.KeyConfirmed, "added " + dbtest.KeyConfirmed}},
		{"/api/changes?kind=added&limit=2", []string{"added " + dbtest.KeyNginx, "added " + dbtest.KeyUnscanned}},
		{"/api/changes?kind=removed,revived&kind=first_scan&endpoint=" + url.QueryEscape(dbtest.KeyNoVersion),
			[]string{"first_scan " + dbtest.KeyNoVersion}},
		{"/api/changes?since=" + dbtest.T0String, nil},
		{"/api/changes?since=2026-11-19T00:00:00.001Z", []string{}},
		{"/api/changes?until=2026-11-19", []string{}},
		{"/api/changes?since=1d&kind=revived", []string{}},
	}
	for _, tc := range tests {
		got := kinds(tc.target)
		if tc.want == nil {
			if len(got) != 9 {
				t.Errorf("%s: %d events", tc.target, len(got))
			}
			continue
		}
		eq(t, tc.target, got, tc.want)
	}

	_, body := f.get("/api/changes?limit=1")
	res := decode[model.ChangesResult](t, body)
	if !res.Truncated || len(res.Changes) != 1 || res.Changes[0].Kind != model.EventFirstScan || res.Changes[0].ScanID == nil {
		t.Errorf("limit 1: %s", body)
	}
	_, body = f.get("/api/changes?kind=added&endpoint=" + url.QueryEscape(dbtest.KeyConfirmed))
	added := decode[model.ChangesResult](t, body).Changes[0]
	if added.Address != "https://a.example.org" || added.Source != model.EventSourceSync || added.Summary != "added: https://a.example.org" {
		t.Errorf("added: %s", body)
	}
	_, all := f.get("/api/changes?limit=1000")
	for _, secret := range []string{dbtest.SecretEnv, dbtest.SecretConfigMap, dbtest.SecretSpec} {
		if strings.Contains(all, secret) {
			t.Errorf("changes show %q", secret)
		}
	}

	for _, bad := range []string{"limit=0", "limit=1001", "limit=x", "since=soon", "until=2026-02-30"} {
		res, body := f.get("/api/changes?" + bad)
		if res.Code != 400 || !strings.Contains(body, `"error"`) {
			t.Errorf("%s: %d %s", bad, res.Code, body)
		}
	}
	if res := f.do("POST", "/api/changes"); res.Code != 405 {
		t.Errorf("POST: %d", res.Code)
	}
}

func TestChangesWithoutDatabase(t *testing.T) {
	f := newFixture(t, false)
	res, body := f.get("/api/changes")
	eq(t, "status", res.Code, 503)
	eq(t, "body", decode[map[string]string](t, body), map[string]string{"error": NoDataMessage})
}
