package mcp

import (
	"testing"

	"github.com/djw8605/osg-inventory/internal/dbtest"
)

func TestServiceVersions(t *testing.T) {
	d, _ := dbtest.Open(t)
	c := connect(t, fixed(d))
	empty := c.call("service_versions", nil)
	if empty.isError || get(t, empty.body, "note") == nil || len(get(t, empty.body, "sources").([]any)) != 0 {
		t.Errorf("before any poll: %s", empty.text)
	}

	dbtest.Observe(t, d)
	all := c.call("service_versions", nil).body
	eq(t, "total", get(t, all, "observations", "total"), 5.0)
	eq(t, "versions", get(t, all, "versions"), jsonOf(t, `[
		{"software":"htcondor","version":"25.15.16","service":"htcondor-ce","count":2},
		{"software":"htcondor","version":"25.0.12","service":"schedd","count":1},
		{"software":"htcondor-ce","version":"25.7.0","service":"htcondor-ce","count":1},
		{"software":"htcondor-ce","version":"24.0.1","service":"htcondor-ce","count":1},
		{"software":"pelican","version":"26.0.2","service":"cache","count":1},
		{"software":"pelican","version":"7.27.2","service":"origin","count":1}]`))
	eq(t, "census totals", get(t, all, "census", "totals"), jsonOf(t, `{"value":"all","startds":13,"slots":43,"cpus":92}`))
	eq(t, "no groups without a query", get(t, all, "census", "groups"), nil)
	eq(t, "ce source failed last", get(t, all, "sources", 0, "latest", "status"), "failed")
	eq(t, "ce last ok", get(t, all, "sources", 0, "lastOk", "status"), "ok")

	ce := c.call("service_versions", map[string]any{"software": "htcondor-ce", "query": "ce2", "census": false}).body
	eq(t, "ce2 rows", get(t, ce, "observations", "rows"), jsonOf(t, `[{"source":"ce","fqdn":"ce2.example.org","port":9619,
		"service":"htcondor-ce","name":"ce2.example.org","os":"AlmaLinux9","software":["htcondor-ce 24.0.1","htcondor 25.15.16"],
		"attrs":{"resource":"CE2"},"lastSeen":"`+dbtest.T0String+`","changedAt":"`+dbtest.T0String+`","current":true}]`))
	eq(t, "ce2 versions", get(t, ce, "versions"), jsonOf(t, `[{"software":"htcondor-ce","version":"24.0.1","service":"htcondor-ce","count":1}]`))
	eq(t, "no census", get(t, ce, "census"), nil)

	el7 := c.call("service_versions", map[string]any{"query": "el7", "limit": 1}).body
	eq(t, "el7 groups", len(get(t, el7, "census", "groups").([]any)), 1)
	eq(t, "el7 group site", get(t, el7, "census", "groups", 0, "site"), "SiteB")

	cut := c.call("service_versions", map[string]any{"limit": 2}).body
	eq(t, "truncated", get(t, cut, "observations", "truncated"), true)
	eq(t, "rows", len(get(t, cut, "observations", "rows").([]any)), 2)
	if get(t, cut, "note") == nil {
		t.Error("no note on a truncated list")
	}
}
