package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/dbtest"
)

func TestExternalEndpoints(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.External(t, d)
	c := connect(t, fixed(d))

	b := c.call("search_inventory", map[string]any{"origin": "external"}).body
	keys := rowKeys(t, get(t, b, "endpoints", "rows"))
	if len(keys) != 7 || !slices.Contains(keys, dbtest.KeyExternalCE1) || slices.Contains(keys, dbtest.KeyConfirmed) {
		t.Errorf("origin=external rows = %q", keys)
	}
	if get(t, b, "endpoints", "rows", 0, "origin") != "external" || get(t, b, "coverage", "external") != float64(7) {
		t.Errorf("origin or coverage missing: %v", b["coverage"])
	}
	b = c.call("search_inventory", map[string]any{"query": "origin:external htcondor-ce<25"}).body
	eq(t, "htcondor-ce<25", rowKeys(t, get(t, b, "confirmed", "rows")), []string{dbtest.KeyExternalCE2})
	b = c.call("search_inventory", map[string]any{"query": "origin:gitops"}).body
	if keys := rowKeys(t, get(t, b, "endpoints", "rows")); len(keys) != 5 || slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, "external/") }) {
		t.Errorf("origin:gitops rows = %q", keys)
	}

	ep := c.call("get_endpoint", map[string]any{"key": dbtest.KeyExternalCE}).body
	if ep["origin"] != "external" || ep["cluster"] != "external" || ep["namespace"] != "EX-Site" || ep["sourceKind"] != "CE" ||
		ep["source"] != "https://github.com/opensciencegrid/topology/tree/"+dbtest.TopologyCommit+"/topology/x/EX-Grid.yaml" ||
		get(t, ep, "topology", "services", 0, "resource") != "TOPO-CE" {
		t.Errorf("external endpoint = %v", ep)
	}
	if _, has := ep["observed"]; has {
		t.Error("an unobserved endpoint has an observation")
	}
	ep = c.call("get_endpoint", map[string]any{"key": dbtest.KeyExternalCE1}).body
	if get(t, ep, "observed", "os") != "AlmaLinux9" || ep["model"] != "observe" || ep["namespace"] != "unregistered" ||
		ep["source"] != "observe:ce" || len(ep["software"].([]any)) != 2 {
		t.Errorf("observed endpoint = %v", ep)
	}

	b = c.call("software_versions", map[string]any{"name": "htcondor-ce"}).body
	var vs []any
	for _, v := range b["versions"].([]any) {
		vs = append(vs, get(t, v, "version"), get(t, v, "endpoints", 0, "origin"))
	}
	eq(t, "htcondor-ce versions", vs, []any{"25.7.0", "external", "24.0.1", "external"})
}
