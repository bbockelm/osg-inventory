package mcp

import (
	"strings"
	"testing"

	"github.com/djw8605/osg-inventory/internal/dbtest"
)

func TestTopologyTools(t *testing.T) {
	d, _ := dbtest.Open(t)
	dbtest.Build(t, d)
	dbtest.Topology(t, d)
	c := connect(t, fixed(d))

	r := c.call("topology_status", nil)
	if r.isError || r.body["commit"] != dbtest.TopologyCommit {
		t.Errorf("topology_status = %s", r.text)
	}

	r = c.call("topology_search", map[string]any{"query": "madison"})
	if r.isError || r.body["sites"].(map[string]any)["total"] != 1.0 {
		t.Errorf("topology_search = %s", r.text)
	}

	r = c.call("get_topology_resource", map[string]any{"name": "ce.example.org"})
	if r.isError || r.body["resource"].(map[string]any)["name"] != "TOPO-CE" || len(r.body["downtimes"].([]any)) != 2 {
		t.Errorf("get_topology_resource = %s", r.text)
	}
	if !strings.Contains(r.text, "Sam Security") {
		t.Errorf("contact names missing: %s", r.text)
	}
	r = c.call("get_topology_resource", map[string]any{"name": "nope"})
	if !r.isError || !strings.Contains(r.text, "topology_search") {
		t.Errorf("unknown resource = %+v", r)
	}

	r = c.call("topology_services", map[string]any{"type": "Pelican origin"})
	if r.isError || r.body["total"] != 1.0 {
		t.Errorf("topology_services = %s", r.text)
	}

	r = c.call("topology_downtimes", map[string]any{"when": "past"})
	if r.isError || r.body["total"] != 1.0 {
		t.Errorf("topology_downtimes = %s", r.text)
	}

	r = c.call("topology_links", nil)
	if r.isError || len(r.body["links"].([]any)) != 1 || len(r.body["unmatched"].([]any)) != 4 {
		t.Errorf("topology_links = %s", r.text)
	}
	r = c.call("topology_links", map[string]any{"unmatched": true})
	if r.isError || r.body["links"] != nil || len(r.body["unmatched"].([]any)) != 4 {
		t.Errorf("topology_links unmatched = %s", r.text)
	}
}
