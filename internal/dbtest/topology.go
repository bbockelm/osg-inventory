package dbtest

import (
	"context"
	"testing"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// TopologyCommit is the commit Topology stores.
const TopologyCommit = "f00dcafe"

// Topology stores a small OSG Topology copy: one facility, site and resource group with two
// resources. TOPO-WEB's FQDN is the host of KeyConfirmed; TOPO-CE has a CE, a current downtime
// (relative to T0) and a past one.
func Topology(t testing.TB, d *db.DB) {
	t.Helper()
	ce, ws := 9619, 443
	svc := func(resource, typ, fqdn string, port *int, source string) model.TopologyService {
		return model.TopologyService{
			Resource: resource, ResourceGroup: "EX-Grid", Site: "EX-Site", Facility: "Example University", ServiceType: typ,
			FQDN: fqdn, Port: port, PortSource: source, URI: fqdn, Active: true, Production: true, ResourceFQDN: fqdn, VOs: []string{"OSG"},
		}
	}
	snap := &model.TopologySnapshot{
		Facilities: []model.TopologyFacility{{Name: "Example University"}},
		Sites:      []model.TopologySite{{Name: "EX-Site", Facility: "Example University", City: "Madison"}},
		ResourceGroups: []model.TopologyResourceGroup{{
			Name: "EX-Grid", Site: "EX-Site", Facility: "Example University", Production: true, File: "topology/x/EX-Grid.yaml",
		}},
		Resources: []model.TopologyResource{
			{
				Name: "TOPO-CE", ResourceGroup: "EX-Grid", Site: "EX-Site", Facility: "Example University", FQDN: "ce.example.org",
				Active: true, Production: true, VOOwnership: map[string]any{"OSG": 100},
				Contacts: []model.TopologyContact{{Type: "Security Contact", Rank: "Primary", Name: "Sam Security", ID: "OSG1"}},
				Services: []model.TopologyService{svc("TOPO-CE", "CE", "ce.example.org", &ce, model.PortConventional)},
			},
			{
				Name: "TOPO-WEB", ResourceGroup: "EX-Grid", Site: "EX-Site", Facility: "Example University", FQDN: "a.example.org",
				Active: true, Production: true, VOOwnership: map[string]any{"OSG": 100},
				Services: []model.TopologyService{svc("TOPO-WEB", "Pelican origin", "a.example.org", &ws, model.PortFromTopology)},
			},
		},
		Downtimes: []model.TopologyDowntime{
			{ID: "1", Resource: "TOPO-CE", ResourceGroup: "EX-Grid", Site: "EX-Site", Facility: "Example University", Class: "SCHEDULED",
				Severity: "Outage", Start: "2026-11-18T00:00:00.000Z", End: "2026-11-20T00:00:00.000Z", Services: []string{"CE"}},
			{ID: "2", Resource: "TOPO-CE", ResourceGroup: "EX-Grid", Site: "EX-Site", Facility: "Example University", Class: "UNSCHEDULED",
				Severity: "Severe", Start: "2026-01-01T00:00:00.000Z", End: "2026-01-02T00:00:00.000Z", Services: []string{"CE"}},
		},
		VOs:      []model.TopologyVO{{Name: "OSG", LongName: "Open Science Grid"}},
		Projects: []model.TopologyProject{{Name: "Example_Project", PIName: "Pat Investigator"}},
	}
	err := d.ReplaceTopology(context.Background(), db.TopologyIngest{
		RepoURL: "https://github.com/opensciencegrid/topology.git", Commit: TopologyCommit, CommitTime: T0, Snapshot: snap,
	}, T0)
	if err != nil {
		t.Fatal(err)
	}
}
