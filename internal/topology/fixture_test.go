package topology

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

// fixture is a small topology repository: one facility with two sites, resources exercising
// service overrides, aliases, string Details, repeated keys and a duplicate resource name, a
// downtime file in every time format, a broken file, VOs and projects.
var fixture = map[string]string{
	"topology/services.yaml":                    "CE: 1\nSubmit Node: 109\n",
	"topology/support-centers.yaml":             "Self Supported:\n  ID: 0\n",
	"topology/Example University/FACILITY.yaml": "ID: 10001\nInstitutionID: https://osg-htc.org/iid/abc\n",
	"topology/Example University/EX-CHTC/SITE.yaml": `ID: 2001
LongName: Example Center
City: Madison
State: Wisconsin
Country: United States
Latitude: 43.07
Longitude: -89.40
`,
	"topology/Example University/EX-CHTC/EX-Grid.yaml": `GroupDescription: The grid group
GroupID: 301
Production: true
SupportCenter: Self Supported
Resources:
  EX-CE1:
    Active: true
    Description: A CE
    FQDN: CE1.Example.EDU
    FQDNAliases:
      - ce-alias.example.edu
    ID: 501
    DN: /DC=org/CN=ce1.example.edu
    ContactLists:
      Administrative Contact:
        Secondary:
          ID: OSG1000002
          Name: Bob Admin
        Primary:
          ID: OSG1000001
          Name: Alice Admin
      Security Contact:
        Primary:
          ID: OSG1000003
          Name: Sam Security
    Services:
      CE:
        Description: Compute Element
        Details:
          hidden: false
          sam_uri: htcondor://ce1-sam.example.edu
    Tags:
      - OSPool
    VOOwnership:
      CMS: 60
      OSG: 40
    AllowedVOs:
      - LIGO
      - OSG
    WLCGInformation:
      AccountingName: T3_EX
  EX-ORIGIN:
    Active: false
    Description: An origin
    Description: An origin, described twice
    FQDN: origin.example.edu
    Services:
      XRootD origin server:
        Description: origin
        Details:
          endpoint_override: origin-data.example.edu:1095
      Pelican origin:
        Description: pelican
  EX-PS:
    FQDN: ps.example.edu
    Services:
      net.perfSONAR.Latency:
        Description: latency
        Details: endpoint:ps-lt.example.edu
      Squid:
        Description: squid
        Details:
          hidden: true
  EX-SUBMIT:
    Disable: true
    FQDN: submit.example.edu
    Services:
      Submit Node:
        Description: OSG submit
        Details:
          uri_override: osgconnect@login.example.edu/condor
  EX-NOFQDN:
    Services:
      CE:
        Description: no host
`,
	"topology/Example University/EX-CHTC/EX-Grid_downtime.yaml": `- Class: SCHEDULED
  ID: 1001
  Description: Preferred format
  Severity: Outage
  StartTime: Mar 7, 2026 03:00 -0500
  EndTime: Mar 8, 2026 03:00 -0500
  CreatedTime: Mar 1, 2026 12:00 +0000
  ResourceName: EX-CE1
  Services:
    - CE
- Class: UNSCHEDULED
  ID: 1002
  Description: Old format
  Severity: Severe
  StartTime: Nov 19, 2026 08:00 AM UTC
  EndTime: Dec 31, 2026 18:30 PM UTC
  ResourceName: EX-CE1
  Services:
    - CE
- Class: SCHEDULED
  ID: 1003
  Description: No zone
  Severity: Intermittent Outage
  StartTime: Jan 5, 2027 9:00
  EndTime: Jan 6, 2027 10:00
  ResourceName: EX-ORIGIN
  Services:
    - XRootD origin server
- Class: SCHEDULED
  ID: 1004
  Severity: Outage
  StartTime: someday
  EndTime: Jan 6, 2027 10:00
  ResourceName: EX-ORIGIN
  Services: []
`,
	"topology/Example University/EX-Other/SITE.yaml": "ID: 2002\n",
	"topology/Example University/EX-Other/EX-Dup.yaml": `GroupDescription: duplicates a resource
Production: false
SupportCenter: Self Supported
Disable: true
Resources:
  EX-CE1:
    FQDN: other.example.edu
    Services:
      CE:
        Description: duplicate name
  EX-ITB:
    FQDN: itb.example.edu
    Services:
      CE:
        Description: an ITB CE
`,
	"topology/Example University/EX-Other/EX-Broken.yaml": "Resources: [unclosed\n",
	"virtual-organizations/OSG.yaml": `ID: 30
LongName: Open Science Grid
AppDescription: Many sciences
Community: Everyone
PrimaryURL: https://osg-htc.org
Disable: false
FieldsOfScience:
  PrimaryFields:
    - Multi-Science Community
  SecondaryFields:
    - Physics
Contacts:
  Administrative Contact:
    - ID: OSG1000010
      Name: Victor Manager
`,
	"virtual-organizations/REPORTING_GROUPS.yaml": "osg:\n  - OSG\n",
	"virtual-organizations/README.md":             "not yaml",
	"projects/Example_Project.yaml": `Description: Studies examples
Department: Computer Sciences
FieldOfScience: Computer Science
Organization: Example University
PIName: Pat Investigator
ID: '42'
`,
	"projects/NOTES": "not a project",
}

func fixtureFS() fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range fixture {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

// writeRepo writes files into a new git repository at dir and commits them; it returns the
// commit.
func writeRepo(t *testing.T, dir string, files map[string]string, when time.Time) string {
	t.Helper()
	repo, err := git.PlainOpen(dir)
	if err != nil {
		if repo, err = git.PlainInit(dir, false); err != nil {
			t.Fatal(err)
		}
	}
	wt, err := repo.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := wt.Add(name); err != nil {
			t.Fatal(err)
		}
	}
	sig := &object.Signature{Name: "test", Email: "test@example.org", When: when}
	h, err := wt.Commit("update", &git.CommitOptions{Author: sig, Committer: sig})
	if err != nil {
		t.Fatal(err)
	}
	return h.String()
}
