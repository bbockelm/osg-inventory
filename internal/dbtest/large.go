package dbtest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// LargeKey is the key of endpoint i of Large.
func LargeKey(i int) string {
	return fmt.Sprintf("tiger/bulk/Ingress/ep%03d/host%03d.example.org", i, i)
}

// Large adds n endpoints to d, enough of everything that each list tool's result is over its
// size budget, after a Build. Endpoint i (LargeKey) runs nginx 1.25.x and tomcat 9.0.x when
// i%3 == 0 (its last scan also failed), tomcat with no version when i%3 == 1, and is unscanned
// with a tomcat image when i%3 == 2. A later sync of commit def456 failed n roots with a render
// error each. Every endpoint has a live check with findings, the observation sources n services
// and n census groups, and Topology (replacing Topology's) n resources, one per resource group,
// whose FQDNs are the hosts of the even endpoints, with a downtime each; resource group names
// repeat across sites.
func Large(t testing.TB, d *db.DB, n int) {
	t.Helper()
	ctx := context.Background()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	filler := strings.Repeat("lorem ipsum ", 8)

	recs := make([]model.EndpointRecord, n)
	for i := range recs {
		recs[i] = Rec(LargeKey(i), func(r *model.EndpointRecord) {
			r.Namespace = "bulk"
			r.Notes = []string{"bulk endpoint " + filler}
			if i%3 == 2 {
				r.PrimaryImage = "docker.io/library/tomcat:9"
			}
		})
	}
	must[db.UpsertResult](t)(d.UpsertEndpoints(ctx, recs, T0))
	for i := range n {
		key := LargeKey(i)
		switch i % 3 {
		case 0:
			Scan(t, d, key, comp("nginx", model.Ptr(fmt.Sprintf("1.25.%d", i%5))), comp("tomcat", model.Ptr(fmt.Sprintf("9.0.%d", 80+i%7))))
			ok(d.SaveScanFailure(ctx, idOf(t, d, key), db.ScanFailure{
				Model: "qwen3", Error: "registry timeout: " + filler, StartedAt: T0, FinishedAt: T0.Add(time.Duration(i%4) * time.Hour),
			}))
		case 1:
			Scan(t, d, key, comp("tomcat", nil))
		}
	}

	run := must[int64](t)(d.StartSyncRun(ctx, "def456", "cfg", T0.Add(time.Hour)))
	roots := make([]model.RootSummary, n)
	errs := make([]model.RenderError, n)
	for i := range n {
		path := fmt.Sprintf("manifests/broken%03d", i)
		roots[i] = model.RootSummary{Cluster: "tiger", Namespace: "broken", Path: path, Origin: model.OriginEntrypoint, Status: "failed"}
		errs[i] = model.RenderError{Cluster: "tiger", Namespace: "broken", Path: path, Stage: model.StageKustomize, Message: "no such file: " + filler}
	}
	ok(d.RecordRoots(ctx, run, roots))
	ok(d.RecordRenderErrors(ctx, run, errs))
	ok(d.FinishSyncRun(ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsFailed: n}, T0.Add(time.Hour)))

	largeLiveChecks(t, d, n)
	largeObservations(t, d, n, filler)
	largeTopology(t, d, n, filler)
}

// largeLiveChecks stores a live check of each Large endpoint, cycling through findings.
func largeLiveChecks(t testing.TB, d *db.DB, n int) {
	t.Helper()
	for i := range n {
		host := fmt.Sprintf("host%03d.example.org", i)
		r := model.LiveCheckResult{
			Host: host, Port: 443, Probe: model.ProbeHTTPS, Status: model.CheckOK, IP: "192.0.2.1",
			DNS: model.LiveDNS{A: []string{"192.0.2.1"}, AAAA: []string{}},
			TLS: &model.LiveTLS{Version: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", SANs: []string{host, "www." + host},
				Subject: "CN=" + host, Issuer: "CN=Example CA,O=Example", NotBefore: model.FormatTime(T0.Add(-300 * day)),
				NotAfter: model.FormatTime(T0.Add(time.Duration(i%60) * day)), ChainValid: i%4 != 0, HostnameMatch: i%5 != 0,
				TLS10: model.Ptr(i%6 == 0), TLS11: model.Ptr(false)},
			HTTP: &model.LiveHTTP{URL: "https://" + host + "/", Status: 200, FinalStatus: 200,
				Headers: map[string]string{"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.1"}, HSTS: "max-age=63072000"},
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.SaveLiveCheck(context.Background(), db.LiveCheckRecord{
			LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: LargeKey(i), Host: host, Port: 443},
			Probe:        r.Probe, Status: r.Status, ResultJSON: string(b), Hash: string(b),
		}, T0); err != nil {
			t.Fatal(err)
		}
	}
}

func largeObservations(t testing.TB, d *db.DB, n int, filler string) {
	t.Helper()
	alma := "AlmaLinux9"
	obs := make([]model.ServiceObservation, n)
	census := make([]model.CensusGroup, n)
	for i := range n {
		fqdn := fmt.Sprintf("ce%03d.example.org", i)
		obs[i] = model.ServiceObservation{FQDN: fqdn, Port: 9619, Service: "htcondor-ce", Name: fqdn, OS: &alma,
			Software: []model.AdvertisedSoftware{{Name: "htcondor-ce", Version: fmt.Sprintf("25.%d.0", i%4)}, {Name: "htcondor", Version: "25.15.16"}},
			Attrs:    map[string]string{"resource": fmt.Sprintf("BULK-CE%03d", i), "site": "BulkSite", "note": filler}}
		census[i] = model.CensusGroup{Site: fmt.Sprintf("BulkSite%03d", i), Resource: fmt.Sprintf("BULK-CE%03d", i), OS: "AlmaLinux9",
			CondorVersion: "25.0.1", Kernel: "5.14.0-570.el9.x86_64", Arch: "X86_64", Startds: n - i, Slots: 1, Cpus: 1}
	}
	if err := d.RecordObservePoll(context.Background(), db.ObservePollRecord{
		Source: "ospool", Target: "cm.example.org:9618", StartedAt: T0, FinishedAt: T0, Status: db.ObserveOK,
		Observations: obs, Census: census,
	}, 365*day); err != nil {
		t.Fatal(err)
	}
}

func largeTopology(t testing.TB, d *db.DB, n int, filler string) {
	t.Helper()
	const facility = "Bulk University"
	snap := &model.TopologySnapshot{Facilities: []model.TopologyFacility{{Name: facility}}}
	for s := range (n + 9) / 10 {
		snap.Sites = append(snap.Sites, model.TopologySite{Name: fmt.Sprintf("BULK-SITE%02d", s), Facility: facility, Description: filler})
	}
	port := 443
	for i := range n {
		site, group, name := fmt.Sprintf("BULK-SITE%02d", i/10), fmt.Sprintf("BULK-RG%03d", i%(n/2+1)), fmt.Sprintf("BULK-RES%03d", i)
		fqdn := fmt.Sprintf("res%03d.example.net", i)
		if i%2 == 0 {
			fqdn = fmt.Sprintf("host%03d.example.org", i)
		}
		snap.ResourceGroups = append(snap.ResourceGroups, model.TopologyResourceGroup{
			Name: group, Site: site, Facility: facility, Production: true, Description: filler, File: "topology/bulk/" + group + ".yaml",
		})
		snap.Resources = append(snap.Resources, model.TopologyResource{
			Name: name, ResourceGroup: group, Site: site, Facility: facility, FQDN: fqdn, Description: filler, Active: true, Production: true,
			VOOwnership: map[string]any{"OSG": 100},
			Services: []model.TopologyService{{
				Resource: name, ResourceGroup: group, Site: site, Facility: facility, ServiceType: "XRootD cache server", FQDN: fqdn,
				Port: &port, PortSource: model.PortFromTopology, URI: fqdn + ":443", Description: filler, Active: true, Production: true,
				ResourceFQDN: fqdn, VOs: []string{"OSG"},
			}},
		})
		snap.Downtimes = append(snap.Downtimes, model.TopologyDowntime{
			ID: fmt.Sprintf("bulk%03d", i), Resource: name, ResourceGroup: group, Site: site, Facility: facility, Class: "SCHEDULED",
			Severity: "Outage", Description: filler, Start: model.FormatTime(T0.Add(time.Duration(i%10) * day)),
			End: model.FormatTime(T0.Add(time.Duration(i%10+1) * day)), Services: []string{"XRootD cache server"},
		})
		snap.VOs = append(snap.VOs, model.TopologyVO{Name: fmt.Sprintf("BULK-VO%03d", i), LongName: "Bulk VO", Description: filler})
		snap.Projects = append(snap.Projects, model.TopologyProject{Name: fmt.Sprintf("Bulk_Project%03d", i), PIName: "Pat", Description: filler})
	}
	if err := d.ReplaceTopology(context.Background(), db.TopologyIngest{
		RepoURL: "https://github.com/opensciencegrid/topology.git", Commit: TopologyCommit, CommitTime: T0, Snapshot: snap,
	}, T0); err != nil {
		t.Fatal(err)
	}
}
