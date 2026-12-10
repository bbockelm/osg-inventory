// Command fixturedb writes a synthetic inventory database for the web UI's browser tests
// (web/e2e). Every host is under example.org or example.edu and nothing touches the network.
//
//	go run ./internal/dbtest/cmd/fixturedb -out data/e2e.db          every page has data
//	go run ./internal/dbtest/cmd/fixturedb -out data/bare.db -bare   one GitOps sync, nothing else
//	go run ./internal/dbtest/cmd/fixturedb -out data/repos.db -repos two syncs of three repositories
//
// The full database starts from the dbtest fixtures (two syncs' worth of GitOps endpoints,
// Topology, observations and the external endpoints reconciled from them, an endoflife.date
// catalogue) and adds scans, a second sync, end-of-life evaluations, live checks and events.
// Times are relative to dbtest.T0, except the live checks and the latest events, which are
// relative to now so that "x ago" stays recent.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"testing"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/dbtest"
	"github.com/djw8605/osg-inventory/internal/external"
	"github.com/djw8605/osg-inventory/internal/model"
)

// fatalTB lets the dbtest helpers run outside a test: they only call Helper and Fatal.
type fatalTB struct{ testing.TB }

func (fatalTB) Helper()                      {}
func (fatalTB) Fatal(args ...any)            { log.Fatal(args...) }
func (fatalTB) Fatalf(f string, args ...any) { log.Fatalf(f, args...) }

const day = 24 * time.Hour

// Keys of the GitOps endpoints this program adds to dbtest's.
const (
	keyCache  = "tiger/osdf/Deployment/xrootd-cache/cache.example.org"
	keyOrigin = "tiger/osdf/Ingress/origin/origin.example.org"
	keyAP     = "nautilus/htc/Service/ap/ap.example.org"
	keyGone   = "nautilus/htc/Ingress/old/old.example.org"
	keyNew    = "nautilus/htc/Ingress/new/new.example.org"
)

func main() {
	out := flag.String("out", "", "database file to write (replaced if it exists)")
	bare := flag.Bool("bare", false, "only a GitOps sync: no Topology, observations, end of life or live checks")
	repos := flag.Bool("repos", false, "only a multi-repository inventory's syncs")
	flag.Parse()
	if *out == "" || flag.NArg() > 0 || (*bare && *repos) {
		fmt.Fprintln(os.Stderr, "usage: fixturedb -out FILE [-bare | -repos]")
		os.Exit(2)
	}
	if err := write(context.Background(), *out, *bare, *repos); err != nil {
		log.Fatal(err)
	}
}

func write(ctx context.Context, out string, bare, repos bool) error {
	for _, f := range []string{out, out + "-wal", out + "-shm"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	d, err := db.Open(ctx, out)
	if err != nil {
		return err
	}
	t := fatalTB{}
	if repos {
		err = writeRepos(ctx, d)
		if cerr := d.Close(); err == nil {
			err = cerr
		}
		return err
	}
	dbtest.Build(t, d)
	if !bare {
		dbtest.External(t, d)
		dbtest.EOLCatalog(t, d)
		err = fill(ctx, d, time.Now().UTC())
	}
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// fill adds everything after the dbtest fixtures.
func fill(ctx context.Context, d *db.DB, now time.Time) error {
	steps := []func(context.Context, *db.DB, time.Time) error{
		firstSync, secondSync, laterObservations, events, eolEvaluations, liveChecks,
	}
	for _, step := range steps {
		if err := step(ctx, d, now); err != nil {
			return err
		}
	}
	return nil
}

func endpoint(ctx context.Context, d *db.DB, key string) (*model.EndpointRow, error) {
	ep, err := d.GetEndpointByKey(ctx, key)
	if err == nil && ep == nil {
		err = fmt.Errorf("no endpoint %s", key)
	}
	return ep, err
}

func comp(name, display, version, evidence string) model.Component {
	return model.Component{
		Container: "app", Name: name, DisplayName: display, Version: &version, Role: model.RoleServer,
		Evidence: evidence, Confidence: model.ConfidenceHigh,
	}
}

func scan(ctx context.Context, d *db.DB, key, summary string, at time.Time, comps ...model.Component) error {
	ep, err := endpoint(ctx, d, key)
	if err != nil {
		return err
	}
	_, err = d.SaveScanSuccess(ctx, ep.ID, db.ScanSuccess{
		Model: "qwen3", ContextHash: ep.ContextHash, Digests: map[string]string{"app": "sha256:0123456789abcdef0123"},
		Output: model.ScanOutput{Summary: summary, Components: comps}, StartedAt: at, FinishedAt: at,
	}, 7*day)
	return err
}

// gitopsExtra are the GitOps endpoints the first sync adds to dbtest.Build's: a host-network
// cache, a Pelican origin, a LoadBalancer access point and one the second sync removes.
func gitopsExtra() []model.EndpointRecord {
	return []model.EndpointRecord{
		dbtest.Rec(keyCache, func(r *model.EndpointRecord) {
			r.Namespace, r.SourceKind, r.SourceName, r.SourcePath = "osdf", "Deployment", "xrootd-cache", "osdf/caches/example"
			r.Type, r.Address, r.PrimaryImage = model.TypeHost, "cache.example.org", "registry.example.org/osdf/cache:23.0.4"
			r.Detail.Ports = []model.PortInfo{{Port: 8443, Protocol: "TCP", Name: "https"}, {Port: 1094, Protocol: "TCP", Name: "xroot"}}
			r.AddressSource = "nodeSelector"
		}),
		dbtest.Rec(keyOrigin, func(r *model.EndpointRecord) {
			r.Namespace, r.SourceName, r.SourcePath, r.PrimaryImage = "osdf", "origin", "osdf/origins/example", "registry.example.org/pelican/origin:v7.26.3"
		}),
		dbtest.Rec(keyAP, func(r *model.EndpointRecord) {
			r.Cluster, r.Namespace, r.SourceKind, r.SourceName, r.SourcePath = "nautilus", "htc", "Service", "ap", "htc/ap"
			r.Type, r.Address, r.PrimaryImage = model.TypeLoadBalancer, "ap.example.org", "registry.example.org/htc/submit:25.0-el9"
			r.Detail.Ports = []model.PortInfo{{Port: 9618, Protocol: "TCP", Name: "condor"}, {Port: 22, Protocol: "TCP", Name: "ssh"}}
			r.Detail.TLS = false
		}),
		dbtest.Rec(keyGone, func(r *model.EndpointRecord) { r.Cluster, r.Namespace = "nautilus", "htc" }),
	}
}

// firstSync adds gitopsExtra to the first sync and scans them.
func firstSync(ctx context.Context, d *db.DB, _ time.Time) error {
	t0 := dbtest.T0
	if _, err := d.UpsertEndpointsFor(ctx, db.SyncCause{RunID: 1, Commit: "abc123"}, gitopsExtra(), t0); err != nil {
		return err
	}
	return errors.Join(
		scan(ctx, d, keyCache, "An XRootD cache serving OSDF data over HTTPS and xroot.", t0,
			comp("xrootd", "XRootD", "5.6.4", "xrootd -v in image: v5.6.4"),
			comp("pelican", "Pelican", "7.10.1", "/usr/bin/pelican version 7.10.1")),
		scan(ctx, d, keyOrigin, "A Pelican origin exporting a POSIX directory.", t0,
			comp("pelican", "Pelican", "7.26.3", "image tag v7.26.3")),
		scan(ctx, d, keyAP, "An HTCondor access point with SSH login.", t0,
			comp("htcondor", "HTCondor", "25.0.1", "condor_version: 25.0.1"),
			comp("openssh", "OpenSSH", "8.7p1", "rpm openssh-8.7p1-43.el9")),
	)
}

// secondSync, three days later: one endpoint changes (address, image, env), one is removed and
// one is new; then the cache is rescanned at a new XRootD version.
func secondSync(ctx context.Context, d *db.DB, _ time.Time) error {
	at := dbtest.T0.Add(3 * day)
	const commit = "def4567890"
	run, err := d.StartSyncRun(ctx, commit, "cfg", at)
	if err != nil {
		return err
	}
	secret := "other"
	recs := []model.EndpointRecord{
		dbtest.Rec(dbtest.KeyConfirmed, func(r *model.EndpointRecord) {
			r.Address = "https://a.example.org/app"
			r.Detail.Paths = []string{"/app"}
			r.PrimaryImage = "img:2"
			r.ContextHash = "h2"
			r.Backend = model.Backend{
				Services: []model.ServiceRef{{Name: "a", Port: model.PortNumber(8080)}},
				Workloads: []model.BackendWorkload{{Kind: "Deployment", Name: "a", Containers: []model.ContainerInfo{{
					Name: "app", Image: "img:2", Primary: true, Ports: []model.ContainerPort{{ContainerPort: 8080}},
					Env: []model.EnvVar{{Name: "DB_PASSWORD", Value: &secret}},
				}}}},
			}
		}),
		dbtest.Rec(dbtest.KeyNoVersion), dbtest.Rec(dbtest.KeyUnverified),
		dbtest.Rec(dbtest.KeyUnscanned, func(r *model.EndpointRecord) {
			r.Cluster, r.Namespace, r.Type, r.Address, r.PrimaryImage = "edge", "svc", model.TypeLoadBalancer, "d.example.org", "docker.io/library/tomcat:9"
		}),
		dbtest.Rec(dbtest.KeyNginx, func(r *model.EndpointRecord) { r.Namespace, r.PrimaryImage = "web", "nginx:1.25" }),
		dbtest.Rec(keyNew, func(r *model.EndpointRecord) {
			r.Cluster, r.Namespace, r.PrimaryImage = "nautilus", "htc", "registry.example.org/htc/new:1.0"
		}),
	}
	recs = append(recs, gitopsExtra()[:3]...)
	cause := db.SyncCause{RunID: run, Commit: commit}
	if _, err := d.UpsertEndpointsFor(ctx, cause, recs, at); err != nil {
		return err
	}
	seen := make([]string, len(recs))
	for i := range recs {
		seen[i] = recs[i].Key
	}
	if _, err := d.MarkRemovedFor(ctx, cause, seen, nil, at); err != nil {
		return err
	}
	if err := d.FinishSyncRun(ctx, run, db.SyncRunResult{Status: db.SyncOK, RootsOK: 2}, at); err != nil {
		return err
	}
	return scan(ctx, d, keyCache, "An XRootD cache serving OSDF data over HTTPS and xroot.", dbtest.T0.Add(5*day),
		comp("xrootd", "XRootD", "5.7.1", "xrootd -v in image: v5.7.1"),
		comp("pelican", "Pelican", "7.10.1", "/usr/bin/pelican version 7.10.1"))
}

// laterObservations: a CE poll six days in sees the registered TOPO-CE for the first time and
// an upgraded ce2, and the external endpoints are reconciled again (a version_changed event).
func laterObservations(ctx context.Context, d *db.DB, _ time.Time) error {
	at := dbtest.T0.Add(6 * day)
	alma, x86 := "AlmaLinux9", "x86_64"
	ce := func(fqdn, ceVersion, condorVersion, resource string) model.ServiceObservation {
		return model.ServiceObservation{FQDN: fqdn, Port: 9619, Service: "htcondor-ce", Name: fqdn, OS: &alma, Arch: &x86,
			Software: []model.AdvertisedSoftware{{Name: "htcondor-ce", Version: ceVersion}, {Name: "htcondor", Version: condorVersion}},
			Attrs:    map[string]string{"resource": resource, "batchSystem": "SLURM"}}
	}
	err := d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "ce", Target: "collector.example.org:9619", StartedAt: at, FinishedAt: at, Status: db.ObserveOK,
		Observations: []model.ServiceObservation{
			ce("ce.example.org", "24.0.3", "24.0.9", "TOPO-CE"),
			ce("ce1.example.org", "25.7.0", "25.15.16", "CE1"),
			ce("ce2.example.org", "24.0.3", "24.0.9", "CE2"),
		},
	}, 365*day)
	if err != nil {
		return err
	}
	_, err = external.Reconcile(ctx, d, external.Options{Now: func() time.Time { return at }})
	return err
}

// events from the live checks and end-of-life evaluations, recent.
func events(ctx context.Context, d *db.DB, now time.Time) error {
	cache, err := endpoint(ctx, d, keyCache)
	if err != nil {
		return err
	}
	nginx, err := endpoint(ctx, d, dbtest.KeyNginx)
	if err != nil {
		return err
	}
	return errors.Join(
		d.AppendEvent(ctx, db.Event{
			At: now.Add(-2 * time.Hour), Kind: model.EventCheckChanged, Source: "livecheck", EndpointKey: keyCache, EndpointID: &cache.ID,
			SourceRef: "cache.example.org:8443", Summary: "cache.example.org:8443: new finding cert_expiring",
			Changes: []model.FieldChange{
				{Field: "status", Before: json.RawMessage(`"ok"`), After: json.RawMessage(`"ok"`)},
				{Field: "findings", Before: json.RawMessage(`["version_header"]`), After: json.RawMessage(`["cert_expiring","version_header"]`)},
			},
		}),
		d.AppendEvent(ctx, db.Event{
			At: now.Add(-26 * time.Hour), Kind: model.EventEOLChanged, Source: "eol", EndpointKey: dbtest.KeyNginx, EndpointID: &nginx.ID,
			Container: "app", Component: "nginx", Summary: "nginx 1.25.3: approaching → eol",
			Changes: []model.FieldChange{
				{Field: "status", Before: json.RawMessage(`"approaching"`), After: json.RawMessage(`"eol"`)},
				{Field: "eolDate", Before: json.RawMessage(`"2024-05-29"`), After: json.RawMessage(`"2024-05-29"`)},
			},
		}),
	)
}

// eolEvaluations covers every status and basis the end-of-life page shows.
func eolEvaluations(ctx context.Context, d *db.DB, now time.Time) error {
	p := func(s string) *string { return &s }
	type ev struct {
		key, container, kind, name string
		version, product, cycle    *string
		eolDate                    *string
		status, basis, reason      string
		distro                     *string
		pkg                        *model.OSPackage
	}
	evs := []ev{
		{dbtest.KeyConfirmed, "app", "os", "almalinux", p("9.4"), p("almalinux"), p("9"), p("2032-05-31"), "distro-supported", "distro",
			"AlmaLinux 9 is supported until 2032-05-31.", p("almalinux 9.4"), nil},
		{dbtest.KeyConfirmed, "app", "component", "tomcat", p("9.0.85"), p("tomcat"), p("9.0"), p("2027-12-31"), "supported", "upstream",
			"Apache Tomcat 9.0 is supported until 2027-12-31.", p("almalinux 9.4"), nil},
		{dbtest.KeyConfirmed, "app", "component", "openssl", p("3.0.7"), p("openssl"), p("3.0"), p("2026-09-07"), "distro-supported", "distro",
			"openssl 3.0.7 is built by AlmaLinux 9, supported until 2032-05-31 (upstream 3.0 ended 2026-09-07).", p("almalinux 9.4"),
			&model.OSPackage{Name: "openssl", Version: "3.0.7-27.el9", Type: "rpm", Vendor: "AlmaLinux"}},
		{dbtest.KeyNginx, "app", "os", "debian", p("11"), p("debian"), p("11"), p("2026-08-31"), "eol", "distro",
			"Debian 11 reached end of life on 2026-08-31.", p("debian 11"), nil},
		{dbtest.KeyNginx, "app", "component", "nginx", p("1.25.3"), p("nginx"), p("1.25"), p("2024-05-29"), "eol", "upstream",
			"nginx 1.25 reached end of life on 2024-05-29.", p("debian 11"), nil},
		{keyCache, "app", "os", "almalinux", p("8.10"), p("almalinux"), p("8"), p("2029-03-01"), "distro-supported", "distro",
			"AlmaLinux 8 is supported until 2029-03-01.", p("almalinux 8.10"), nil},
		{keyCache, "app", "component", "xrootd", p("5.7.1"), p("xrootd"), p("5.7"), p("2027-03-01"), "approaching", "third-party",
			"XRootD 5.7 from a third-party repository reaches end of life on 2027-03-01.", p("almalinux 8.10"),
			&model.OSPackage{Name: "xrootd", Version: "5.7.1-1.el8", Type: "rpm", Vendor: "Example Repo"}},
		{keyCache, "app", "component", "python3", p("3.9.18"), p("python"), p("3.9"), p("2025-10-31"), "unknown", "distro-module",
			"python39 is an AppStream module stream; upstream 3.9 ended 2025-10-31.", p("almalinux 8.10"),
			&model.OSPackage{Name: "python39", Version: "3.9.18-1.module_el8", Type: "rpm", Vendor: "AlmaLinux", Module: "python39:3.9:8090020230810:d63f516d"}},
		{keyAP, "app", "os", "centos", p("7"), p("centos"), p("7"), p("2024-06-30"), "eol", "distro",
			"CentOS 7 reached end of life on 2024-06-30.", p("centos 7"), nil},
		{keyAP, "app", "component", "htcondor", p("25.0.1"), nil, nil, nil, "unknown", "none",
			"HTCondor has no endoflife.date product.", p("centos 7"), nil},
		{keyOrigin, "app", "component", "pelican", p("7.26.3"), nil, nil, nil, "unknown", "none",
			"Pelican has no endoflife.date product.", nil, nil},
		{dbtest.KeyExternalCE1, "", "os", "AlmaLinux9", nil, p("almalinux"), p("9"), p("2032-05-31"), "distro-supported", "distro",
			"The host reports AlmaLinux 9, supported until 2032-05-31.", p("almalinux 9"), nil},
	}
	evals := make([]model.EOLEvaluation, 0, len(evs))
	for _, e := range evs {
		ep, err := endpoint(ctx, d, e.key)
		if err != nil {
			return err
		}
		var scanID int64
		if ep.CurrentScanID != nil {
			scanID = *ep.CurrentScanID
		}
		evals = append(evals, model.EOLEvaluation{
			EndpointID: ep.ID, ScanID: scanID, Container: e.container, Kind: e.kind, Name: e.name, Version: e.version,
			Product: e.product, Cycle: e.cycle, EOLDate: e.eolDate, Status: e.status, Basis: e.basis, Reason: e.reason,
			Distro: e.distro, Package: e.pkg,
		})
	}
	if err := d.ReplaceEOLEvaluations(ctx, evals, "fixturedb", now.Add(-30*time.Minute)); err != nil {
		return err
	}
	return d.SetState(ctx, db.StateEOLFetchedAt, model.FormatTime(now.Add(-5*time.Hour)))
}

// liveChecks: one result per status and finding, run 40 minutes ago. The addresses are from
// 192.0.2.0/24 (TEST-NET-1) and the private 10.0.0.0/8.
func liveChecks(ctx context.Context, d *db.DB, now time.Time) error {
	no, yes := false, true
	tlsOK := func(host string, notAfter time.Time) *model.LiveTLS {
		return &model.LiveTLS{
			Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", Subject: "CN=" + host, SANs: []string{host},
			Issuer: "CN=Example Issuing CA,O=Example CA,C=US", NotBefore: model.FormatTime(notAfter.Add(-90 * day)), NotAfter: model.FormatTime(notAfter),
			ChainValid: true, HostnameMatch: true, TLS10: &no, TLS11: &no,
		}
	}
	dns := func(ip string) model.LiveDNS { return model.LiveDNS{A: []string{ip}, AAAA: []string{}} }
	type check struct {
		key, host string
		port      int
		res       model.LiveCheckResult
	}
	expired := tlsOK("e.example.org", now.Add(-3*day))
	expired.TLS11, expired.HostnameMatch, expired.SANs = &yes, false, []string{"www.example.org"}
	selfSigned := tlsOK("c.example.org", now.Add(200*day))
	selfSigned.ChainValid, selfSigned.ChainError, selfSigned.Issuer = false, "x509: certificate signed by unknown authority", "CN=c.example.org"
	checks := []check{
		{dbtest.KeyConfirmed, "a.example.org", 443, model.LiveCheckResult{Probe: "https", Status: "ok", IP: "192.0.2.10", DNS: dns("192.0.2.10"),
			TLS: tlsOK("a.example.org", now.Add(60*day)),
			HTTP: &model.LiveHTTP{URL: "https://a.example.org/", Status: 200, FinalStatus: 200,
				Headers: map[string]string{"Server": "Apache-Coyote/1.1"}, HSTS: "max-age=31536000"}}},
		{keyCache, "cache.example.org", 8443, model.LiveCheckResult{Probe: "https", Status: "ok", IP: "192.0.2.11", DNS: dns("192.0.2.11"),
			TLS:  tlsOK("cache.example.org", now.Add(9*day)),
			HTTP: &model.LiveHTTP{URL: "https://cache.example.org:8443/", Status: 404, FinalStatus: 404, Headers: map[string]string{}}}},
		{keyCache, "cache.example.org", 1094, model.LiveCheckResult{Probe: "tcp", Status: "ok", IP: "192.0.2.11", DNS: dns("192.0.2.11")}},
		{dbtest.KeyNginx, "e.example.org", 443, model.LiveCheckResult{Probe: "https", Status: "ok", IP: "192.0.2.12", DNS: dns("192.0.2.12"),
			TLS: expired,
			HTTP: &model.LiveHTTP{URL: "https://e.example.org/", Status: 301, Location: "http://e.example.org/", FinalStatus: 301,
				Headers: map[string]string{"Server": "nginx/1.25.3"}}}},
		{dbtest.KeyNoVersion, "b.example.org", 80, model.LiveCheckResult{Probe: "http", Status: "ok", IP: "192.0.2.13", DNS: dns("192.0.2.13"),
			HTTP: &model.LiveHTTP{URL: "http://b.example.org/", Status: 200, FinalStatus: 200, Headers: map[string]string{"X-Powered-By": "PHP/8.1.2"}}}},
		{dbtest.KeyUnverified, "c.example.org", 443, model.LiveCheckResult{Probe: "https", Status: "tls_error", IP: "192.0.2.14", DNS: dns("192.0.2.14"),
			Error: "tls: failed to verify certificate: x509: certificate signed by unknown authority", TLS: selfSigned}},
		{keyAP, "ap.example.org", 9618, model.LiveCheckResult{Probe: "tcp", Status: "unreachable", IP: "192.0.2.15", DNS: dns("192.0.2.15"),
			Error: "dial tcp 192.0.2.15:9618: i/o timeout"}},
		{keyAP, "ap.example.org", 22, model.LiveCheckResult{Probe: "tcp", Status: "ok", IP: "192.0.2.15", DNS: dns("192.0.2.15")}},
		{dbtest.KeyUnscanned, "d.example.org", 443, model.LiveCheckResult{Probe: "tcp", Status: "not_public", DNS: model.LiveDNS{A: []string{"10.0.0.5"}, AAAA: []string{}}}},
		{keyOrigin, "origin.example.org", 443, model.LiveCheckResult{Probe: "https", Status: "dns_error",
			DNS: model.LiveDNS{A: []string{}, AAAA: []string{}, Error: "lookup origin.example.org: no such host"}}},
		{dbtest.KeyExternalPOrigin, "origin1.example.org", 8443, model.LiveCheckResult{Probe: "https", Status: "ok", IP: "192.0.2.16", DNS: dns("192.0.2.16"),
			TLS: tlsOK("origin1.example.org", now.Add(21*day)),
			HTTP: &model.LiveHTTP{URL: "https://origin1.example.org:8443/", Status: 307, Location: "https://origin1.example.org:8443/view/", FinalStatus: 200,
				Headers: map[string]string{}, HSTS: "max-age=63072000"}}},
		{dbtest.KeyExternalCE, "ce.example.org", 9619, model.LiveCheckResult{Probe: "tcp", Status: "ok", IP: "192.0.2.17", DNS: dns("192.0.2.17")}},
	}
	at := now.Add(-40 * time.Minute)
	for _, c := range checks {
		c.res.Host, c.res.Port = c.host, c.port
		b, err := json.Marshal(c.res)
		if err != nil {
			return err
		}
		_, err = d.SaveLiveCheck(ctx, db.LiveCheckRecord{
			LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: c.key, Host: c.host, Port: c.port},
			Probe:        c.res.Probe, Status: c.res.Status, ResultJSON: string(b), Hash: string(b),
		}, at)
		if err != nil {
			return err
		}
	}
	run, err := json.Marshal(model.LiveCheckRun{
		StartedAt: model.FormatTime(at.Add(-time.Minute)), FinishedAt: model.FormatTime(at),
		Endpoints: 13, Targets: len(checks), NoAddress: 1, Changed: 2,
	})
	if err != nil {
		return err
	}
	return errors.Join(
		d.SetState(ctx, db.StateLiveCheckLastRun, string(run)),
		d.SetState(ctx, db.StateTopologyCheckedAt, model.FormatTime(now.Add(-20*time.Minute))),
		d.SetState(ctx, db.StateTopologyWarnings, `["topology/Broken/site.yaml: yaml: line 4: did not find expected key"]`),
	)
}
