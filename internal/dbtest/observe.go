package dbtest

import (
	"context"
	"testing"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Observe records one poll per observation source at T0: two HTCondor-CEs, one access point and
// a two-group census in the OSPool, one origin and one cache behind a director, and a failed
// later poll of the CE source.
func Observe(t testing.TB, d *db.DB) {
	t.Helper()
	ctx := context.Background()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	alma, x86 := "AlmaLinux9", "x86_64"
	ce := func(fqdn, ceVersion, resource string) model.ServiceObservation {
		return model.ServiceObservation{FQDN: fqdn, Port: 9619, Service: "htcondor-ce", Name: fqdn, OS: &alma, Arch: &x86,
			Software: []model.AdvertisedSoftware{{Name: "htcondor-ce", Version: ceVersion}, {Name: "htcondor", Version: "25.15.16"}},
			Attrs:    map[string]string{"resource": resource}}
	}
	const year = 365 * day
	ok(d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "ce", Target: "collector.example.org:9619", StartedAt: T0, FinishedAt: T0, Status: db.ObserveOK,
		Observations: []model.ServiceObservation{ce("ce1.example.org", "25.7.0", "CE1"), ce("ce2.example.org", "24.0.1", "CE2")},
	}, year))
	ok(d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "ce", Target: "collector.example.org:9619", StartedAt: T0.Add(day), FinishedAt: T0.Add(day), Status: db.ObserveFailed,
		Error: "query schedd ads from collector.example.org:9619: DENIED",
	}, year))
	ok(d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "ospool", Target: "cm.example.org:9618", StartedAt: T0, FinishedAt: T0, Status: db.ObserveOK,
		Observations: []model.ServiceObservation{{FQDN: "ap1.example.edu", Port: 9618, Service: "schedd", Name: "ap1.example.edu",
			OS: &alma, Arch: &x86, Software: []model.AdvertisedSoftware{{Name: "htcondor", Version: "25.0.12"}}}},
		Census: []model.CensusGroup{
			{Site: "SiteA", Resource: "SiteA-CE1", OS: "AlmaLinux9", CondorVersion: "26.2.1", Kernel: "5.14.0-570.el9.x86_64", Arch: "X86_64", Startds: 10, Slots: 40, Cpus: 80},
			{Site: "SiteB", Resource: "SiteB-CE", OS: "CentOS7", CondorVersion: "23.10.36", Kernel: "3.10.0-1160.el7.x86_64", Arch: "X86_64", Startds: 3, Slots: 3, Cpus: 12},
		},
	}, year))
	ok(d.RecordObservePoll(ctx, db.ObservePollRecord{
		Source: "pelican", Target: "https://director.example.org", StartedAt: T0, FinishedAt: T0, Status: db.ObserveOK,
		Observations: []model.ServiceObservation{
			{FQDN: "origin1.example.org", Port: 8443, Service: "origin", Name: "origin1.example.org",
				Software: []model.AdvertisedSoftware{{Name: "pelican", Version: "7.27.2"}}, Attrs: map[string]string{"storageType": "posix"}},
			{FQDN: "cache1.example.org", Port: 8443, Service: "cache", Name: "CACHE-1",
				Software: []model.AdvertisedSoftware{{Name: "pelican", Version: "26.0.2"}}},
		},
	}, year))
}
