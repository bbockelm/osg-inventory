package observe

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Ad types as golang-htcondor names them.
const (
	adTypeSchedd = "Schedd"
	adTypeStartd = "Startd"
)

// ceProjection is what is read from a CE's schedd ad in the CE collector.
var ceProjection = []string{
	"Name", "Machine", "MyAddress", "CollectorHost", "CondorVersion", "CondorPlatform", "HTCondorCEVersion",
	"OSG_Resource", "OSG_ResourceGroup", "OSG_BatchSystems", "OSG_HOSTED_CE",
}

// scheddProjection is what is read from an access point's schedd ad in the OSPool.
var scheddProjection = []string{"Name", "Machine", "MyAddress", "CondorVersion", "CondorPlatform"}

// startdProjection is what the execute-point census reads from each slot ad. OpSysAndVer is
// the OS the job sees (inside the pilot's container when there is one); OSG_OS_KERNEL is the
// host's kernel.
var startdProjection = []string{
	"Name", "Machine", "GLIDEIN_Site", "GLIDEIN_ResourceName", "OpSysAndVer", "CondorVersion", "OSG_OS_KERNEL",
	"Arch", "TotalCpus",
}

const (
	defaultCEPort     = 9619
	defaultSchedPort  = 9618
	serviceCE         = "htcondor-ce"
	serviceSchedd     = "schedd"
	softwareHTCondor  = "htcondor"
	softwareCE        = "htcondor-ce"
	softwarePelican   = "pelican"
	servicePelicanDir = "director"
)

// ceObservation reads a CE's schedd ad. The CE is identified by its collector host (the
// address it is contacted at), else its Machine and the port of MyAddress.
func ceObservation(ad *classad.ClassAd) (model.ServiceObservation, bool) {
	fqdn, port := hostPort(attr(ad, "CollectorHost"), 0)
	if fqdn == "" {
		fqdn = strings.ToLower(attr(ad, "Machine"))
	}
	if port == 0 {
		port = sinfulPort(attr(ad, "MyAddress"))
	}
	if port == 0 {
		port = defaultCEPort
	}
	name := attr(ad, "Name")
	if fqdn == "" || name == "" {
		return model.ServiceObservation{}, false
	}
	arch, opsys := condorPlatform(attr(ad, "CondorPlatform"))
	return model.ServiceObservation{
		FQDN: fqdn, Port: port, Service: serviceCE, Name: name, OS: optional(opsys), Arch: optional(arch),
		Software: software(softwareCE, attr(ad, "HTCondorCEVersion"), softwareHTCondor, condorVersion(attr(ad, "CondorVersion"))),
		Attrs: attrs("resource", attr(ad, "OSG_Resource"), "resourceGroup", attr(ad, "OSG_ResourceGroup"),
			"batchSystems", attr(ad, "OSG_BatchSystems"), "hosted", boolAttr(ad, "OSG_HOSTED_CE")),
	}, true
}

// scheddObservation reads an access point's schedd ad.
func scheddObservation(ad *classad.ClassAd) (model.ServiceObservation, bool) {
	fqdn := strings.ToLower(attr(ad, "Machine"))
	name := attr(ad, "Name")
	if fqdn == "" || name == "" {
		return model.ServiceObservation{}, false
	}
	port := sinfulPort(attr(ad, "MyAddress"))
	if port == 0 {
		port = defaultSchedPort
	}
	arch, opsys := condorPlatform(attr(ad, "CondorPlatform"))
	return model.ServiceObservation{
		FQDN: fqdn, Port: port, Service: serviceSchedd, Name: name, OS: optional(opsys), Arch: optional(arch),
		Software: software(softwareHTCondor, condorVersion(attr(ad, "CondorVersion"))),
		Attrs:    map[string]string{},
	}, true
}

func (r *Runner) pollCE(ctx context.Context) *result {
	res := &result{target: r.cfg.CECollector, parts: 1}
	err := r.query(ctx, r.cfg.CECollector, adTypeSchedd, ceProjection, func(ad *classad.ClassAd) error {
		if o, ok := ceObservation(ad); ok {
			res.observations = append(res.observations, o)
		}
		return nil
	})
	if err != nil {
		res.fail(err)
		res.observations = nil
	}
	return res
}

func (r *Runner) pollOSPool(ctx context.Context) *result {
	res := &result{target: r.cfg.OSPoolCollector, parts: 2}
	var schedds []model.ServiceObservation
	err := r.query(ctx, r.cfg.OSPoolCollector, adTypeSchedd, scheddProjection, func(ad *classad.ClassAd) error {
		if o, ok := scheddObservation(ad); ok {
			schedds = append(schedds, o)
		}
		return nil
	})
	if err != nil {
		res.fail(err)
	} else {
		res.observations = schedds
	}
	c := newCensus()
	if err := r.query(ctx, r.cfg.OSPoolCollector, adTypeStartd, startdProjection, func(ad *classad.ClassAd) error {
		c.add(ad)
		return nil
	}); err != nil {
		res.fail(err)
	} else {
		res.census = c.groups()
	}
	return res
}

type censusKey struct {
	site, resource, os, version, kernel, arch string
}

type censusAgg struct {
	slots int
	// cpus is each startd's TotalCpus, by startd name.
	cpus map[string]int
}

// census aggregates slot ads into groups of execute points.
type census struct {
	byKey map[censusKey]*censusAgg
}

func newCensus() *census { return &census{byKey: map[censusKey]*censusAgg{}} }

// startdName is the daemon a slot belongs to: Name after the slot prefix
// ("slot1_7@glidein_5008_357482018@host" is glidein_5008_357482018@host), else Machine.
func startdName(ad *classad.ClassAd) string {
	name := attr(ad, "Name")
	if _, rest, ok := strings.Cut(name, "@"); ok && rest != "" {
		return rest
	}
	if m := attr(ad, "Machine"); m != "" {
		return m
	}
	return name
}

func (c *census) add(ad *classad.ClassAd) {
	k := censusKey{
		site: attr(ad, "GLIDEIN_Site"), resource: attr(ad, "GLIDEIN_ResourceName"), os: attr(ad, "OpSysAndVer"),
		version: condorVersion(attr(ad, "CondorVersion")), kernel: attr(ad, "OSG_OS_KERNEL"), arch: attr(ad, "Arch"),
	}
	g := c.byKey[k]
	if g == nil {
		g = &censusAgg{cpus: map[string]int{}}
		c.byKey[k] = g
	}
	g.slots++
	g.cpus[startdName(ad)] = numAttr(ad, "TotalCpus")
}

// groups returns the aggregates, largest first.
func (c *census) groups() []model.CensusGroup {
	out := make([]model.CensusGroup, 0, len(c.byKey))
	for k, g := range c.byKey {
		cpus := 0
		for _, n := range g.cpus {
			cpus += n
		}
		out = append(out, model.CensusGroup{
			Site: k.site, Resource: k.resource, OS: k.os, CondorVersion: k.version, Kernel: k.kernel, Arch: k.arch,
			Startds: len(g.cpus), Slots: g.slots, Cpus: cpus,
		})
	}
	slices.SortFunc(out, func(a, b model.CensusGroup) int {
		return cmp.Or(cmp.Compare(b.Startds, a.Startds), cmp.Compare(a.Site, b.Site), cmp.Compare(a.Resource, b.Resource),
			cmp.Compare(a.OS, b.OS), cmp.Compare(a.CondorVersion, b.CondorVersion), cmp.Compare(a.Kernel, b.Kernel),
			cmp.Compare(a.Arch, b.Arch))
	})
	return out
}
