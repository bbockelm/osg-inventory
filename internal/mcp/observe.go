package mcp

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/versions"
)

// Limits of service_versions.
const (
	// DefaultObservationLimit is how many observations and census groups are listed by default.
	DefaultObservationLimit = 50
	// censusTop is how many values the kernel and site rollups list.
	censusTop = 25
)

func addObserveTools(s *sdk.Server, t *tools) {
	sdk.AddTool(s, &sdk.Tool{
		Name:  "service_versions",
		Title: "Versions advertised by external OSG services",
		Description: "What OSG services outside the GitOps repository advertise about themselves, polled by the worker: " +
			"HTCondor-CEs from the CE central collector (htcondor-ce and htcondor versions, OS, OSG resource names), " +
			"OSPool access points (schedd ads: htcondor version, OS) and Pelican/OSDF origins, caches and the director " +
			"(pelican version, health). versions counts each software version; observations lists the services " +
			"(fqdn, port, service, os, software, attrs). The census aggregates the OSPool execute points by OS " +
			"(OpSysAndVer, the OS jobs see, which is the pilot container's when there is one), HTCondor version, " +
			"host kernel and site; groups are listed when query is set. sources gives each source's last poll, " +
			"including errors (an anonymous query the collector refused shows up there). versions and the census rollups " +
			"cover every match; the observations and census groups lists are paged together." + pagingHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"software":     str("Software name: htcondor, htcondor-ce or pelican."),
				"service":      str("Service: htcondor-ce, schedd, origin, cache or director."),
				"source":       str("Source: ce, ospool or pelican."),
				"query":        str("Case-insensitive substring of FQDN, name or an attribute (site, resource, URL); also filters census groups."),
				"includeStale": {Type: "boolean", Description: "Include services the latest successful poll no longer saw."},
				"census":       {Type: "boolean", Description: "Include the OSPool execute-point census (default true)."},
				"limit":        limitSchema("Observations and census groups listed", DefaultObservationLimit),
				"offset":       offsetSchema(),
			},
			PropertyOrder: []string{"software", "service", "source", "query", "includeStale", "census", "limit", "offset"},
		},
		Annotations: readOnly(),
	}, t.serviceVersions)
}

type serviceVersionsInput struct {
	Software     string `json:"software,omitempty"`
	Service      string `json:"service,omitempty"`
	Source       string `json:"source,omitempty"`
	Query        string `json:"query,omitempty"`
	IncludeStale bool   `json:"includeStale,omitempty"`
	Census       *bool  `json:"census,omitempty"`
	Limit        *int   `json:"limit,omitempty"`
	Offset       int    `json:"offset,omitempty"`
}

type versionCount struct {
	Software string `json:"software"`
	Version  string `json:"version"`
	Service  string `json:"service"`
	Count    int    `json:"count"`
}

type observedService struct {
	Source    string            `json:"source"`
	FQDN      string            `json:"fqdn"`
	Port      int               `json:"port"`
	Service   string            `json:"service"`
	Name      string            `json:"name"`
	OS        *string           `json:"os"`
	Software  []string          `json:"software"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	LastSeen  string            `json:"lastSeen"`
	ChangedAt string            `json:"changedAt"`
	Current   bool              `json:"current"`
}

type observationGroup struct {
	Total     int               `json:"total"`
	Truncated bool              `json:"truncated,omitzero"`
	Rows      []observedService `json:"rows"`
}

type censusOutput struct {
	PolledAt        string              `json:"polledAt"`
	Totals          model.CensusCount   `json:"totals"`
	ByOS            []model.CensusCount `json:"byOs"`
	ByCondorVersion []model.CensusCount `json:"byCondorVersion"`
	ByKernel        []model.CensusCount `json:"byKernel"`
	BySite          []model.CensusCount `json:"bySite"`
	// Groups are the census groups matching query, when one is given; GroupsTotal counts them.
	Groups          []model.CensusGroup `json:"groups,omitempty"`
	GroupsTotal     int                 `json:"groupsTotal,omitzero"`
	GroupsTruncated bool                `json:"groupsTruncated,omitzero"`
}

type serviceVersionsOutput struct {
	Sources      []model.ObserveSourceStatus `json:"sources"`
	Versions     []versionCount              `json:"versions"`
	Observations observationGroup            `json:"observations"`
	Census       *censusOutput               `json:"census,omitempty"`
	paging
}

func groupMatches(g *model.CensusGroup, q string) bool {
	for _, v := range []string{g.Site, g.Resource, g.OS, g.CondorVersion, g.Kernel, g.Arch} {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

func (t *tools) serviceVersions(ctx context.Context, _ *sdk.CallToolRequest, in serviceVersionsInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := d.GetObservations(ctx, model.ObservationsParams{
		Source: in.Source, Service: in.Service, Software: in.Software, Q: in.Query, IncludeStale: in.IncludeStale,
	})
	if err != nil {
		return nil, nil, err
	}
	versionCounts := []versionCount{}
	counts := map[versionCount]int{}
	for _, o := range res.Observations {
		for _, sw := range o.Software {
			if in.Software == "" || strings.EqualFold(sw.Name, in.Software) {
				counts[versionCount{Software: sw.Name, Version: sw.Version, Service: o.Service}]++
			}
		}
	}
	for k, n := range counts {
		k.Count = n
		versionCounts = append(versionCounts, k)
	}
	slices.SortFunc(versionCounts, func(a, b versionCount) int {
		return cmp.Or(cmp.Compare(a.Software, b.Software), cmp.Compare(a.Service, b.Service), versions.Compare(b.Version, a.Version),
			cmp.Compare(a.Version, b.Version))
	})
	rows := make([]observedService, len(res.Observations))
	for i, o := range res.Observations {
		sw := make([]string, len(o.Software))
		for j, s := range o.Software {
			sw[j] = s.Name + " " + s.Version
		}
		rows[i] = observedService{
			Source: o.Source, FQDN: o.FQDN, Port: o.Port, Service: o.Service, Name: o.Name, OS: o.OS, Software: sw,
			Attrs: o.Attrs, LastSeen: o.LastSeen, ChangedAt: o.ChangedAt, Current: o.Current,
		}
	}
	c := res.Census
	if in.Census != nil && !*in.Census {
		c = nil
	}
	var groups []model.CensusGroup
	if q := strings.ToLower(in.Query); c != nil && q != "" {
		for i := range c.Groups {
			if groupMatches(&c.Groups[i], q) {
				groups = append(groups, c.Groups[i])
			}
		}
	}
	p := t.pager(in.Offset, in.Limit, DefaultObservationLimit, "rows", "software, service, source or query",
		list{"observations", len(rows)}, list{"census groups", len(groups)})
	return p.fit(func(k int) any {
		out := serviceVersionsOutput{
			Sources: res.Sources, Versions: versionCounts,
			Observations: observationGroup{Total: len(rows), Truncated: p.partial(len(rows), k), Rows: pageOf(p, rows, k)},
			paging:       p.info(k),
		}
		if len(res.Sources) == 0 {
			out.Note = "No observations yet: the worker has not polled the external sources (or OBSERVE_SOURCES is none)."
		}
		if c != nil {
			out.Census = &censusOutput{
				PolledAt: c.PolledAt, Totals: c.Totals, ByOS: c.ByOS, ByCondorVersion: c.ByCondorVersion,
				ByKernel: c.ByKernel[:min(censusTop, len(c.ByKernel))], BySite: c.BySite[:min(censusTop, len(c.BySite))],
			}
			if len(groups) > 0 {
				out.Census.Groups, out.Census.GroupsTotal = pageOf(p, groups, k), len(groups)
				out.Census.GroupsTruncated = p.partial(len(groups), k)
			}
		}
		return out
	})
}
