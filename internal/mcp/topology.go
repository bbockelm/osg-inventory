package mcp

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/topology"
)

// Default row limits of the topology tools.
const (
	topologySearchLimit = 20
	topologyListLimit   = 50
)

const topologyHelp = "Data comes from the stored copy of OSG Topology (the public opensciencegrid/topology repository), " +
	"refreshed by the worker; source.commit says which commit. Contacts carry names and Topology IDs only."

func boolSchema(description string) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "boolean", Description: description}
}

func limitOr(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

// addTopologyTools registers the OSG Topology tools.
func addTopologyTools(s *sdk.Server, t *tools) {
	sdk.AddTool(s, &sdk.Tool{
		Name:  "topology_search",
		Title: "Search OSG Topology",
		Description: "Search OSG Topology: resources (by name, FQDN, alias, description, service type, tag, location), " +
			"resource groups, sites, facilities, VOs and projects. Space-separated terms must all match (case-insensitive " +
			"substrings). Results are grouped by kind with totals; the kinds are paged together." + pagingHelp + " " + topologyHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"query":  str("Search terms, e.g. `chtc ce` or `wisconsin`. Empty lists everything."),
				"limit":  limitSchema("Rows per kind", topologySearchLimit),
				"offset": offsetSchema(),
			},
			PropertyOrder: []string{"query", "limit", "offset"},
		},
		Annotations: readOnly(),
	}, t.topologySearch)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "get_topology_resource",
		Title: "Get one OSG Topology resource",
		Description: "One OSG Topology resource in full by name or host (FQDN, alias or service host): its group, site and " +
			"facility, services with host, port and URI, VO ownership, tags, contact names, current and future downtimes " +
			"(plus the last few past ones) and the inventory endpoints on its hosts. " + topologyHelp,
		InputSchema: &jsonschema.Schema{
			Type:       "object",
			Properties: map[string]*jsonschema.Schema{"name": nonEmptyStr("Resource name (e.g. CHTC-ITB-CE) or a host name.")},
			Required:   []string{"name"},
		},
		Annotations: readOnly(),
	}, t.getTopologyResource)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "topology_services",
		Title: "Services registered in OSG Topology",
		Description: "Services registered in OSG Topology, filtered by service type, VO, facility, site, resource group, " +
			"resource, host and flags. Each has fqdn, port (portSource: topology when Topology gives it, conventional " +
			"when it is the type's usual port), uri, active and disabled. types counts the matches by type. Hidden " +
			"services are left out unless includeHidden; get_topology_resource has each service's details." + pagingHelp + " " + topologyHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"type":          str("Service type exactly as Topology names it: CE, Submit Node, Execution Endpoint, Squid, Pelican origin, Pelican cache, XRootD cache server, net.perfSONAR.Latency, ..."),
				"vo":            str("VO owning part of the resource or allowed on it, e.g. OSG, CMS."),
				"facility":      str("Facility (institution) name, exact."),
				"site":          str("Site name, exact."),
				"resourceGroup": str("Resource group name, exact."),
				"resource":      str("Resource name, exact."),
				"host":          str("Substring of the service or resource FQDN."),
				"active":        boolSchema("Only active (true) or inactive (false) resources."),
				"disabled":      boolSchema("Only disabled (true) or enabled (false) resources."),
				"includeHidden": boolSchema("Include services Topology marks hidden."),
				"limit":         limitSchema("Services listed", topologyListLimit),
				"offset":        offsetSchema(),
			},
			PropertyOrder: []string{"type", "vo", "facility", "site", "resourceGroup", "resource", "host", "active", "disabled", "includeHidden", "limit", "offset"},
		},
		Annotations: readOnly(),
	}, t.topologyServices)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "topology_downtimes",
		Title: "OSG Topology downtimes",
		Description: "Downtimes registered in OSG Topology, latest start first, each with timeframe past/current/future. " +
			"when: current, future, upcoming (current and future, the default), past or all." + pagingHelp + " " + topologyHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"when":     {Type: "string", Enum: []any{"current", "future", "upcoming", "past", "all"}, Description: "Which downtimes (default upcoming)."},
				"resource": str("Resource name, exact."),
				"site":     str("Site name, exact."),
				"facility": str("Facility name, exact."),
				"host":     str("Host name of the resource (FQDN, alias or service host)."),
				"limit":    limitSchema("Downtimes listed", topologyListLimit),
				"offset":   offsetSchema(),
			},
			PropertyOrder: []string{"when", "resource", "site", "facility", "host", "limit", "offset"},
		},
		Annotations: readOnly(),
	}, t.topologyDowntimes)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "topology_links",
		Title: "Inventory endpoints registered in OSG Topology",
		Description: "Which inventory endpoints are registered in OSG Topology: each link ties an endpoint host to the " +
			"resource whose FQDN (match fqdn), alias (alias) or service host (service) it is, with the resource's service " +
			"types on that host and the ports both sides list. unmatched lists endpoints whose host names no resource " +
			"registers (endpoints without a host name, such as dynamic load balancer IPs, are in neither). Both are ordered by " +
			"endpoint key and paged together." + pagingHelp + " " + topologyHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"endpoint":  str("Only this inventory endpoint key."),
				"resource":  str("Only links to this Topology resource name."),
				"unmatched": boolSchema("List only the unmatched endpoints."),
				"limit":     limitSchema("Links and unmatched endpoints listed", topologyListLimit),
				"offset":    offsetSchema(),
			},
			PropertyOrder: []string{"endpoint", "resource", "unmatched", "limit", "offset"},
		},
		Annotations: readOnly(),
	}, t.topologyLinks)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "topology_status",
		Title: "OSG Topology copy status",
		Description: "Which commit of the OSG Topology repository is stored, when it was ingested and last checked, the " +
			"last fetch error, files the ingest skipped, and row counts.",
		InputSchema: &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{}},
		Annotations: readOnly(),
	}, t.topologyStatus)
}

type topologySearchInput struct {
	Query  string `json:"query,omitempty"`
	Limit  *int   `json:"limit,omitempty"`
	Offset int    `json:"offset,omitempty"`
}

type topologySearchOutput struct {
	topology.SearchResult
	paging
}

// pageKind is the page of k rows of one kind of topology_search result.
func pageKind[T any](p *pager, all topology.Page[T], k int) topology.Page[T] {
	return topology.Page[T]{Total: all.Total, Truncated: p.partial(all.Total, k), Rows: pageOf(p, all.Rows, k)}
}

func (t *tools) topologySearch(ctx context.Context, _ *sdk.CallToolRequest, in topologySearchInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := topology.Search(ctx, d, in.Query, math.MaxInt)
	if err != nil {
		return nil, nil, err
	}
	// Resource group names are unique within a site only.
	slices.SortStableFunc(res.ResourceGroups.Rows, func(a, b model.TopologyResourceGroup) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Facility, b.Facility), strings.Compare(a.Site, b.Site))
	})
	p := t.pager(in.Offset, in.Limit, topologySearchLimit, "rows", "more query terms",
		list{"resources", res.Resources.Total}, list{"resourceGroups", res.ResourceGroups.Total}, list{"sites", res.Sites.Total},
		list{"facilities", res.Facilities.Total}, list{"vos", res.VOs.Total}, list{"projects", res.Projects.Total})
	return p.fit(func(k int) any {
		return topologySearchOutput{SearchResult: topology.SearchResult{
			Source: res.Source, Query: res.Query, Resources: pageKind(p, res.Resources, k),
			ResourceGroups: pageKind(p, res.ResourceGroups, k), Sites: pageKind(p, res.Sites, k),
			Facilities: pageKind(p, res.Facilities, k), VOs: pageKind(p, res.VOs, k), Projects: pageKind(p, res.Projects, k),
		}, paging: p.info(k)}
	})
}

type topologyResourceInput struct {
	Name string `json:"name"`
}

func (t *tools) getTopologyResource(ctx context.Context, _ *sdk.CallToolRequest, in topologyResourceInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := topology.Resource(ctx, d, in.Name, t.now())
	if errors.Is(err, topology.ErrNotFound) {
		// A sentence for the model, as the client shows it.
		return nil, nil, errors.New(strings.TrimSuffix(err.Error(), ".") + ". Find resources with topology_search.")
	}
	if err != nil {
		return nil, nil, err
	}
	return text(res)
}

type topologyServicesInput struct {
	Type          string `json:"type,omitempty"`
	VO            string `json:"vo,omitempty"`
	Facility      string `json:"facility,omitempty"`
	Site          string `json:"site,omitempty"`
	ResourceGroup string `json:"resourceGroup,omitempty"`
	Resource      string `json:"resource,omitempty"`
	Host          string `json:"host,omitempty"`
	Active        *bool  `json:"active,omitempty"`
	Disabled      *bool  `json:"disabled,omitempty"`
	IncludeHidden bool   `json:"includeHidden,omitempty"`
	Limit         *int   `json:"limit,omitempty"`
	Offset        int    `json:"offset,omitempty"`
}

type topologyServicesOutput struct {
	topology.ServicesResult
	paging
}

func (t *tools) topologyServices(ctx context.Context, _ *sdk.CallToolRequest, in topologyServicesInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	f := topology.ServiceFilter{
		Type: in.Type, VO: in.VO, Facility: in.Facility, Site: in.Site, ResourceGroup: in.ResourceGroup, Resource: in.Resource,
		Host: in.Host, Active: in.Active, Disabled: in.Disabled, IncludeHidden: in.IncludeHidden,
	}
	res, err := topology.Services(ctx, d, f, 0)
	if err != nil {
		return nil, nil, err
	}
	// Details stay in get_topology_resource: they are noise in a list.
	for i := range res.Services {
		res.Services[i].Details = nil
	}
	p := t.pager(in.Offset, in.Limit, topologyListLimit, "services", "type, vo, site, resource or host",
		list{"services", res.Total})
	return p.fit(func(k int) any {
		page := res
		page.Services = pageOf(p, res.Services, k)
		return topologyServicesOutput{ServicesResult: page, paging: p.info(k)}
	})
}

type topologyDowntimesInput struct {
	When     string `json:"when,omitempty"`
	Resource string `json:"resource,omitempty"`
	Site     string `json:"site,omitempty"`
	Facility string `json:"facility,omitempty"`
	Host     string `json:"host,omitempty"`
	Limit    *int   `json:"limit,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

type topologyDowntimesOutput struct {
	topology.DowntimesResult
	paging
}

func (t *tools) topologyDowntimes(ctx context.Context, _ *sdk.CallToolRequest, in topologyDowntimesInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	f := topology.DowntimeFilter{When: in.When, Resource: in.Resource, Site: in.Site, Facility: in.Facility, Host: in.Host}
	res, err := topology.Downtimes(ctx, d, f, t.now(), 0)
	if err != nil {
		return nil, nil, err
	}
	p := t.pager(in.Offset, in.Limit, topologyListLimit, "downtimes", "when, resource, site, facility or host",
		list{"downtimes", res.Total})
	return p.fit(func(k int) any {
		page := res
		page.Downtimes = pageOf(p, res.Downtimes, k)
		return topologyDowntimesOutput{DowntimesResult: page, paging: p.info(k)}
	})
}

type topologyLinksInput struct {
	Endpoint  string `json:"endpoint,omitempty"`
	Resource  string `json:"resource,omitempty"`
	Unmatched bool   `json:"unmatched,omitempty"`
	Limit     *int   `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

type topologyLinksOutput struct {
	Source         topology.Source              `json:"source"`
	LinksTotal     *int                         `json:"linksTotal,omitempty"`
	Links          []model.TopologyLink         `json:"links,omitzero"`
	UnmatchedTotal int                          `json:"unmatchedTotal"`
	Unmatched      []topology.UnmatchedEndpoint `json:"unmatched"`
	paging
}

func (t *tools) topologyLinks(ctx context.Context, _ *sdk.CallToolRequest, in topologyLinksInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := topology.Links(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	var links []model.TopologyLink
	unmatched := []topology.UnmatchedEndpoint{}
	if !in.Unmatched {
		links = []model.TopologyLink{}
		for _, l := range res.Links {
			if (in.Endpoint == "" || l.EndpointKey == in.Endpoint) && (in.Resource == "" || strings.EqualFold(l.Resource, in.Resource)) {
				links = append(links, l)
			}
		}
	}
	if in.Resource == "" {
		for _, u := range res.Unmatched {
			if in.Endpoint == "" || u.EndpointKey == in.Endpoint {
				unmatched = append(unmatched, u)
			}
		}
	}
	// Endpoints come in no particular order; within one, links keep their host and resource order.
	slices.SortStableFunc(links, func(a, b model.TopologyLink) int { return strings.Compare(a.EndpointKey, b.EndpointKey) })
	slices.SortStableFunc(unmatched, func(a, b topology.UnmatchedEndpoint) int { return strings.Compare(a.EndpointKey, b.EndpointKey) })
	p := t.pager(in.Offset, in.Limit, topologyListLimit, "rows", "endpoint, resource or unmatched",
		list{"links", len(links)}, list{"unmatched", len(unmatched)})
	return p.fit(func(k int) any {
		out := topologyLinksOutput{Source: res.Source, UnmatchedTotal: len(unmatched), Unmatched: pageOf(p, unmatched, k), paging: p.info(k)}
		if links != nil {
			n := len(links)
			out.LinksTotal, out.Links = &n, pageOf(p, links, k)
		}
		return out
	})
}

func (t *tools) topologyStatus(ctx context.Context, _ *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	st, err := d.GetTopologyStatus(ctx)
	if err != nil {
		return nil, nil, err
	}
	return text(st)
}
