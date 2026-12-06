package topology

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Source is the stored commit a query answered from.
type Source struct {
	Commit     *string `json:"commit"`
	CommitTime *string `json:"commitTime"`
	IngestedAt *string `json:"ingestedAt"`
}

func source(ctx context.Context, d *db.DB) (Source, error) {
	st, err := d.GetTopologyStatus(ctx)
	if err != nil {
		return Source{}, err
	}
	return Source{Commit: st.Commit, CommitTime: st.CommitTime, IngestedAt: st.IngestedAt}, nil
}

// terms splits a query into lowercase terms; all must match.
func terms(q string) []string {
	return strings.Fields(strings.ToLower(q))
}

// matchAll reports whether every term is a substring of one of the fields.
func matchAll(ts []string, fields ...string) bool {
	for _, t := range ts {
		if !slices.ContainsFunc(fields, func(f string) bool { return strings.Contains(strings.ToLower(f), t) }) {
			return false
		}
	}
	return true
}

func eqFold(want, got string) bool {
	return want == "" || strings.EqualFold(strings.TrimSpace(want), got)
}

// ResourceBrief is a resource in a list.
type ResourceBrief struct {
	Name          string   `json:"name"`
	ResourceGroup string   `json:"resourceGroup"`
	Site          string   `json:"site"`
	Facility      string   `json:"facility"`
	FQDN          string   `json:"fqdn"`
	Active        bool     `json:"active"`
	Disabled      bool     `json:"disabled"`
	Production    bool     `json:"production"`
	ServiceTypes  []string `json:"serviceTypes"`
}

func brief(r *model.TopologyResource) ResourceBrief {
	types := []string{}
	for _, s := range r.Services {
		types = append(types, s.ServiceType)
	}
	return ResourceBrief{
		Name: r.Name, ResourceGroup: r.ResourceGroup, Site: r.Site, Facility: r.Facility, FQDN: r.FQDN,
		Active: r.Active, Disabled: r.Disabled, Production: r.Production, ServiceTypes: types,
	}
}

// Page is one kind of search result: the total and the first rows.
type Page[T any] struct {
	Total     int  `json:"total"`
	Truncated bool `json:"truncated,omitzero"`
	Rows      []T  `json:"rows"`
}

func page[T any](all []T, limit int) Page[T] {
	n := min(limit, len(all))
	return Page[T]{Total: len(all), Truncated: len(all) > limit, Rows: append([]T{}, all[:n]...)}
}

// SearchResult is what Search found, by kind.
type SearchResult struct {
	Source         Source                            `json:"source"`
	Query          string                            `json:"query"`
	Resources      Page[ResourceBrief]               `json:"resources"`
	ResourceGroups Page[model.TopologyResourceGroup] `json:"resourceGroups"`
	Sites          Page[model.TopologySite]          `json:"sites"`
	Facilities     Page[model.TopologyFacility]      `json:"facilities"`
	VOs            Page[model.TopologyVO]            `json:"vos"`
	Projects       Page[model.TopologyProject]       `json:"projects"`
}

// Search finds resources (by name, host, description, location, service type, tag), resource
// groups, sites, facilities, VOs and projects whose text contains every term of q, at most limit
// of each kind. An empty query matches everything.
func Search(ctx context.Context, d *db.DB, q string, limit int) (SearchResult, error) {
	ts := terms(q)
	out := SearchResult{Query: q}
	var err error
	if out.Source, err = source(ctx, d); err != nil {
		return out, err
	}
	resources, err := d.ListTopologyResources(ctx)
	if err != nil {
		return out, err
	}
	var rs []ResourceBrief
	for i := range resources {
		r := &resources[i]
		fields := []string{r.Name, r.FQDN, r.Description, r.ResourceGroup, r.Site, r.Facility, r.DN}
		fields = append(fields, r.FQDNAliases...)
		fields = append(fields, r.Tags...)
		for _, s := range r.Services {
			fields = append(fields, s.ServiceType, s.FQDN, s.URI)
		}
		if matchAll(ts, fields...) {
			rs = append(rs, brief(r))
		}
	}
	out.Resources = page(rs, limit)

	groups, err := d.ListTopologyResourceGroups(ctx)
	if err != nil {
		return out, err
	}
	out.ResourceGroups = page(filter(groups, func(g *model.TopologyResourceGroup) bool {
		return matchAll(ts, g.Name, g.Site, g.Facility, g.Description, g.SupportCenter)
	}), limit)
	sites, err := d.ListTopologySites(ctx)
	if err != nil {
		return out, err
	}
	out.Sites = page(filter(sites, func(s *model.TopologySite) bool {
		return matchAll(ts, s.Name, s.Facility, s.LongName, s.Description, s.City, s.State, s.Country)
	}), limit)
	facilities, err := d.ListTopologyFacilities(ctx)
	if err != nil {
		return out, err
	}
	out.Facilities = page(filter(facilities, func(f *model.TopologyFacility) bool { return matchAll(ts, f.Name) }), limit)
	vos, err := d.ListTopologyVOs(ctx)
	if err != nil {
		return out, err
	}
	out.VOs = page(filter(vos, func(v *model.TopologyVO) bool {
		return matchAll(ts, append([]string{v.Name, v.LongName, v.Description, v.Community}, v.FieldsOfScience...)...)
	}), limit)
	projects, err := d.ListTopologyProjects(ctx)
	if err != nil {
		return out, err
	}
	out.Projects = page(filter(projects, func(p *model.TopologyProject) bool {
		return matchAll(ts, p.Name, p.PIName, p.Organization, p.Department, p.FieldOfScience, p.Description)
	}), limit)
	return out, nil
}

func filter[T any](in []T, keep func(*T) bool) []T {
	out := []T{}
	for i := range in {
		if keep(&in[i]) {
			out = append(out, in[i])
		}
	}
	return out
}

// ServiceFilter selects registered services. Empty fields do not filter; text fields compare
// case-insensitively.
type ServiceFilter struct {
	// Type is the service type exactly ("CE", "Submit Node", ...).
	Type string
	// VO keeps services of resources the VO owns part of or is allowed on.
	VO            string
	Facility      string
	Site          string
	ResourceGroup string
	Resource      string
	// Host is a substring of the service's or the resource's FQDN.
	Host string
	// Active and Disabled filter on those flags when set.
	Active   *bool
	Disabled *bool
	// IncludeHidden keeps services Topology marks hidden.
	IncludeHidden bool
}

// Matches reports whether s passes the filter.
func (f *ServiceFilter) Matches(s *model.TopologyService) bool {
	if !eqFold(f.Type, s.ServiceType) || !eqFold(f.Facility, s.Facility) || !eqFold(f.Site, s.Site) ||
		!eqFold(f.ResourceGroup, s.ResourceGroup) || !eqFold(f.Resource, s.Resource) {
		return false
	}
	if f.VO != "" && !slices.ContainsFunc(s.VOs, func(v string) bool { return strings.EqualFold(v, strings.TrimSpace(f.VO)) }) {
		return false
	}
	if h := strings.ToLower(strings.TrimSpace(f.Host)); h != "" && !strings.Contains(s.FQDN, h) && !strings.Contains(s.ResourceFQDN, h) {
		return false
	}
	if f.Active != nil && s.Active != *f.Active {
		return false
	}
	if f.Disabled != nil && s.Disabled != *f.Disabled {
		return false
	}
	return f.IncludeHidden || !s.Hidden
}

// ServicesResult is the registered services a filter selected.
type ServicesResult struct {
	Source   Source                  `json:"source"`
	Total    int                     `json:"total"`
	Services []model.TopologyService `json:"services"`
	// Types counts all matching services by type.
	Types map[string]int `json:"types"`
}

// Services lists the registered services that pass f, at most limit of them (0: no limit).
func Services(ctx context.Context, d *db.DB, f ServiceFilter, limit int) (ServicesResult, error) {
	out := ServicesResult{Services: []model.TopologyService{}, Types: map[string]int{}}
	var err error
	if out.Source, err = source(ctx, d); err != nil {
		return out, err
	}
	all, err := d.RegisteredServices(ctx)
	if err != nil {
		return out, err
	}
	for i := range all {
		s := &all[i]
		if !f.Matches(s) {
			continue
		}
		out.Total++
		out.Types[s.ServiceType]++
		if limit <= 0 || len(out.Services) < limit {
			out.Services = append(out.Services, *s)
		}
	}
	return out, nil
}

// Downtime selections.
const (
	WhenCurrent  = "current"
	WhenFuture   = "future"
	WhenUpcoming = "upcoming" // current and future
	WhenPast     = "past"
	WhenAll      = "all"
)

// DowntimeFilter selects downtimes.
type DowntimeFilter struct {
	// When is one of the When* values; empty means WhenUpcoming.
	When     string
	Resource string
	Site     string
	Facility string
	// Host keeps downtimes of resources with this FQDN, alias or service host.
	Host string
}

// ErrBadWhen is returned for an unknown DowntimeFilter.When.
var ErrBadWhen = errors.New("when must be current, future, upcoming, past or all")

// timeframe places a downtime relative to now.
func timeframe(dt *model.TopologyDowntime, now string) string {
	switch {
	case dt.End < now:
		return model.TimeframePast
	case dt.Start > now:
		return model.TimeframeFuture
	default:
		return model.TimeframeCurrent
	}
}

// DowntimesResult is the downtimes a filter selected, latest start first.
type DowntimesResult struct {
	Source    Source                   `json:"source"`
	When      string                   `json:"when"`
	Total     int                      `json:"total"`
	Downtimes []model.TopologyDowntime `json:"downtimes"`
}

// Downtimes lists the downtimes that pass f at time now, at most limit (0: no limit).
func Downtimes(ctx context.Context, d *db.DB, f DowntimeFilter, now time.Time, limit int) (DowntimesResult, error) {
	when := strings.ToLower(strings.TrimSpace(f.When))
	if when == "" {
		when = WhenUpcoming
	}
	out := DowntimesResult{When: when, Downtimes: []model.TopologyDowntime{}}
	since := now
	switch when {
	case WhenCurrent, WhenFuture, WhenUpcoming:
	case WhenPast, WhenAll:
		since = time.Time{}
	default:
		return out, ErrBadWhen
	}
	var err error
	if out.Source, err = source(ctx, d); err != nil {
		return out, err
	}
	var hostResources map[string]bool
	if h := normalizeHost(f.Host); h != "" {
		resources, err := d.ListTopologyResources(ctx)
		if err != nil {
			return out, err
		}
		hostResources = map[string]bool{}
		idx := newHostIndex(resources)
		for _, hit := range idx[h] {
			hostResources[resources[hit.resource].Name] = true
		}
	}
	all, err := d.ListTopologyDowntimes(ctx, since)
	if err != nil {
		return out, err
	}
	nowS := model.FormatTime(now)
	for i := range all {
		dt := &all[i]
		dt.Timeframe = timeframe(dt, nowS)
		switch when {
		case WhenCurrent, WhenFuture, WhenPast:
			if dt.Timeframe != when {
				continue
			}
		case WhenUpcoming:
			if dt.Timeframe == model.TimeframePast {
				continue
			}
		}
		if !eqFold(f.Resource, dt.Resource) || !eqFold(f.Site, dt.Site) || !eqFold(f.Facility, dt.Facility) {
			continue
		}
		if hostResources != nil && !hostResources[dt.Resource] {
			continue
		}
		out.Total++
		if limit <= 0 || len(out.Downtimes) < limit {
			out.Downtimes = append(out.Downtimes, *dt)
		}
	}
	return out, nil
}

// ResourceDetail is one resource in full: its services, its current and future downtimes, its
// most recent past ones, and the inventory endpoints on its hosts.
type ResourceDetail struct {
	Source   Source                 `json:"source"`
	Resource model.TopologyResource `json:"resource"`
	// Downtimes are current and future downtimes, then up to five past ones.
	Downtimes          []model.TopologyDowntime `json:"downtimes"`
	InventoryEndpoints []model.TopologyLink     `json:"inventoryEndpoints"`
}

// ErrNotFound is returned (wrapped) when no resource has the name or host asked for.
var ErrNotFound = errors.New("no such topology resource")

// pastDowntimesShown is how many past downtimes a ResourceDetail lists.
const pastDowntimesShown = 5

// Resource returns the resource named key (case-insensitive) or, failing that, the one whose
// FQDN, alias or service host is key. When several resources share the host, the error names
// them.
func Resource(ctx context.Context, d *db.DB, key string, now time.Time) (*ResourceDetail, error) {
	resources, err := d.ListTopologyResources(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(resources, func(r model.TopologyResource) bool { return strings.EqualFold(r.Name, strings.TrimSpace(key)) })
	if i < 0 {
		hits := newHostIndex(resources)[normalizeHost(key)]
		names := []string{}
		for _, h := range hits {
			if n := resources[h.resource].Name; !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		switch len(names) {
		case 0:
			return nil, fmt.Errorf("%w: %q", ErrNotFound, key)
		case 1:
			i = hits[0].resource
		default:
			return nil, fmt.Errorf("%w: %q is a host of several resources (%s); ask by name", ErrNotFound, key, strings.Join(names, ", "))
		}
	}
	out := &ResourceDetail{Resource: resources[i], Downtimes: []model.TopologyDowntime{}}
	if out.Source, err = source(ctx, d); err != nil {
		return nil, err
	}
	dts, err := d.ListTopologyDowntimes(ctx, time.Time{})
	if err != nil {
		return nil, err
	}
	nowS := model.FormatTime(now)
	var past []model.TopologyDowntime
	for j := range dts {
		dt := dts[j]
		if dt.Resource != out.Resource.Name {
			continue
		}
		dt.Timeframe = timeframe(&dt, nowS)
		if dt.Timeframe == model.TimeframePast {
			past = append(past, dt)
		} else {
			out.Downtimes = append(out.Downtimes, dt)
		}
	}
	out.Downtimes = append(out.Downtimes, past[:min(pastDowntimesShown, len(past))]...)
	links, err := Links(ctx, d)
	if err != nil {
		return nil, err
	}
	out.InventoryEndpoints = filter(links.Links, func(l *model.TopologyLink) bool { return l.Resource == out.Resource.Name })
	return out, nil
}

// hostHit is a resource registered on a host, and how.
type hostHit struct {
	resource int
	kind     string
	// services index the resource's services on that host.
	services []int
}

var matchRank = map[string]int{model.MatchFQDN: 0, model.MatchAlias: 1, model.MatchService: 2}

// serviceHosts are the hosts a service is reachable on or names: its FQDN and the hosts in its
// Details (perfSONAR endpoint, auth_endpoint_override, sam_uri).
func serviceHosts(s *model.TopologyService) []string {
	hosts := []string{s.FQDN}
	if len(s.Details) > 0 {
		var det map[string]any
		if json.Unmarshal(s.Details, &det) == nil {
			for _, k := range []string{"endpoint", "auth_endpoint_override", "endpoint_override", "sam_uri"} {
				if v := detailString(det, k); v != "" {
					if h, _ := SplitAddress(v); h != "" {
						hosts = append(hosts, h)
					}
				}
			}
		}
	}
	return hosts
}

// newHostIndex maps every host Topology names (resource FQDNs, aliases, service hosts) to the
// resources registered on it, one hit per resource with its strongest match.
func newHostIndex(resources []model.TopologyResource) map[string][]hostHit {
	idx := map[string][]hostHit{}
	add := func(host string, ri int, kind string, svc int) {
		if host == "" {
			return
		}
		hits := idx[host]
		j := slices.IndexFunc(hits, func(h hostHit) bool { return h.resource == ri })
		if j < 0 {
			hits = append(hits, hostHit{resource: ri, kind: kind})
			j = len(hits) - 1
		} else if matchRank[kind] < matchRank[hits[j].kind] {
			hits[j].kind = kind
		}
		if svc >= 0 && !slices.Contains(hits[j].services, svc) {
			hits[j].services = append(hits[j].services, svc)
		}
		idx[host] = hits
	}
	for ri := range resources {
		r := &resources[ri]
		add(r.FQDN, ri, model.MatchFQDN, -1)
		for _, a := range r.FQDNAliases {
			add(a, ri, model.MatchAlias, -1)
		}
		for si := range r.Services {
			s := &r.Services[si]
			for _, h := range serviceHosts(s) {
				kind := model.MatchService
				if h == r.FQDN {
					kind = model.MatchFQDN
				} else if slices.Contains(r.FQDNAliases, h) {
					kind = model.MatchAlias
				}
				add(h, ri, kind, si)
			}
			// A service on the resource's own host answers on its aliases too.
			if s.FQDN == r.FQDN {
				for _, a := range r.FQDNAliases {
					add(a, ri, model.MatchAlias, si)
				}
			}
		}
	}
	return idx
}

// endpointHosts are the host names an inventory endpoint answers on: its hosts and the host of
// its address, without wildcards and placeholders.
func endpointHosts(ep *model.EndpointView) []string {
	var out []string
	cands := append([]string{}, ep.Detail.Hosts...)
	if h, _ := SplitAddress(ep.Address); h != "" {
		cands = append(cands, h)
	}
	for _, c := range cands {
		h, _ := SplitAddress(c)
		if h == "" || strings.ContainsAny(h, "*() ") || slices.Contains(out, h) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// LinksResult ties inventory endpoints to Topology resources.
type LinksResult struct {
	Source Source               `json:"source"`
	Links  []model.TopologyLink `json:"links"`
	// Unmatched are listed endpoints with a host name that no Topology resource registers.
	Unmatched []UnmatchedEndpoint `json:"unmatched"`
}

// UnmatchedEndpoint is an inventory endpoint with no Topology resource on its hosts.
type UnmatchedEndpoint struct {
	EndpointKey     string   `json:"endpointKey"`
	EndpointAddress string   `json:"endpointAddress"`
	Cluster         string   `json:"cluster"`
	Namespace       string   `json:"namespace"`
	Hosts           []string `json:"hosts"`
}

// Links matches every listed inventory endpoint's host names against the hosts Topology
// registers (resource FQDNs, FQDN aliases, service hosts) and returns one link per endpoint,
// host and resource. Endpoints with host names but no match are listed as unmatched; endpoints
// with no host name (a dynamic load balancer IP) are in neither list.
func Links(ctx context.Context, d *db.DB) (LinksResult, error) {
	out := LinksResult{Links: []model.TopologyLink{}, Unmatched: []UnmatchedEndpoint{}}
	var err error
	if out.Source, err = source(ctx, d); err != nil {
		return out, err
	}
	resources, err := d.ListTopologyResources(ctx)
	if err != nil {
		return out, err
	}
	eps, err := d.ListEndpointViews(ctx)
	if err != nil {
		return out, err
	}
	out.Links, out.Unmatched = match(resources, eps)
	return out, nil
}

// match is Links on loaded data.
func match(resources []model.TopologyResource, eps []model.EndpointView) ([]model.TopologyLink, []UnmatchedEndpoint) {
	idx := newHostIndex(resources)
	links := []model.TopologyLink{}
	unmatched := []UnmatchedEndpoint{}
	for i := range eps {
		ep := &eps[i]
		hosts := endpointHosts(ep)
		if len(hosts) == 0 {
			continue
		}
		found := false
		for _, h := range hosts {
			for _, hit := range idx[h] {
				found = true
				links = append(links, link(ep, h, &resources[hit.resource], hit))
			}
		}
		if !found {
			unmatched = append(unmatched, UnmatchedEndpoint{
				EndpointKey: ep.Key, EndpointAddress: ep.Address, Cluster: ep.Cluster, Namespace: ep.Namespace, Hosts: hosts,
			})
		}
	}
	return links, unmatched
}

func link(ep *model.EndpointView, host string, r *model.TopologyResource, hit hostHit) model.TopologyLink {
	l := model.TopologyLink{
		EndpointKey: ep.Key, EndpointAddress: ep.Address, Cluster: ep.Cluster, Namespace: ep.Namespace, Host: host,
		Resource: r.Name, ResourceGroup: r.ResourceGroup, Site: r.Site, Facility: r.Facility, Match: hit.kind,
		ServiceTypes: []string{}, Ports: []int{}, Active: r.Active, Disabled: r.Disabled,
	}
	for _, si := range hit.services {
		s := &r.Services[si]
		if !slices.Contains(l.ServiceTypes, s.ServiceType) {
			l.ServiceTypes = append(l.ServiceTypes, s.ServiceType)
		}
		if s.Port == nil {
			continue
		}
		if slices.ContainsFunc(ep.Detail.Ports, func(p model.PortInfo) bool { return p.Port == *s.Port }) && !slices.Contains(l.Ports, *s.Port) {
			l.Ports = append(l.Ports, *s.Port)
		}
	}
	slices.Sort(l.Ports)
	return l
}
