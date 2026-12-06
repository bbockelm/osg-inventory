// Package external lists OSG services that are not in the GitOps repository as inventory
// endpoints of origin "external": the services OSG Topology registers and the services that
// advertise themselves to the observe sources (HTCondor-CE collector, OSPool central manager,
// Pelican directors), joined by host.
//
// # Which services
//
// A service belongs to a role (see Roles): CE, access point, Pelican or XRootD origin, cache,
// director, HTCondor collector, XRootD component, Squid. Topology service types outside these
// roles (perfSONAR, GridFTP, SRM, execution endpoints, ...) are not listed. A Topology service
// is listed when its resource is active, neither it nor its group is disabled, and Topology does
// not hide it; one that fails this is still attached (with its flags, and a note) to an
// observation it matches, since the service evidently answers.
//
// # Matching observations to Topology
//
// An observation matches the Topology services of its role, in this order: those of the
// resource it names (a CE ad's resource attribute, a Pelican server's registered name); then,
// on its host (the service's host or the resource's FQDN), the one registering its port; then,
// when it is the only observation of its role on that host, all of that host's. Observations
// matching nothing are listed in namespace "unregistered". Topology services matching no
// observation are listed on their own, one endpoint per role and host.
//
// # Ports and keys
//
// An observed endpoint's port is the one it advertises (the CE and schedd address, the Pelican
// URL's port); a Topology-only one's is the port Topology gives, else the service type's
// conventional port, else none. Keys are external/<role>/<host>, with :<port> appended when
// several observations of the role share the host (several origins on one machine), so that
// a service's key does not change when it is first observed or registered.
//
// # One host, several services
//
// A host with services of several roles (a CE that is also a Squid) has one endpoint per role.
// Topology services of one role on one host (a resource registered as both Pelican origin and
// XRootD origin server, or two resources on one CE) are one endpoint listing all of them.
package external

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Cluster is the cluster of every external endpoint.
const Cluster = "external"

// NamespaceUnregistered is the namespace of observed services Topology does not list.
const NamespaceUnregistered = "unregistered"

// ScanModel is the scans.model of the scans that record what external endpoints advertise.
const ScanModel = "observe"

// ObservationGrace keeps an observation that the latest successful poll of its source missed for
// this long, so that one missed poll does not remove and revive an endpoint.
const ObservationGrace = 24 * time.Hour

// PortNameHTTPS names an endpoint port that speaks HTTPS (a Pelican server's URL); the live
// checks probe it with TLS and HTTP. Other ports get a TCP connect only.
const PortNameHTTPS = "https"

// Role is a family of services listed as external endpoints.
type Role struct {
	// Slug is the role's segment of the endpoint key.
	Slug string
	// Kind is the source kind of an endpoint of the role Topology does not list.
	Kind string
	// TopologyTypes are the Topology service types of the role, preferred first: the first
	// type present names an endpoint's source kind.
	TopologyTypes []string
	// Observed is the observation service of the role; "" when no source observes it.
	Observed string
}

// Roles are the services listed as external endpoints.
var Roles = []Role{
	{Slug: "ce", Kind: "CE", TopologyTypes: []string{"CE"}, Observed: "htcondor-ce"},
	{Slug: "ap", Kind: "Access Point", TopologyTypes: []string{"Submit Node"}, Observed: "schedd"},
	{Slug: "origin", Kind: "Pelican origin", TopologyTypes: []string{"Pelican origin", "XRootD origin server"}, Observed: "origin"},
	{Slug: "cache", Kind: "Pelican cache", TopologyTypes: []string{"Pelican cache", "XRootD cache server"}, Observed: "cache"},
	{Slug: "director", Kind: "Pelican director", Observed: "director"},
	{Slug: "collector", Kind: "Condor Collector", TopologyTypes: []string{"Condor Collector"}},
	{Slug: "xrootd", Kind: "XRootD component", TopologyTypes: []string{"XRootD component"}},
	{Slug: "squid", Kind: "Squid", TopologyTypes: []string{"Squid"}},
}

func roleOfType(serviceType string) *Role {
	for i := range Roles {
		if slices.Contains(Roles[i].TopologyTypes, serviceType) {
			return &Roles[i]
		}
	}
	return nil
}

func roleOfObservation(service string) *Role {
	for i := range Roles {
		if Roles[i].Observed != "" && Roles[i].Observed == service {
			return &Roles[i]
		}
	}
	return nil
}

// stableAttrs are the observation attributes an endpoint's detail keeps; health and status
// flags change from poll to poll and are left out.
var stableAttrs = []string{"resource", "resourceGroup", "batchSystems", "hosted", "url", "webUrl", "storageType", "director", "fromTopology"}

// Endpoint is one external endpoint as Build derives it.
type Endpoint struct {
	Record model.EndpointRecord
	// Registered is true when Topology lists the service, Observed when a source saw it.
	Registered bool
	Observed   bool
	// Components are what the service advertises, as an observe scan records them; Summary is
	// that scan's summary. Both are empty when nothing was observed.
	Components []model.Component
	Summary    string
}

type service struct {
	model.TopologyService
	role *Role
	// live: the resource is active, not disabled, and the service is not hidden.
	live bool
	obs  int // index of the matched observation, -1 when none
}

type observation struct {
	model.ServiceObservation
	role *Role
}

// keep reports whether an observation is recent enough to list.
func keep(o *model.ServiceObservation, now time.Time) bool {
	if o.Current {
		return true
	}
	t, err := model.ParseTime(o.LastSeen)
	return err == nil && !t.Before(now.Add(-ObservationGrace))
}

// Build derives the external endpoints from the registered Topology services (read at
// topologyCommit) and the stored observations, as of now. The result is sorted by key.
func Build(services []model.TopologyService, observations []model.ServiceObservation, topologyCommit string, now time.Time) []Endpoint {
	var obs []observation
	for i := range observations {
		o := &observations[i]
		if r := roleOfObservation(o.Service); r != nil && o.FQDN != "" && keep(o, now) {
			obs = append(obs, observation{ServiceObservation: *o, role: r})
		}
	}
	var svcs []service
	for i := range services {
		s := &services[i]
		if r := roleOfType(s.ServiceType); r != nil && s.FQDN != "" {
			svcs = append(svcs, service{TopologyService: *s, role: r, live: s.Active && !s.Disabled && !s.Hidden, obs: -1})
		}
	}
	match(svcs, obs)

	// Observations of one role per host: more than one puts the port in the keys.
	perHost := map[string]int{}
	for i := range obs {
		perHost[obs[i].role.Slug+"/"+obs[i].FQDN]++
	}
	byKey := map[string]*builder{}
	var order []string
	get := func(key string) *builder {
		b, ok := byKey[key]
		if !ok {
			b = &builder{key: key}
			byKey[key] = b
			order = append(order, key)
		}
		return b
	}
	for i := range obs {
		o := &obs[i]
		key := "external/" + o.role.Slug + "/" + o.FQDN
		if perHost[o.role.Slug+"/"+o.FQDN] > 1 {
			key += ":" + strconv.Itoa(o.Port)
		}
		b := get(key)
		b.role, b.host, b.port, b.obs = o.role, o.FQDN, o.Port, o
		for j := range svcs {
			if svcs[j].obs == i {
				b.svcs = append(b.svcs, &svcs[j])
			}
		}
	}
	for j := range svcs {
		s := &svcs[j]
		if s.obs >= 0 || !s.live {
			continue
		}
		b := get("external/" + s.role.Slug + "/" + s.FQDN)
		if b.role == nil {
			b.role, b.host = s.role, s.FQDN
		}
		b.svcs = append(b.svcs, s)
	}
	slices.Sort(order)
	out := make([]Endpoint, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k].endpoint(topologyCommit))
	}
	return out
}

// match attaches each Topology service to the observation it belongs to, if any (see the
// package documentation for the order).
func match(svcs []service, obs []observation) {
	for i := range obs {
		o := &obs[i]
		names := []string{o.Name, o.Attrs["resource"]}
		for j := range svcs {
			s := &svcs[j]
			if s.obs < 0 && s.role == o.role && slices.ContainsFunc(names, func(n string) bool { return n != "" && strings.EqualFold(n, s.Resource) }) {
				s.obs = i
			}
		}
	}
	onHost := func(s *service, o *observation) bool {
		return s.role == o.role && (s.FQDN == o.FQDN || strings.EqualFold(s.ResourceFQDN, o.FQDN))
	}
	for j := range svcs {
		s := &svcs[j]
		if s.obs >= 0 || s.Port == nil || s.PortSource != model.PortFromTopology {
			continue
		}
		for i := range obs {
			if onHost(s, &obs[i]) && obs[i].Port == *s.Port {
				s.obs = i
				break
			}
		}
	}
	for j := range svcs {
		s := &svcs[j]
		if s.obs >= 0 {
			continue
		}
		only := -1
		for i := range obs {
			if onHost(s, &obs[i]) {
				if only >= 0 {
					only = -1
					break
				}
				only = i
			}
		}
		s.obs = only
	}
}

// builder collects one endpoint's parts.
type builder struct {
	key  string
	role *Role
	host string
	port int
	obs  *observation
	svcs []*service
}

func typeRank(r *Role, t string) int {
	if i := slices.Index(r.TopologyTypes, t); i >= 0 {
		return i
	}
	return len(r.TopologyTypes)
}

func (b *builder) endpoint(topologyCommit string) Endpoint {
	slices.SortStableFunc(b.svcs, func(x, y *service) int {
		if x.live != y.live {
			if x.live {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(typeRank(b.role, x.ServiceType), typeRank(b.role, y.ServiceType)),
			strings.Compare(x.Resource, y.Resource), strings.Compare(x.ServiceType, y.ServiceType))
	})
	ep := Endpoint{Registered: len(b.svcs) > 0, Observed: b.obs != nil}
	r := model.EndpointRecord{
		Key: b.key, Origin: model.OriginExternal, Cluster: Cluster, Type: model.TypeHost,
		Detail: model.EndpointDetail{Hosts: []string{b.host}, Paths: []string{}, Ports: []model.PortInfo{}},
		Notes:  []string{},
	}
	port := b.port
	if b.obs == nil {
		for _, s := range b.svcs {
			if s.Port != nil {
				port = *s.Port
				break
			}
		}
	}
	r.Address = b.host
	if port > 0 {
		r.Address = b.host + ":" + strconv.Itoa(port)
		r.Detail.Ports = append(r.Detail.Ports, model.PortInfo{Port: port, Protocol: "TCP", Name: b.role.Slug})
	}
	if len(b.svcs) > 0 {
		first := b.svcs[0]
		r.Namespace, r.SourceKind, r.SourceName, r.SourcePath = first.Site, first.ServiceType, first.Resource, first.File
		top := &model.ExternalTopology{Commit: topologyCommit, Services: make([]model.ExternalService, len(b.svcs))}
		for i, s := range b.svcs {
			top.Services[i] = model.ExternalService{
				ServiceType: s.ServiceType, Resource: s.Resource, ResourceGroup: s.ResourceGroup, Site: s.Site, Facility: s.Facility,
				File: s.File, Port: s.Port, PortSource: s.PortSource, Active: s.Active, Disabled: s.Disabled, Production: s.Production,
				Hidden: s.Hidden,
			}
		}
		r.Detail.Topology = top
		r.Notes = append(r.Notes, flagNotes(b.svcs)...)
	} else {
		r.Namespace, r.SourceKind = NamespaceUnregistered, b.role.Kind
		if b.obs != nil {
			r.SourceName, r.SourcePath = b.obs.Name, "observe:"+b.obs.Source
		}
	}
	if o := b.obs; o != nil {
		r.Detail.Observed = observed(o)
		if u := o.Attrs["url"]; strings.HasPrefix(strings.ToLower(u), "https://") && len(r.Detail.Ports) > 0 {
			r.Detail.Ports[0].Name = PortNameHTTPS
			r.Detail.TLS = true
		}
		ep.Components, ep.Summary = components(o)
	}
	r.ContextHash = contextHash(&r)
	ep.Record = r
	return ep
}

// flagNotes say when every Topology service of an observed endpoint is inactive, disabled or
// hidden.
func flagNotes(svcs []*service) []string {
	if slices.ContainsFunc(svcs, func(s *service) bool { return s.live }) {
		return nil
	}
	var flags []string
	if !slices.ContainsFunc(svcs, func(s *service) bool { return s.Active }) {
		flags = append(flags, "inactive")
	}
	if !slices.ContainsFunc(svcs, func(s *service) bool { return !s.Disabled }) {
		flags = append(flags, "disabled")
	}
	if !slices.ContainsFunc(svcs, func(s *service) bool { return !s.Hidden }) {
		flags = append(flags, "hidden")
	}
	return []string{"Topology lists this service as " + strings.Join(flags, ", ") + ", but it advertises itself"}
}

func observed(o *observation) *model.ExternalObserved {
	out := &model.ExternalObserved{
		Source: o.Source, Service: o.Service, Name: o.Name, OS: o.OS, Arch: o.Arch,
		Software: slices.Clone(o.Software), FirstSeen: o.FirstSeen, LastSeen: o.LastSeen,
	}
	if out.Software == nil {
		out.Software = []model.AdvertisedSoftware{}
	}
	for _, k := range stableAttrs {
		if v, ok := o.Attrs[k]; ok {
			if out.Attrs == nil {
				out.Attrs = map[string]string{}
			}
			out.Attrs[k] = v
		}
	}
	return out
}

// displayNames name the software observe reports.
var displayNames = map[string]string{"htcondor": "HTCondor", "htcondor-ce": "HTCondor-CE", "pelican": "Pelican"}

// evidence says where an observation's version of a piece of software comes from.
func evidence(o *observation, software string) string {
	switch {
	case o.Service == "director":
		return "Server header of the Pelican director " + o.Attrs["url"]
	case o.Source == "pelican":
		return "version in the Pelican director's server list (" + o.Attrs["director"] + ")"
	case software == "htcondor-ce":
		return "HTCondorCEVersion in the CE's ad on the HTCondor-CE collector"
	case o.Source == "ospool":
		return "CondorVersion in the schedd's ad on the OSPool central manager"
	default:
		return "CondorVersion in the CE's ad on the HTCondor-CE collector"
	}
}

var sourceNames = map[string]string{
	"ce": "the HTCondor-CE collector", "ospool": "the OSPool central manager", "pelican": "the Pelican director",
}

// components are the observe scan of an observation: one component per advertised version.
func components(o *observation) ([]model.Component, string) {
	var out []model.Component
	var parts []string
	for _, sw := range o.Software {
		if sw.Name == "" || sw.Version == "" {
			continue
		}
		display := displayNames[sw.Name]
		if display == "" {
			display = sw.Name
		}
		out = append(out, model.Component{
			Container: o.Service, Name: sw.Name, DisplayName: display, Version: model.Ptr(sw.Version), Role: model.RoleServer,
			Evidence: evidence(o, sw.Name), Confidence: model.ConfidenceHigh,
		})
		parts = append(parts, sw.Name+" "+sw.Version)
	}
	if len(out) == 0 {
		return nil, ""
	}
	src := sourceNames[o.Source]
	if src == "" {
		src = o.Source
	}
	return out, "Advertised to " + src + ": " + strings.Join(parts, ", ") + "."
}

// contextHash identifies what an external endpoint is, without what changes from poll to poll
// (when it was last seen, the Topology commit) and without its software (recorded by scans).
func contextHash(r *model.EndpointRecord) string {
	c := *r
	c.ContextHash = ""
	if t := c.Detail.Topology; t != nil {
		cp := *t
		cp.Commit = ""
		c.Detail.Topology = &cp
	}
	if o := c.Detail.Observed; o != nil {
		cp := *o
		cp.LastSeen, cp.Software = "", nil
		c.Detail.Observed = &cp
	}
	b, err := model.MarshalJSON(c)
	if err != nil {
		// Every field is a plain value that marshals.
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
