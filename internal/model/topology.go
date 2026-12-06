package model

import "encoding/json"

// TopologyContact is a contact listed in OSG Topology: its name and Topology's contact ID, both
// public in the topology repository. Email addresses and phone numbers are never stored.
type TopologyContact struct {
	// Type is the contact list, e.g. "Administrative Contact", "Security Contact".
	Type string `json:"type"`
	// Rank is Primary, Secondary or Tertiary for resource contacts; empty for VO contacts.
	Rank string `json:"rank,omitzero"`
	Name string `json:"name"`
	ID   string `json:"id,omitzero"`
}

// TopologyFacility is an institution in OSG Topology (a directory under topology/).
type TopologyFacility struct {
	Name          string   `json:"name"`
	ID            *int64   `json:"id"`
	InstitutionID string   `json:"institutionId,omitzero"`
	Sites         []string `json:"sites"`
}

// TopologySite is a site of a facility.
type TopologySite struct {
	Name           string   `json:"name"`
	Facility       string   `json:"facility"`
	ID             *int64   `json:"id"`
	LongName       string   `json:"longName,omitzero"`
	Description    string   `json:"description,omitzero"`
	City           string   `json:"city,omitzero"`
	State          string   `json:"state,omitzero"`
	Country        string   `json:"country,omitzero"`
	Latitude       *float64 `json:"latitude"`
	Longitude      *float64 `json:"longitude"`
	ResourceGroups []string `json:"resourceGroups"`
}

// TopologyResourceGroup is a resource group (one YAML file) of a site.
type TopologyResourceGroup struct {
	Name          string   `json:"name"`
	Site          string   `json:"site"`
	Facility      string   `json:"facility"`
	ID            *int64   `json:"id"`
	Description   string   `json:"description,omitzero"`
	Production    bool     `json:"production"`
	Disabled      bool     `json:"disabled"`
	SupportCenter string   `json:"supportCenter,omitzero"`
	Resources     []string `json:"resources"`
	// File is the group's path in the topology repository.
	File string `json:"file"`
}

// Where a TopologyService's port comes from.
const (
	// PortFromTopology: the service's Details give it (uri_override, endpoint_override).
	PortFromTopology = "topology"
	// PortConventional: Topology does not give one; it is the service type's usual port.
	PortConventional = "conventional"
)

// TopologyService is one service a resource registers in OSG Topology.
type TopologyService struct {
	Resource      string `json:"resource"`
	ResourceGroup string `json:"resourceGroup"`
	Site          string `json:"site"`
	Facility      string `json:"facility"`
	// ServiceType is the service's name in topology/services.yaml ("CE", "Submit Node", ...).
	ServiceType string `json:"serviceType"`
	// FQDN is the host the service answers on (lowercase): the override in its Details, else
	// the resource's FQDN.
	FQDN string `json:"fqdn"`
	// Port is nil when neither Topology nor the service type says.
	Port *int `json:"port"`
	// PortSource is PortFromTopology or PortConventional; empty without a port.
	PortSource string `json:"portSource,omitzero"`
	// URI is the override as Topology gives it, else fqdn[:port].
	URI string `json:"uri"`
	// Active is the resource's Active flag (true when absent).
	Active bool `json:"active"`
	// Disabled is set when the resource or its group is disabled.
	Disabled    bool   `json:"disabled"`
	Production  bool   `json:"production"`
	Hidden      bool   `json:"hidden"`
	Description string `json:"description,omitzero"`
	// ResourceFQDN is the resource's own FQDN.
	ResourceFQDN string `json:"resourceFqdn"`
	// VOs are the VOs owning part of the resource or allowed on it.
	VOs []string `json:"vos"`
	// Details are the service's Details as Topology gives them (hidden, sam_uri, endpoint, ...).
	Details json.RawMessage `json:"details,omitzero"`
	// File is the resource group's file in the topology repository.
	File string `json:"file,omitzero"`
}

// TopologyResource is a resource (a host) of a resource group.
type TopologyResource struct {
	Name          string            `json:"name"`
	ResourceGroup string            `json:"resourceGroup"`
	Site          string            `json:"site"`
	Facility      string            `json:"facility"`
	ID            *int64            `json:"id"`
	FQDN          string            `json:"fqdn"`
	FQDNAliases   []string          `json:"fqdnAliases"`
	Description   string            `json:"description,omitzero"`
	Active        bool              `json:"active"`
	Disabled      bool              `json:"disabled"`
	Production    bool              `json:"production"`
	DN            string            `json:"dn,omitzero"`
	Tags          []string          `json:"tags"`
	VOOwnership   map[string]any    `json:"voOwnership"`
	AllowedVOs    []string          `json:"allowedVos"`
	Contacts      []TopologyContact `json:"contacts"`
	WLCG          json.RawMessage   `json:"wlcg,omitzero"`
	Services      []TopologyService `json:"services"`
}

// Downtime timeframes, relative to the time of the request.
const (
	TimeframePast    = "past"
	TimeframeCurrent = "current"
	TimeframeFuture  = "future"
)

// TopologyDowntime is a scheduled or unscheduled downtime of a resource.
type TopologyDowntime struct {
	ID            string `json:"id"`
	Resource      string `json:"resource"`
	ResourceGroup string `json:"resourceGroup"`
	Site          string `json:"site"`
	Facility      string `json:"facility"`
	// Class is SCHEDULED or UNSCHEDULED.
	Class       string   `json:"class"`
	Severity    string   `json:"severity"`
	Description string   `json:"description,omitzero"`
	Start       string   `json:"start"`
	End         string   `json:"end"`
	Created     *string  `json:"created"`
	Services    []string `json:"services"`
	// Timeframe is computed when read: TimeframePast, TimeframeCurrent or TimeframeFuture.
	Timeframe string `json:"timeframe,omitzero"`
}

// TopologyVO is a virtual organization (virtual-organizations/*.yaml).
type TopologyVO struct {
	Name            string            `json:"name"`
	ID              *int64            `json:"id"`
	LongName        string            `json:"longName,omitzero"`
	Description     string            `json:"description,omitzero"`
	Community       string            `json:"community,omitzero"`
	PrimaryURL      string            `json:"primaryUrl,omitzero"`
	SupportURL      string            `json:"supportUrl,omitzero"`
	Disabled        bool              `json:"disabled"`
	FieldsOfScience []string          `json:"fieldsOfScience"`
	Contacts        []TopologyContact `json:"contacts"`
}

// TopologyProject is a project (projects/*.yaml).
type TopologyProject struct {
	Name           string `json:"name"`
	ID             string `json:"id,omitzero"`
	PIName         string `json:"piName,omitzero"`
	Organization   string `json:"organization,omitzero"`
	Department     string `json:"department,omitzero"`
	FieldOfScience string `json:"fieldOfScience,omitzero"`
	Description    string `json:"description,omitzero"`
}

// TopologySnapshot is the whole of one commit of the topology repository, as stored.
type TopologySnapshot struct {
	Facilities     []TopologyFacility
	Sites          []TopologySite
	ResourceGroups []TopologyResourceGroup
	// Resources carry their services.
	Resources []TopologyResource
	Downtimes []TopologyDowntime
	VOs       []TopologyVO
	Projects  []TopologyProject
}

// TopologyCounts counts the stored Topology rows.
type TopologyCounts struct {
	Facilities     int `json:"facilities"`
	Sites          int `json:"sites"`
	ResourceGroups int `json:"resourceGroups"`
	Resources      int `json:"resources"`
	Services       int `json:"services"`
	Downtimes      int `json:"downtimes"`
	VOs            int `json:"vos"`
	Projects       int `json:"projects"`
}

// TopologyStatus says which commit of the topology repository is stored and how the last
// fetch went.
type TopologyStatus struct {
	RepoURL string `json:"repoUrl,omitzero"`
	// Commit is the stored commit; nil before the first ingest.
	Commit     *string `json:"commit"`
	CommitTime *string `json:"commitTime"`
	// IngestedAt is when that commit was stored.
	IngestedAt *string `json:"ingestedAt"`
	// CheckedAt is the last successful fetch, changed or not.
	CheckedAt *string `json:"checkedAt"`
	// LastError is "<time> <message>" of the last failed fetch or ingest, cleared by a good one.
	LastError *string `json:"lastError"`
	// Warnings are files or entries the last ingest skipped.
	Warnings []string       `json:"warnings"`
	Counts   TopologyCounts `json:"counts"`
}

// Ways an inventory endpoint's host matched a Topology resource.
const (
	MatchFQDN    = "fqdn"
	MatchAlias   = "alias"
	MatchService = "service"
)

// TopologyLink ties an inventory endpoint to the Topology resource registered for one of its
// hosts.
type TopologyLink struct {
	EndpointKey     string `json:"endpointKey"`
	EndpointAddress string `json:"endpointAddress"`
	Cluster         string `json:"cluster"`
	Namespace       string `json:"namespace"`
	// Host is the endpoint host that matched (lowercase).
	Host          string `json:"host"`
	Resource      string `json:"resource"`
	ResourceGroup string `json:"resourceGroup"`
	Site          string `json:"site"`
	Facility      string `json:"facility"`
	// Match is MatchFQDN, MatchAlias or MatchService.
	Match string `json:"match"`
	// ServiceTypes are the resource's services on that host.
	ServiceTypes []string `json:"serviceTypes"`
	// Ports are the ports both the endpoint exposes and a matching service registers.
	Ports    []int `json:"ports"`
	Active   bool  `json:"active"`
	Disabled bool  `json:"disabled"`
}
