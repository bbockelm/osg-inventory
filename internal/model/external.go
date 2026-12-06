package model

// ExternalTopology is what OSG Topology registers for an external endpoint: the services (one
// per resource and service type) that share its host and role.
type ExternalTopology struct {
	// Commit is the Topology commit the services were read from.
	Commit   string            `json:"commit,omitzero"`
	Services []ExternalService `json:"services"`
}

// ExternalService is one Topology service behind an external endpoint.
type ExternalService struct {
	ServiceType   string `json:"serviceType"`
	Resource      string `json:"resource"`
	ResourceGroup string `json:"resourceGroup"`
	Site          string `json:"site"`
	Facility      string `json:"facility"`
	// File is the resource group's file in the topology repository.
	File string `json:"file,omitzero"`
	// Port is the port Topology gives or the service type's conventional one; nil when neither.
	Port       *int   `json:"port"`
	PortSource string `json:"portSource,omitzero"`
	Active     bool   `json:"active"`
	Disabled   bool   `json:"disabled"`
	Production bool   `json:"production"`
	Hidden     bool   `json:"hidden,omitzero"`
}

// ExternalObserved is the latest observation of an external endpoint's service (see
// ServiceObservation), without its volatile attributes (health and status flags).
type ExternalObserved struct {
	Source   string               `json:"source"`
	Service  string               `json:"service"`
	Name     string               `json:"name"`
	OS       *string              `json:"os"`
	Arch     *string              `json:"arch"`
	Software []AdvertisedSoftware `json:"software"`
	// Attrs are the observation's stable attributes (resource names, URLs, storage type).
	Attrs     map[string]string `json:"attrs,omitzero"`
	FirstSeen string            `json:"firstSeen"`
	LastSeen  string            `json:"lastSeen"`
}

// ExternalRun is what the last reconcile of external endpoints did, as /api/status shows it.
type ExternalRun struct {
	At string `json:"at"`
	// TopologyCommit is the Topology commit the run read; empty without one.
	TopologyCommit string `json:"topologyCommit,omitzero"`
	// Endpoints are the external endpoints the run listed: Registered in Topology (Observed of
	// them also seen by observe), Unregistered seen by observe only.
	Endpoints    int `json:"endpoints"`
	Registered   int `json:"registered"`
	Observed     int `json:"observed"`
	Unregistered int `json:"unregistered"`
	Added        int `json:"added"`
	Changed      int `json:"changed"`
	Removed      int `json:"removed"`
	// VersionScans counts observe scans written because advertised software changed.
	VersionScans int `json:"versionScans"`
}
