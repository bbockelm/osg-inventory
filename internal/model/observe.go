package model

// AdvertisedSoftware is one piece of software, with the version a service advertises for it.
type AdvertisedSoftware struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ServiceObservation is what an external service last advertised about itself, keyed by
// source, FQDN, port, service and name.
type ServiceObservation struct {
	// Source is the observation source: ce, ospool or pelican.
	Source string `json:"source"`
	FQDN   string `json:"fqdn"`
	Port   int    `json:"port"`
	// Service is htcondor-ce, schedd, origin, cache or director.
	Service string `json:"service"`
	// Name is the service's own name (the daemon's Name, the server's registered name).
	Name string `json:"name"`
	// OS is the operating system the service reports, e.g. AlmaLinux9; nil when it reports none.
	OS   *string `json:"os"`
	Arch *string `json:"arch"`
	// Software lists the advertised versions, e.g. htcondor-ce 25.7.0 and htcondor 25.15.16.
	Software []AdvertisedSoftware `json:"software"`
	// Attrs are other facts the service advertises (site and resource names, URLs, health).
	Attrs     map[string]string `json:"attrs"`
	FirstSeen string            `json:"firstSeen"`
	LastSeen  string            `json:"lastSeen"`
	// ChangedAt is when OS, arch or software last changed (FirstSeen until they do).
	ChangedAt string `json:"changedAt"`
	// Current is true when the source's latest successful poll saw the service.
	Current bool `json:"current"`
}

// ObservePoll is one poll of an observation source.
type ObservePoll struct {
	Source     string `json:"source"`
	Target     string `json:"target"`
	StartedAt  string `json:"startedAt"`
	FinishedAt string `json:"finishedAt"`
	// Status is ok, partial (some targets failed) or failed.
	Status   string  `json:"status"`
	Error    *string `json:"error"`
	Observed int     `json:"observed"`
}

// ObserveSourceStatus is the latest poll of a source and its latest usable one.
type ObserveSourceStatus struct {
	Source string       `json:"source"`
	Latest ObservePoll  `json:"latest"`
	LastOK *ObservePoll `json:"lastOk"`
}

// CensusGroup counts the OSPool execute points sharing site, resource, OS, HTCondor version,
// kernel and architecture.
type CensusGroup struct {
	Site          string `json:"site"`
	Resource      string `json:"resource"`
	OS            string `json:"os"`
	CondorVersion string `json:"condorVersion"`
	Kernel        string `json:"kernel"`
	Arch          string `json:"arch"`
	// Startds counts distinct startd daemons (glideins), Slots their slot ads, Cpus the
	// startds' total CPUs.
	Startds int `json:"startds"`
	Slots   int `json:"slots"`
	Cpus    int `json:"cpus"`
}

// CensusCount is a census total for one value of one dimension.
type CensusCount struct {
	Value   string `json:"value"`
	Startds int    `json:"startds"`
	Slots   int    `json:"slots"`
	Cpus    int    `json:"cpus"`
}

// CensusView is the latest execute-point census.
type CensusView struct {
	PolledAt string      `json:"polledAt"`
	Target   string      `json:"target"`
	Totals   CensusCount `json:"totals"`
	// ByOS, ByCondorVersion, ByKernel and BySite roll the groups up, largest first.
	ByOS            []CensusCount `json:"byOs"`
	ByCondorVersion []CensusCount `json:"byCondorVersion"`
	ByKernel        []CensusCount `json:"byKernel"`
	BySite          []CensusCount `json:"bySite"`
	Groups          []CensusGroup `json:"groups"`
}

// ObservationsParams filter the observations: each set field must match.
type ObservationsParams struct {
	Source  string
	Service string
	// Software keeps observations advertising this software name (case-insensitive).
	Software string
	// Q matches FQDN, name or an attribute value as a case-insensitive substring.
	Q string
	// IncludeStale keeps observations the latest successful poll did not see.
	IncludeStale bool
}

// ObservationsResult answers /api/observations.
type ObservationsResult struct {
	Sources      []ObserveSourceStatus `json:"sources"`
	Observations []ServiceObservation  `json:"observations"`
	Census       *CensusView           `json:"census"`
}
