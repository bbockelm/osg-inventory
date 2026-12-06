package model

import "github.com/djw8605/osg-inventory/internal/versions"

// EndpointView is an endpoint as the UI, the export and the MCP tools see it: the stored row
// plus its current scan.
type EndpointView struct {
	EndpointRow
	Summary   *string           `json:"summary"`
	ScannedAt *string           `json:"scannedAt"`
	Model     *string           `json:"model"`
	Digests   map[string]string `json:"digests"`
	// Scanned is true once a scan has succeeded for this endpoint.
	Scanned bool `json:"scanned"`
	// LastScanError is the error of the latest failed scan, while scans keep failing.
	LastScanError *string     `json:"lastScanError"`
	Components    []Component `json:"components"`
	// EOLStatuses are the distinct end-of-life statuses of the endpoint's evaluations; the
	// search's eol: term reads them. Not part of the JSON.
	EOLStatuses []string `json:"-"`
	// RootOrigin and RootParent describe the render root the endpoint came from, when that root
	// is part of the latest finished sync run.
	RootOrigin RootOrigin `json:"rootOrigin,omitzero"`
	RootParent string     `json:"rootParent,omitzero"`
}

// InventoryParams are the filters of an inventory query. Empty strings mean "no filter".
type InventoryParams struct {
	Q         string
	Cluster   string
	Namespace string
	Type      string
	// Origin is OriginGitOps or OriginExternal.
	Origin string
	// Repo is the name of a repository of a multi-repository inventory.
	Repo string
}

// InventoryHeader is the coverage summary above the results.
type InventoryHeader struct {
	Total   int `json:"total"`
	Scanned int `json:"scanned"`
	Queued  int `json:"queued"`
	// NotScannable counts endpoints with no versions to be had: GitOps endpoints with no image
	// to scan (unresolved backends, operator resources without an image) and external endpoints
	// that advertise no software. Scanned counts external endpoints with advertised versions.
	NotScannable int `json:"notScannable"`
	// External counts the listed external endpoints (included in Total).
	External     int     `json:"external"`
	RenderErrors int     `json:"renderErrors"`
	ScanDisabled *string `json:"scanDisabled"`
	// CommitSha is the commit of the latest successful sync; in the multi-repository form it is
	// a fingerprint of the repositories' commits (see Repos), not a git commit.
	CommitSha string `json:"commitSha,omitzero"`
	SyncedAt  string `json:"syncedAt,omitzero"`
	// RepoURL is the repository of the single-repository form.
	RepoURL string `json:"repoUrl,omitzero"`
	// Repos are the repositories of the multi-repository form at the latest successful sync.
	Repos []RepoState `json:"repos,omitzero"`
}

// ComponentTerm is a software term of a search: name, operator and version.
type ComponentTerm struct {
	Name    string      `json:"name"`
	Op      versions.Op `json:"op"`
	Version string      `json:"version"`
}

// FilterTerm is a search term that filters on a property of the endpoint rather than its
// software: origin:external, eol:yes.
type FilterTerm struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ParsedQuery is how the search box was read: free-text terms, software terms and filter
// terms.
type ParsedQuery struct {
	Text       []string        `json:"text"`
	Components []ComponentTerm `json:"components"`
	Filters    []FilterTerm    `json:"filters"`
}

// QueryView is the parsed query plus the software names no scan has identified yet.
type QueryView struct {
	Text         []string        `json:"text"`
	Components   []ComponentTerm `json:"components"`
	Filters      []FilterTerm    `json:"filters"`
	Unidentified []string        `json:"unidentified"`
}

// Facets are the distinct values the filters offer.
type Facets struct {
	Clusters   []string `json:"clusters"`
	Namespaces []string `json:"namespaces"`
	Types      []string `json:"types"`
	Software   []string `json:"software"`
	// Repos are the repositories of a multi-repository inventory; absent in the single form.
	Repos []string `json:"repos,omitzero"`
}

// InventoryResult is the answer to an inventory query.
type InventoryResult struct {
	Header InventoryHeader `json:"header"`
	Query  QueryView       `json:"query"`
	// Rows are the confirmed matches (or every listed endpoint when the search has no software
	// term).
	Rows           []EndpointView `json:"rows"`
	VersionUnknown []EndpointView `json:"versionUnknown"`
	NotChecked     []EndpointView `json:"notChecked"`
	// Missing are the sources that failed to render in the latest sync: their endpoints are not
	// in the inventory.
	Missing []RenderError `json:"missing"`
	Facets  Facets        `json:"facets"`
}

// SyncRunView is one sync run on the status page.
type SyncRunView struct {
	ID          int64   `json:"id"`
	CommitSha   string  `json:"commitSha"`
	StartedAt   string  `json:"startedAt"`
	FinishedAt  *string `json:"finishedAt"`
	Status      string  `json:"status"`
	RootsOK     int     `json:"rootsOk"`
	RootsFailed int     `json:"rootsFailed"`
	Error       *string `json:"error"`
	// Repos are the repositories a multi-repository sync fetched, with their commits (empty
	// when the fetch failed: then CommitSha is not a git commit). Absent in the single form.
	Repos []RepoState `json:"repos,omitzero"`
}

// FailedScan is an endpoint whose scans keep failing.
type FailedScan struct {
	Key      string `json:"key"`
	Error    string `json:"error"`
	At       string `json:"at"`
	Failures int    `json:"failures"`
}

// Queue reasons.
const (
	QueueNever   = "never"
	QueueChanged = "changed"
	QueueStale   = "stale"
)

// QueueEntry is an endpoint due for a scan and why ("never", "changed" or "stale").
type QueueEntry struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

// BackupStatus is the state of off-cluster database backups.
type BackupStatus struct {
	Target    string  `json:"target"`
	LastOK    *string `json:"lastOk"`
	LastError *string `json:"lastError"`
}

// StatusView is the status page.
type StatusView struct {
	SyncRuns         []SyncRunView `json:"syncRuns"`
	Roots            []RootSummary `json:"roots"`
	RenderErrors     []RenderError `json:"renderErrors"`
	FailedScans      []FailedScan  `json:"failedScans"`
	Queue            []QueueEntry  `json:"queue"`
	ScanDisabled     *string       `json:"scanDisabled"`
	RateLimitedUntil *string       `json:"rateLimitedUntil"`
	LastSyncError    *string       `json:"lastSyncError"`
	// Backup is nil (JSON null) when the worker has no backup target.
	Backup *BackupStatus `json:"backup"`
	// External is the last reconcile of external endpoints; nil before the first.
	External *ExternalRun `json:"external"`
}
