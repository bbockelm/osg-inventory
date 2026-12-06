package model

import "encoding/json"

// Kinds of endpoint change event.
const (
	// EventAdded: a sync found an endpoint key for the first time.
	EventAdded = "added"
	// EventRemoved: a sync no longer found a listed endpoint.
	EventRemoved = "removed"
	// EventRevived: a sync found a removed endpoint again. Its changes are the fields that differ
	// from when it was last listed.
	EventRevived = "revived"
	// EventChanged: a sync wrote different values for a listed endpoint.
	EventChanged = "changed"
	// EventFirstScan: the first successful scan of an endpoint; its one change lists the
	// components found.
	EventFirstScan = "first_scan"
	// EventComponentAdded: a scan found a component (container + name) the previous scan did not.
	EventComponentAdded = "component_added"
	// EventComponentRemoved: a scan no longer found a component the previous scan had.
	EventComponentRemoved = "component_removed"
	// EventVersionChanged: a component's version differs from the previous scan's.
	EventVersionChanged = "version_changed"
	// EventCheckChanged: a live check's status or findings differ from its previous result.
	EventCheckChanged = "check_changed"
	// EventEOLChanged: an end-of-life evaluation's status differs from the previous one.
	EventEOLChanged = "eol_changed"
)

// Sources of endpoint change events.
const (
	EventSourceSync = "sync"
	EventSourceScan = "scan"
	// EventSourceExternal: the reconcile of external endpoints (added, changed, removed).
	EventSourceExternal  = "external"
	EventSourceLiveCheck = "livecheck"
	EventSourceEOL       = "eol"
)

// FieldChange is one changed field of an event. Field is a path into the endpoint's JSON
// ("address", "detail.hosts", "backend.workloads[Deployment/web].containers[app].image"); array
// elements with an identity (a name, kind/name, mount path or port) are addressed by it in
// brackets. Before is absent when the field did not exist and After when it no longer does.
// Redacted changes carry no values: the field holds data that never leaves the server
// (environment, mounted ConfigMap contents, custom resource specs).
type FieldChange struct {
	Field    string          `json:"field"`
	Before   json.RawMessage `json:"before,omitempty"`
	After    json.RawMessage `json:"after,omitempty"`
	Redacted bool            `json:"redacted,omitzero"`
}

// ChangeEvent is one recorded change of an endpoint, as the API and the MCP tools return it.
type ChangeEvent struct {
	ID int64  `json:"id"`
	At string `json:"at"`
	// Kind is one of the Event* kinds, or a kind another source records.
	Kind string `json:"kind"`
	// Source is what recorded the event (EventSourceSync, EventSourceScan, ...).
	Source      string `json:"source"`
	EndpointKey string `json:"endpointKey"`
	// EndpointID is null for subjects that are not inventory endpoints.
	EndpointID *int64 `json:"endpointId"`
	// Address, Cluster and Namespace are the endpoint's current values, when it is one.
	Address   string `json:"address,omitzero"`
	Cluster   string `json:"cluster,omitzero"`
	Namespace string `json:"namespace,omitzero"`
	// SyncRunID and Commit name the sync that caused a sync event, ScanID the scan of a scan
	// event; SourceRef is another source's own reference.
	SyncRunID *int64 `json:"syncRunId,omitempty"`
	Commit    string `json:"commit,omitzero"`
	// Repo and RepoURL name the repository of a multi-repository inventory the sync event's
	// endpoint comes from; Commit is that repository's commit.
	Repo      string `json:"repo,omitzero"`
	RepoURL   string `json:"repoUrl,omitzero"`
	ScanID    *int64 `json:"scanId,omitempty"`
	SourceRef string `json:"sourceRef,omitzero"`
	// Container and Component identify the component of a component event.
	Container string        `json:"container,omitzero"`
	Component string        `json:"component,omitzero"`
	Summary   string        `json:"summary"`
	Changes   []FieldChange `json:"changes"`
	// ChangesOmitted counts changes left out of Changes to keep the event small.
	ChangesOmitted int `json:"changesOmitted,omitzero"`
}

// ChangesResult is the answer to a change history query, newest first.
type ChangesResult struct {
	Changes []ChangeEvent `json:"changes"`
	// Truncated is true when more events matched than the limit allowed.
	Truncated bool `json:"truncated"`
}
