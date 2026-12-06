// Package model holds the types shared by the worker, the database layer, the search and the
// HTTP/MCP servers. JSON field names and the null-versus-omitted behavior match what the web UI
// and the export consumers expect:
//
//   - a field that is "absent when unset" uses `omitzero` (strings, slices that may be missing);
//   - a field that is "always present, null when unset" is a pointer without omitzero;
//   - a slice that is always present must be non-nil when marshaled (the db package normalizes
//     what it reads and writes).
package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// EntryPoint is one configured render root: a path in the GitOps repo applied to a cluster and
// namespace.
type EntryPoint struct {
	Cluster   string `json:"cluster" yaml:"cluster"`
	Namespace string `json:"namespace" yaml:"namespace"`
	Path      string `json:"path" yaml:"path"`
	Enabled   bool   `json:"enabled" yaml:"enabled"`
	// Note is a free-text remark (why an entry point is disabled, for example).
	Note string `json:"note,omitzero" yaml:"note,omitempty"`
}

// HelmRepoConfig maps a HelmRepository name (and optionally its namespace) to a chart URL.
type HelmRepoConfig struct {
	Name      string `json:"name" yaml:"name"`
	Namespace string `json:"namespace,omitzero" yaml:"namespace,omitempty"`
	URL       string `json:"url" yaml:"url"`
}

// RepoConfig names the GitOps repository and the branch to follow.
type RepoConfig struct {
	URL    string `json:"url" yaml:"url"`
	Branch string `json:"branch" yaml:"branch"`
}

// RepoSpec is one GitOps repository of an inventory: where it is, the deploy key to fetch it
// with, and its entry points and kubeConfig secrets.
type RepoSpec struct {
	// Name identifies the repository in endpoint keys, the UI and the API; it is empty for the
	// repository of the single-repository form.
	Name   string `json:"name" yaml:"name"`
	URL    string `json:"url" yaml:"url"`
	Branch string `json:"branch" yaml:"branch"`
	// SSHKeyPath is the deploy key for this repository; empty uses GIT_SSH_KEY_PATH.
	SSHKeyPath  string            `json:"sshKeyPath,omitzero" yaml:"sshKeyPath,omitempty"`
	Entrypoints []EntryPoint      `json:"entrypoints" yaml:"entrypoints"`
	Kubeconfigs map[string]string `json:"kubeconfigs,omitzero" yaml:"kubeconfigs,omitempty"`
	// Includes graft directories of other repositories into the checkout before it is rendered,
	// as the include list of a Flux GitRepository does.
	Includes []RepoInclude `json:"includes,omitzero" yaml:"includes,omitempty"`
}

// RepoInclude is one include of a repository: the FromPath directory of the repository at URL
// (branch Branch), placed at ToPath in the including checkout, replacing what is there. It is
// fetched without credentials.
type RepoInclude struct {
	URL    string `json:"url" yaml:"url"`
	Branch string `json:"branch" yaml:"branch"`
	// FromPath is a directory of the included repository; empty is its root.
	FromPath string `json:"fromPath,omitzero" yaml:"fromPath,omitempty"`
	ToPath   string `json:"toPath" yaml:"toPath"`
}

// IncludeState is an include as a sync rendered it: the commit of the included repository.
type IncludeState struct {
	URL      string `json:"url"`
	Branch   string `json:"branch"`
	FromPath string `json:"fromPath,omitzero"`
	ToPath   string `json:"toPath"`
	Commit   string `json:"commit,omitzero"`
}

// InventoryConfig is the parsed inventory.yaml. It has one of two forms: a single repository
// (Repo, Entrypoints and Kubeconfigs), or several (Repos).
type InventoryConfig struct {
	Repo             RepoConfig        `json:"repo" yaml:"repo"`
	Entrypoints      []EntryPoint      `json:"entrypoints" yaml:"entrypoints"`
	Kubeconfigs      map[string]string `json:"kubeconfigs" yaml:"kubeconfigs"`
	HelmRepositories []HelmRepoConfig  `json:"helmRepositories" yaml:"helmRepositories"`
	// Repos is set in the multi-repository form; Repo, Entrypoints and Kubeconfigs are then
	// unset.
	Repos []RepoSpec `json:"repos,omitzero" yaml:"repos,omitempty"`
}

// MultiRepo reports whether the config is in the multi-repository form.
func (c InventoryConfig) MultiRepo() bool { return len(c.Repos) > 0 }

// Sources are the repositories to sync: the Repos of the multi-repository form, or the one
// repository of the single form (with an empty name).
func (c InventoryConfig) Sources() []RepoSpec {
	if c.MultiRepo() {
		return c.Repos
	}
	return []RepoSpec{{URL: c.Repo.URL, Branch: c.Repo.Branch, Entrypoints: c.Entrypoints, Kubeconfigs: c.Kubeconfigs}}
}

// ForRepo is the single-repository config that renders one repository: its URL, entry points
// and kubeConfig secrets, and the shared Helm repositories.
func (c InventoryConfig) ForRepo(s RepoSpec) InventoryConfig {
	kc := s.Kubeconfigs
	if kc == nil {
		kc = map[string]string{}
	}
	eps := s.Entrypoints
	if eps == nil {
		eps = []EntryPoint{}
	}
	return InventoryConfig{
		Repo: RepoConfig{URL: s.URL, Branch: s.Branch}, Entrypoints: eps, Kubeconfigs: kc, HelmRepositories: c.HelmRepositories,
	}
}

// RepoState is one repository of a multi-repository sync: the commit it was rendered at, or why
// it could not be fetched.
type RepoState struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Branch string `json:"branch"`
	// Commit is the commit fetched in a sync run. In the inventory header it is the commit the
	// repository's endpoints come from: the last one rendered when the latest sync could not
	// fetch or render it (empty if there is none).
	Commit string `json:"commit,omitzero"`
	// Error is why the repository could not be fetched or rendered in the sync; its endpoints are
	// kept as they were.
	Error string `json:"error,omitzero"`
	// Includes are the repository's includes with the commits they were rendered at.
	Includes []IncludeState `json:"includes,omitzero"`
	// Rendered is set when the sync rendered the repository (its endpoints are from Commit).
	Rendered bool `json:"-"`
}

// RepoKey is the endpoint key of a record from a named repository of a multi-repository
// inventory: "<repo>/<key>". The single-repository form keeps the bare key.
func RepoKey(repo, key string) string {
	if repo == "" {
		return key
	}
	return repo + "/" + key
}

// RootOrigin says how a render root was reached.
type RootOrigin string

// Root origins.
const (
	OriginEntrypoint        RootOrigin = "entrypoint"
	OriginFluxKustomization RootOrigin = "flux-kustomization"
	OriginHelmRelease       RootOrigin = "helmrelease"
)

// RootSummary is one render root of a sync run and whether it rendered.
type RootSummary struct {
	Cluster   string     `json:"cluster"`
	Namespace string     `json:"namespace"`
	Path      string     `json:"path"`
	Origin    RootOrigin `json:"origin"`
	// Status is "ok" or "failed".
	Status string `json:"status"`
	// Parent is the root this one was reached from; empty for entry points.
	Parent string `json:"parent,omitzero"`
	// Repo names the repository of a multi-repository inventory the root is in.
	Repo string `json:"repo,omitzero"`
}

// Render stages a RenderError can come from.
const (
	StageKustomize = "kustomize"
	StageHelm      = "helm"
	StageHop       = "hop"
)

// RenderError is a source that failed to render (or a Flux hop that was not followed).
type RenderError struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Path      string `json:"path"`
	// Stage is one of StageKustomize, StageHelm, StageHop.
	Stage   string `json:"stage"`
	Message string `json:"message"`
	// Object names the object involved ("Kind/name"), when there is one.
	Object string `json:"object,omitzero"`
	// Repo names the repository of a multi-repository inventory the source is in.
	Repo string `json:"repo,omitzero"`
}

// EndpointType classifies how an endpoint is reached.
type EndpointType string

// Endpoint types.
const (
	TypeHTTP         EndpointType = "http"
	TypeTCP          EndpointType = "tcp"
	TypeLoadBalancer EndpointType = "loadbalancer"
	TypeHost         EndpointType = "host"
)

// PortInfo is one exposed port.
type PortInfo struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Name     string `json:"name,omitzero"`
}

// ContainerPort is a port a container declares.
type ContainerPort struct {
	ContainerPort int    `json:"containerPort"`
	Name          string `json:"name,omitzero"`
	HostPort      *int   `json:"hostPort,omitempty"`
	Protocol      string `json:"protocol,omitzero"`
}

// EnvVar is one container environment entry. Value is set for literal values (possibly empty),
// From describes a reference ("secret:name/key", "configMap:name/key", "field:path", ...).
type EnvVar struct {
	Name  string  `json:"name"`
	Value *string `json:"value,omitempty"`
	From  string  `json:"from,omitzero"`
}

// Mount is one volume mount of a container. ConfigMapData holds the (truncated) contents of a
// mounted ConfigMap; it never leaves the server (see SlimEndpoint).
type Mount struct {
	MountPath     string            `json:"mountPath"`
	ConfigMap     string            `json:"configMap,omitzero"`
	Secret        string            `json:"secret,omitzero"`
	ConfigMapData map[string]string `json:"configMapData,omitzero"`
}

// ContainerInfo describes one container of a backend workload. Command and Args are absent when
// the manifest does not set them (nil) and present when it does, even if empty.
type ContainerInfo struct {
	Name    string          `json:"name"`
	Image   string          `json:"image"`
	Primary bool            `json:"primary"`
	Ports   []ContainerPort `json:"ports"`
	Env     []EnvVar        `json:"env"`
	Mounts  []Mount         `json:"mounts"`
	Command []string        `json:"command,omitzero"`
	Args    []string        `json:"args,omitzero"`
}

// CustomResource is the operator resource behind a workload. Spec is the resource's spec as raw
// JSON (nil when the resource has none).
type CustomResource struct {
	Kind    string          `json:"kind"`
	Name    string          `json:"name"`
	Spec    json.RawMessage `json:"spec,omitzero"`
	Version string          `json:"version,omitzero"`
}

// BackendWorkload is a workload (or operator resource) serving an endpoint.
type BackendWorkload struct {
	Kind           string          `json:"kind"`
	Name           string          `json:"name"`
	Containers     []ContainerInfo `json:"containers"`
	CustomResource *CustomResource `json:"customResource,omitempty"`
}

// PortRef is a Service port given either by number or by name, marshaled as a JSON number or
// string respectively.
type PortRef struct {
	Number int
	Name   string
	// Named is true when the port is given by name.
	Named bool
}

// PortNumber returns a numeric PortRef.
func PortNumber(n int) PortRef { return PortRef{Number: n} }

// PortName returns a named PortRef.
func PortName(s string) PortRef { return PortRef{Name: s, Named: true} }

// String renders the port as the manifest gives it.
func (p PortRef) String() string {
	if p.Named {
		return p.Name
	}
	return strconv.Itoa(p.Number)
}

// MarshalJSON writes a number or a string.
func (p PortRef) MarshalJSON() ([]byte, error) {
	if p.Named {
		return json.Marshal(p.Name)
	}
	return []byte(strconv.Itoa(p.Number)), nil
}

// UnmarshalJSON accepts a number or a string.
func (p *PortRef) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*p = PortName(s)
		return nil
	}
	var f float64
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("port must be a number or a string: %w", err)
	}
	*p = PortNumber(int(f))
	return nil
}

// ServiceRef is a Service (and port) an endpoint routes to.
type ServiceRef struct {
	Name string  `json:"name"`
	Port PortRef `json:"port"`
}

// Backend is what serves an endpoint: the Services it routes to and the workloads behind them.
// Unresolved explains why the workloads could not be found, when they could not.
type Backend struct {
	Services   []ServiceRef      `json:"services"`
	Workloads  []BackendWorkload `json:"workloads"`
	Unresolved string            `json:"unresolved,omitzero"`
}

// EndpointDetail is the reachable surface of an endpoint. Topology and Observed are set only on
// external endpoints (see Origin).
type EndpointDetail struct {
	Hosts    []string          `json:"hosts"`
	Paths    []string          `json:"paths"`
	Ports    []PortInfo        `json:"ports"`
	TLS      bool              `json:"tls"`
	Topology *ExternalTopology `json:"topology,omitempty"`
	Observed *ExternalObserved `json:"observed,omitempty"`
}

// Endpoint origins: where an endpoint comes from.
const (
	// OriginGitOps endpoints are derived from the GitOps repository by a sync.
	OriginGitOps = "gitops"
	// OriginExternal endpoints are OSG services registered in OSG Topology or observed
	// advertising themselves (see internal/external).
	OriginExternal = "external"
)

// EndpointRecord is an endpoint as a sync derives it from the rendered manifests, or as the
// external reconcile derives it from OSG Topology and observations.
type EndpointRecord struct {
	Key string `json:"key"`
	// Origin is OriginGitOps or OriginExternal; the database stores "" as OriginGitOps.
	Origin     string       `json:"origin"`
	Cluster    string       `json:"cluster"`
	Namespace  string       `json:"namespace"`
	SourceKind string       `json:"sourceKind"`
	SourceName string       `json:"sourceName"`
	SourcePath string       `json:"sourcePath"`
	Type       EndpointType `json:"type"`
	Address    string       `json:"address"`
	// AddressSource says where the address came from; empty when unset (stored as NULL).
	AddressSource string         `json:"addressSource,omitzero"`
	Detail        EndpointDetail `json:"detail"`
	Backend       Backend        `json:"backend"`
	// PrimaryImage is the image a scan inspects; empty when there is none (stored as NULL).
	PrimaryImage string   `json:"primaryImage,omitzero"`
	Notes        []string `json:"notes"`
	ContextHash  string   `json:"contextHash"`
	// RootChain lists the root paths this endpoint was reached through, entry point first. A
	// failure of any of them keeps the endpoint. Nil means "just SourcePath".
	RootChain []string `json:"rootChain,omitzero"`
	// Repo names the repository of a multi-repository inventory the endpoint comes from; empty
	// in the single-repository form and for external endpoints (stored as NULL). SourcePath and
	// RootChain are relative to it.
	Repo string `json:"repo,omitzero"`
}

// EndpointRow is an endpoint as stored, with its scan bookkeeping. Timestamps are ISO strings
// (see FormatTime).
type EndpointRow struct {
	ID int64 `json:"id"`
	EndpointRecord
	CurrentScanID *int64  `json:"currentScanId"`
	FirstSeen     string  `json:"firstSeen"`
	LastSeen      string  `json:"lastSeen"`
	RemovedAt     *string `json:"removedAt"`
	NextScanAt    *string `json:"nextScanAt"`
	NeedsRescan   bool    `json:"needsRescan"`
	LastScannedAt *string `json:"lastScannedAt"`
	ScanFailures  int     `json:"scanFailures"`
}

// Role is what a component does in the endpoint.
type Role string

// Roles.
const (
	RoleServer      Role = "server"
	RoleFramework   Role = "framework"
	RoleRuntime     Role = "runtime"
	RoleApplication Role = "application"
	RoleProxy       Role = "proxy"
	RoleSidecar     Role = "sidecar"
)

// Confidence is how sure a scan is of a component's version.
type Confidence string

// Confidence levels.
const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Component is one piece of important software a scan identified.
type Component struct {
	Container   string `json:"container"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	// Version is nil when the scan could not tell.
	Version    *string    `json:"version"`
	Role       Role       `json:"role"`
	Evidence   string     `json:"evidence"`
	Confidence Confidence `json:"confidence"`
	// Unverified is set when the version is not backed by the scan evidence.
	Unverified bool `json:"unverified"`
}

// ScanOutput is what a successful scan produces.
type ScanOutput struct {
	Summary    string      `json:"summary"`
	Components []Component `json:"components"`
}

// Ptr returns a pointer to v (for optional fields such as Component.Version).
func Ptr[T any](v T) *T { return &v }
