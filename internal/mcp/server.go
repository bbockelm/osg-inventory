// Package mcp serves the inventory database, read-only, as an MCP server: the inventory search and
// endpoint tools, the change history, the stored OSG Topology copy, the versions external OSG services
// advertise, live exposure checks and end-of-life status. The same server runs over stdio (the mcp
// subcommand) and over streamable HTTP (mounted at /mcp by the web server).
package mcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/export"
	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/search"
	"github.com/djw8605/osg-inventory/internal/versions"
)

// Row limits of search_inventory.
const (
	DefaultLimit = 50
	MaxLimit     = 500
)

// ErrNoData is the tool error while the inventory database does not exist yet.
var ErrNoData = errors.New("no data yet: the worker has not finished its first sync")

// Source returns the database the tools read. It is called on every tool call, so a database
// the worker creates after the server started is picked up. An error matching db.ErrNoDatabase
// becomes ErrNoData.
type Source func(ctx context.Context) (*db.DB, error)

// Options configure the server.
type Options struct {
	// Version is reported in the server's implementation info.
	Version string
	// Now is the clock for the scan queue counts; time.Now when nil.
	Now func() time.Time
	// Logger receives the SDK's diagnostics; nil discards them.
	Logger *slog.Logger
}

const queryHelp = "Space-separated terms, all must match (AND). `name<op>version` filters software, op one of " +
	"= != < <= > >= : (`:` is a prefix: nginx:1.25 is any 1.25.x), e.g. tomcat<9.0.90, pelican>=7.10, htcondor-ce<25. " +
	"`origin:gitops` or `origin:external` keeps endpoints of one origin; `eol:yes`, `eol:approaching` or `eol:unknown` " +
	"keeps endpoints with an end-of-life evaluation of that status (see eol_report); `repo:<name>` keeps endpoints of one " +
	"GitOps repository when the inventory has several (see facets.repos). " +
	"Any other term matches address, host, cluster, namespace, image, summary or software name."

const externalHelp = "Endpoints have an origin: gitops (defined in OSG's GitOps repository; versions found by reading " +
	"container images) or external (OSG services registered in OSG Topology or advertising themselves to the HTCondor-CE " +
	"collector, the OSPool central manager or the Pelican director; cluster \"external\", namespace the Topology site or " +
	"\"unregistered\", versions as the service advertises them, scan model \"observe\")."

const unverifiedHelp = "A version marked unverified has no cited evidence; unverified and low-confidence versions count as version unknown."

// Instructions are the server instructions an MCP client shows its model.
const Instructions = "Read-only view of the OSG inventory: every externally reachable endpoint defined in OSG's GitOps " +
	"repository and the software versions behind it, found by reading container images, plus the external OSG services " +
	"(CEs, access points, Pelican origins and caches, Squids, ...) that OSG Topology registers or that advertise their " +
	"versions. " + externalHelp + " " +
	"Start with search_inventory; use get_endpoint for evidence, software_versions for one product " +
	"across the inventory, inventory_status for sync and scan health, recent_changes for what changed and when. " +
	"exposure_checks has live DNS/TLS/HTTP checks of the endpoints and eol_report their end-of-life status. " +
	"service_versions lists the versions external OSG services (HTCondor-CEs, OSPool access points and execute " +
	"points, Pelican origins and caches) advertise. The topology_* tools and get_topology_resource read a copy of " +
	"OSG Topology, the registry of OSG sites, resources, services and downtimes. " + unverifiedHelp

func readOnly() *sdk.ToolAnnotations {
	f := false
	return &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &f}
}

func str(description string) *jsonschema.Schema {
	return &jsonschema.Schema{Type: "string", Description: description}
}

func nonEmptyStr(description string) *jsonschema.Schema {
	one := 1
	return &jsonschema.Schema{Type: "string", MinLength: &one, Description: description}
}

type tools struct {
	src Source
	now func() time.Time
}

// NewServer returns the MCP server over the database src gives.
func NewServer(src Source, opts Options) *sdk.Server {
	t := &tools{src: src, now: opts.Now}
	if t.now == nil {
		t.now = time.Now
	}
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	s := sdk.NewServer(&sdk.Implementation{Name: "osg-inventory", Version: version},
		&sdk.ServerOptions{Instructions: Instructions, Logger: opts.Logger})

	minLimit, maxLimit := 1.0, float64(MaxLimit)
	sdk.AddTool(s, &sdk.Tool{
		Name:  "search_inventory",
		Title: "Search the inventory",
		Description: "Search endpoints like the inventory web page, GitOps and external alike. " + queryHelp + " " + externalHelp +
			" With a software term, results split into confirmed (a trusted version satisfies it), versionUnknown " +
			"(runs it, version missing or not trusted) and notChecked (never scanned, image or name mentions it); " +
			"without one, all matching endpoints are listed. query.unidentified names software no scan has found. " +
			"missingSources failed to render, so their endpoints are absent. " + unverifiedHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"query":     str("Search terms, e.g. `tomcat<9.0.90 osdf`. Empty lists everything."),
				"cluster":   str("Exact cluster name (see facets.clusters)."),
				"namespace": str("Exact namespace (see facets.namespaces)."),
				"type":      str("Endpoint type: http, tcp, loadbalancer or host (external endpoints are host)."),
				"origin":    str("gitops or external; empty lists both."),
				"repo":      str("Exact repository name, when the inventory has several GitOps repositories (see facets.repos)."),
				"limit": {
					Type: "integer", Minimum: &minLimit, Maximum: &maxLimit,
					Description: fmt.Sprintf("Rows per group (default %d, max %d).", DefaultLimit, MaxLimit),
				},
			},
			PropertyOrder: []string{"query", "cluster", "namespace", "type", "origin", "repo", "limit"},
		},
		Annotations: readOnly(),
	}, t.searchInventory)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "get_endpoint",
		Title: "Get one endpoint",
		Description: "One endpoint in full by key (from search_inventory): every software component with its evidence, " +
			"confidence and unverified flag, the scan time and model, the last scan error, and the backing " +
			"workloads (images, commands, ports). For an external endpoint (key external/...), topology lists the " +
			"OSG Topology services behind it and observed the latest observation (OS, advertised software, last seen). " +
			unverifiedHelp,
		InputSchema: &jsonschema.Schema{
			Type:       "object",
			Properties: map[string]*jsonschema.Schema{"key": nonEmptyStr("Endpoint key, e.g. tiger/osg/Ingress/web/web.example.org.")},
			Required:   []string{"key"},
		},
		Annotations: readOnly(),
	}, t.getEndpoint)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "software_versions",
		Title: "Versions of one piece of software",
		Description: "Every version of one piece of software across the inventory (newest first) and the endpoints " +
			"running each, plus endpoints running it with no version (versionUnknown) and unscanned endpoints " +
			"whose image or name mentions it (notChecked). Each endpoint carries confidence and unverified, and its origin: " +
			"external endpoints report the versions OSG services advertise (htcondor-ce, htcondor, pelican). " + unverifiedHelp,
		InputSchema: &jsonschema.Schema{
			Type:       "object",
			Properties: map[string]*jsonschema.Schema{"name": nonEmptyStr("Software name as search_inventory uses it, e.g. tomcat, nginx, pelican.")},
			Required:   []string{"name"},
		},
		Annotations: readOnly(),
	}, t.softwareVersions)

	sdk.AddTool(s, &sdk.Tool{
		Name:  "inventory_status",
		Title: "Inventory status",
		Description: "Health of the inventory: coverage counts, the latest sync runs and sync error, entry points that " +
			"failed, render errors (their endpoints are missing), failed scans, the scan queue, and why " +
			"scanning is off if it is.",
		InputSchema: &jsonschema.Schema{Type: "object", Properties: map[string]*jsonschema.Schema{}},
		Annotations: readOnly(),
	}, t.inventoryStatus)
	addChangeTools(s, t)
	addTopologyTools(s, t)
	addObserveTools(s, t)
	addExposureChecks(s, t)
	addEOLTools(s, t)
	return s
}

// NewHTTPHandler serves the MCP server over streamable HTTP, statelessly: every request gets a
// fresh session, so replicas need no shared state. It does no authentication; the caller wraps it.
func NewHTTPHandler(src Source, opts Options) http.Handler {
	s := NewServer(src, opts)
	return sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return s },
		&sdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: opts.Logger})
}

func (t *tools) db(ctx context.Context) (*db.DB, error) {
	d, err := t.src(ctx)
	if errors.Is(err, db.ErrNoDatabase) {
		return nil, ErrNoData
	}
	if err != nil {
		return nil, fmt.Errorf("open the inventory: %w", err)
	}
	return d, nil
}

// text is a tool result holding v as JSON.stringify would write it.
func text(v any) (*sdk.CallToolResult, any, error) {
	b, err := model.MarshalJSON(v)
	if err != nil {
		return nil, nil, err
	}
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: string(b)}}}, nil, nil
}

type searchInput struct {
	Query     string `json:"query,omitempty"`
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Type      string `json:"type,omitempty"`
	Origin    string `json:"origin,omitempty"`
	Repo      string `json:"repo,omitempty"`
	Limit     *int   `json:"limit,omitempty"`
}

type compactSoftware struct {
	Name       string           `json:"name"`
	Version    *string          `json:"version"`
	Role       model.Role       `json:"role"`
	Confidence model.Confidence `json:"confidence"`
	Unverified bool             `json:"unverified"`
}

// compactRow is an endpoint as a search result: the export's JSON row without evidence text or
// digests.
type compactRow struct {
	Key       string             `json:"key"`
	Origin    string             `json:"origin"`
	Repo      string             `json:"repo,omitzero"`
	Address   string             `json:"address"`
	Hosts     []string           `json:"hosts"`
	Ports     []model.PortInfo   `json:"ports"`
	Type      model.EndpointType `json:"type"`
	Cluster   string             `json:"cluster"`
	Namespace string             `json:"namespace"`
	Summary   *string            `json:"summary"`
	Software  []compactSoftware  `json:"software"`
	Image     *string            `json:"image"`
	Source    string             `json:"source"`
	ScannedAt *string            `json:"scannedAt"`
	Notes     []string           `json:"notes"`
}

func compact(ep *model.EndpointView, ctx export.Context) compactRow {
	r := export.JSONRow(ep, ctx)
	sw := make([]compactSoftware, len(r.Software))
	for i, c := range r.Software {
		sw[i] = compactSoftware{Name: c.Name, Version: c.Version, Role: c.Role, Confidence: c.Confidence, Unverified: c.Unverified}
	}
	return compactRow{
		Key: r.Key, Origin: r.Origin, Repo: r.Repo, Address: r.Address, Hosts: r.Hosts, Ports: r.Ports, Type: r.Type, Cluster: r.Cluster,
		Namespace: r.Namespace, Summary: r.Summary, Software: sw, Image: r.Image, Source: r.Source,
		ScannedAt: r.ScannedAt, Notes: r.Notes,
	}
}

type group struct {
	Total     int          `json:"total"`
	Truncated bool         `json:"truncated,omitzero"`
	Rows      []compactRow `json:"rows"`
}

func makeGroup(rows []model.EndpointView, limit int, ctx export.Context) *group {
	n := min(limit, len(rows))
	g := &group{Total: len(rows), Truncated: len(rows) > limit, Rows: make([]compactRow, n)}
	for i := range n {
		g.Rows[i] = compact(&rows[i], ctx)
	}
	return g
}

type searchOutput struct {
	Coverage       model.InventoryHeader `json:"coverage"`
	Query          model.QueryView       `json:"query"`
	Endpoints      *group                `json:"endpoints,omitempty"`
	Confirmed      *group                `json:"confirmed,omitempty"`
	VersionUnknown *group                `json:"versionUnknown,omitempty"`
	NotChecked     *group                `json:"notChecked,omitempty"`
	Note           string                `json:"note,omitzero"`
	MissingSources []model.RenderError   `json:"missingSources"`
	Facets         model.Facets          `json:"facets"`
}

func (t *tools) searchInventory(ctx context.Context, _ *sdk.CallToolRequest, in searchInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	inv, err := d.GetInventory(ctx, model.InventoryParams{
		Q: in.Query, Cluster: in.Cluster, Namespace: in.Namespace, Type: in.Type, Origin: in.Origin, Repo: in.Repo,
	}, t.now())
	if err != nil {
		return nil, nil, err
	}
	ectx := export.ContextOf(inv.Header)
	if ectx.TopologyRepoURL, ectx.TopologyCommit, err = d.TopologySource(ctx); err != nil {
		return nil, nil, err
	}
	n := DefaultLimit
	if in.Limit != nil {
		n = *in.Limit
	}
	out := searchOutput{Coverage: inv.Header, Query: inv.Query, MissingSources: inv.Missing, Facets: inv.Facets}
	var groups []*group
	if len(inv.Query.Components) == 0 {
		out.Endpoints = makeGroup(inv.Rows, n, ectx)
		groups = []*group{out.Endpoints}
	} else {
		out.Confirmed = makeGroup(inv.Rows, n, ectx)
		out.VersionUnknown = makeGroup(inv.VersionUnknown, n, ectx)
		out.NotChecked = makeGroup(inv.NotChecked, n, ectx)
		groups = []*group{out.Confirmed, out.VersionUnknown, out.NotChecked}
	}
	if slices.ContainsFunc(groups, func(g *group) bool { return g.Truncated }) {
		out.Note = fmt.Sprintf("Groups are cut at %d rows; narrow the search or raise limit (max %d).", n, MaxLimit)
	}
	return text(out)
}

type keyInput struct {
	Key string `json:"key"`
}

// endpointOutput is one endpoint in full: the export's JSON row with every component's
// evidence, plus the scan bookkeeping and the (slimmed) backend.
type endpointOutput struct {
	Key           string             `json:"key"`
	Origin        string             `json:"origin"`
	Repo          string             `json:"repo,omitzero"`
	Address       string             `json:"address"`
	Hosts         []string           `json:"hosts"`
	Ports         []model.PortInfo   `json:"ports"`
	Type          model.EndpointType `json:"type"`
	Cluster       string             `json:"cluster"`
	Namespace     string             `json:"namespace"`
	Summary       *string            `json:"summary"`
	Software      []model.Component  `json:"software"`
	Image         *string            `json:"image"`
	Digests       map[string]string  `json:"digests"`
	Source        string             `json:"source"`
	ScannedAt     *string            `json:"scannedAt"`
	Model         *string            `json:"model"`
	Notes         []string           `json:"notes"`
	Paths         []string           `json:"paths"`
	TLS           bool               `json:"tls"`
	SourceKind    string             `json:"sourceKind"`
	SourceName    string             `json:"sourceName"`
	SourcePath    string             `json:"sourcePath"`
	RootChain     []string           `json:"rootChain"`
	Scanned       bool               `json:"scanned"`
	LastScannedAt *string            `json:"lastScannedAt"`
	LastScanError *string            `json:"lastScanError"`
	ScanFailures  int                `json:"scanFailures"`
	NextScanAt    *string            `json:"nextScanAt"`
	NeedsRescan   bool               `json:"needsRescan"`
	FirstSeen     string             `json:"firstSeen"`
	LastSeen      string             `json:"lastSeen"`
	Backend       model.Backend      `json:"backend"`
	// Topology and Observed describe an external endpoint.
	Topology *model.ExternalTopology `json:"topology,omitempty"`
	Observed *model.ExternalObserved `json:"observed,omitempty"`
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// exportContext is where source links point: the repository at the last successful sync.
func exportContext(ctx context.Context, d *db.DB) (export.Context, error) {
	var c export.Context
	repo, err := d.GetState(ctx, db.StateRepoURL)
	if err != nil {
		return c, err
	}
	if repo != nil {
		c.RepoURL = *repo
	}
	last, err := d.LastSuccessfulSync(ctx)
	if err != nil {
		return c, err
	}
	if last != nil {
		c.CommitSha = last.CommitSha
	}
	if c.Repos, err = d.LatestRepos(ctx); err != nil {
		return c, err
	}
	c.TopologyRepoURL, c.TopologyCommit, err = d.TopologySource(ctx)
	return c, err
}

func (t *tools) getEndpoint(ctx context.Context, _ *sdk.CallToolRequest, in keyInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	all, err := d.ListEndpointViews(ctx)
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(all, func(e model.EndpointView) bool { return e.Key == in.Key })
	if i < 0 {
		k, _ := model.MarshalJSON(in.Key)
		// A sentence for the model, as the client shows it.
		return nil, nil, errors.New("No endpoint with key " + string(k) + ". Find keys with search_inventory.")
	}
	ectx, err := exportContext(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	full := model.SlimEndpoint(all[i])
	r := export.JSONRow(&full, ectx)
	return text(endpointOutput{
		Key: r.Key, Origin: r.Origin, Repo: r.Repo, Address: r.Address, Hosts: r.Hosts, Ports: r.Ports, Type: r.Type, Cluster: r.Cluster,
		Namespace: r.Namespace, Summary: r.Summary, Software: nonNil(full.Components), Image: r.Image,
		Digests: r.Digests, Source: r.Source, ScannedAt: r.ScannedAt, Model: r.Model, Notes: r.Notes,
		Paths: nonNil(full.Detail.Paths), TLS: full.Detail.TLS, SourceKind: full.SourceKind,
		SourceName: full.SourceName, SourcePath: full.SourcePath, RootChain: nonNil(full.RootChain),
		Scanned: full.Scanned, LastScannedAt: full.LastScannedAt, LastScanError: full.LastScanError,
		ScanFailures: full.ScanFailures, NextScanAt: full.NextScanAt, NeedsRescan: full.NeedsRescan,
		FirstSeen: full.FirstSeen, LastSeen: full.LastSeen, Backend: full.Backend,
		Topology: full.Detail.Topology, Observed: full.Detail.Observed,
	})
}

type nameInput struct {
	Name string `json:"name"`
}

// brief identifies an endpoint in software_versions.
type brief struct {
	Key       string `json:"key"`
	Origin    string `json:"origin"`
	Address   string `json:"address"`
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
}

func briefOf(ep *model.EndpointView) brief {
	origin := ep.Origin
	if origin == "" {
		origin = model.OriginGitOps
	}
	return brief{Key: ep.Key, Origin: origin, Address: ep.Address, Cluster: ep.Cluster, Namespace: ep.Namespace}
}

type versionedEndpoint struct {
	brief
	Container  string           `json:"container"`
	Confidence model.Confidence `json:"confidence"`
	Unverified bool             `json:"unverified"`
	// Confirmed is true when search_inventory counts the version as a confirmed match.
	Confirmed bool `json:"confirmed"`
}

type unknownEndpoint struct {
	brief
	Reason string `json:"reason"`
}

type uncheckedEndpoint struct {
	brief
	Image *string `json:"image"`
}

type versionGroup struct {
	Version   string              `json:"version"`
	Endpoints []versionedEndpoint `json:"endpoints"`
}

type versionsOutput struct {
	Name           string              `json:"name"`
	Identified     bool                `json:"identified"`
	DisplayNames   []string            `json:"displayNames"`
	Versions       []versionGroup      `json:"versions"`
	VersionUnknown []unknownEndpoint   `json:"versionUnknown"`
	NotChecked     []uncheckedEndpoint `json:"notChecked"`
	Similar        []string            `json:"similar,omitzero"`
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.SortFunc(out, jscompat.Compare)
	return out
}

func (t *tools) softwareVersions(ctx context.Context, _ *sdk.CallToolRequest, in nameInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	all, err := d.ListEndpointViews(ctx)
	if err != nil {
		return nil, nil, err
	}
	want := strings.ToLower(jscompat.Trim(in.Name))
	out := versionsOutput{Name: want, VersionUnknown: []unknownEndpoint{}, NotChecked: []uncheckedEndpoint{}, Versions: []versionGroup{}}
	byVersion := map[string]int{} // version -> index in out.Versions, in first-seen order
	displayNames := map[string]bool{}
	for i := range all {
		ep := &all[i]
		row := search.ViewRow(ep)
		if !ep.Scanned {
			if search.Mentions(row, want) {
				u := uncheckedEndpoint{brief: briefOf(ep)}
				if ep.PrimaryImage != "" {
					img := ep.PrimaryImage
					u.Image = &img
				}
				out.NotChecked = append(out.NotChecked, u)
			}
			continue
		}
		var same []model.Component
		for _, c := range ep.Components {
			if strings.ToLower(c.Name) == want {
				same = append(same, c)
			}
		}
		if len(same) == 0 && search.Mentions(row, want) {
			out.VersionUnknown = append(out.VersionUnknown, unknownEndpoint{brief: briefOf(ep), Reason: "not listed by the scan, but the image or name mentions it"})
		}
		for _, c := range same {
			displayNames[c.DisplayName] = true
			if c.Version == nil {
				out.VersionUnknown = append(out.VersionUnknown, unknownEndpoint{brief: briefOf(ep), Reason: "no version found (" + c.Container + ")"})
				continue
			}
			v := versionedEndpoint{
				brief: briefOf(ep), Container: c.Container, Confidence: c.Confidence, Unverified: c.Unverified,
				Confirmed: search.Trusted(c),
			}
			j, ok := byVersion[*c.Version]
			if !ok {
				j = len(out.Versions)
				byVersion[*c.Version] = j
				out.Versions = append(out.Versions, versionGroup{Version: *c.Version})
			}
			out.Versions[j].Endpoints = append(out.Versions[j].Endpoints, v)
		}
	}
	slices.SortStableFunc(out.Versions, func(a, b versionGroup) int {
		if c := versions.Compare(b.Version, a.Version); c != 0 {
			return c
		}
		return jscompat.LocaleCompare(a.Version, b.Version)
	})
	out.DisplayNames = sortedKeys(displayNames)
	out.Identified = len(displayNames) > 0
	if !out.Identified {
		similar := map[string]bool{}
		for i := range all {
			for _, c := range all[i].Components {
				n := strings.ToLower(c.Name)
				if strings.Contains(n, want) || strings.Contains(want, n) {
					similar[c.Name] = true
				}
			}
		}
		out.Similar = sortedKeys(similar)
		if out.Similar == nil {
			out.Similar = []string{}
		}
	}
	return text(out)
}

type statusRoots struct {
	OK     int                 `json:"ok"`
	Failed []model.RootSummary `json:"failed"`
}

type scanQueue struct {
	Due  int                `json:"due"`
	Next []model.QueueEntry `json:"next"`
}

type statusOutput struct {
	Coverage         model.InventoryHeader `json:"coverage"`
	SyncRuns         []model.SyncRunView   `json:"syncRuns"`
	LastSyncError    *string               `json:"lastSyncError"`
	Roots            statusRoots           `json:"roots"`
	RenderErrors     []model.RenderError   `json:"renderErrors"`
	FailedScans      []model.FailedScan    `json:"failedScans"`
	ScanQueue        scanQueue             `json:"scanQueue"`
	ScanDisabled     *string               `json:"scanDisabled"`
	RateLimitedUntil *string               `json:"rateLimitedUntil"`
}

func (t *tools) inventoryStatus(ctx context.Context, _ *sdk.CallToolRequest, _ struct{}) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := t.now()
	st, err := d.GetStatus(ctx, now)
	if err != nil {
		return nil, nil, err
	}
	inv, err := d.GetInventory(ctx, model.InventoryParams{}, now)
	if err != nil {
		return nil, nil, err
	}
	out := statusOutput{
		Coverage:         inv.Header,
		SyncRuns:         st.SyncRuns[:min(5, len(st.SyncRuns))],
		LastSyncError:    st.LastSyncError,
		Roots:            statusRoots{Failed: []model.RootSummary{}},
		RenderErrors:     st.RenderErrors,
		FailedScans:      st.FailedScans,
		ScanQueue:        scanQueue{Due: inv.Header.Queued, Next: st.Queue},
		ScanDisabled:     st.ScanDisabled,
		RateLimitedUntil: st.RateLimitedUntil,
	}
	for _, r := range st.Roots {
		switch r.Status {
		case "ok":
			out.Roots.OK++
		case "failed":
			out.Roots.Failed = append(out.Roots.Failed, r)
		}
	}
	return text(out)
}
