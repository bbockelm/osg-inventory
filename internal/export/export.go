// Package export renders an inventory query as CSV or JSON for download, and gives the per-endpoint
// JSON shape the Dependency-Track push and the MCP tools reuse.
package export

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/versions"
)

// Context locates sources in the GitOps repository (and, for external endpoints, the OSG
// Topology repository) for links.
type Context struct {
	RepoURL   string
	CommitSha string
	// Repos are the repositories of a multi-repository inventory: an endpoint with a Repo links
	// into its repository at its commit. CommitSha is then a fingerprint, not a commit.
	Repos []model.RepoState
	// TopologyRepoURL and TopologyCommit locate external endpoints' Topology files.
	TopologyRepoURL string
	TopologyCommit  string
}

var (
	githubSSH   = regexp.MustCompile(`(?i)^(?:ssh://)?git@github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?/?$`)
	githubHTTPS = regexp.MustCompile(`(?i)^https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$`)
)

func githubBase(repoURL string) string {
	u := strings.TrimSpace(repoURL)
	m := githubSSH.FindStringSubmatch(u)
	if m == nil {
		m = githubHTTPS.FindStringSubmatch(u)
	}
	if m == nil {
		return ""
	}
	return "https://github.com/" + m[1] + "/" + m[2]
}

// GitHubTreeURL links a path of a GitHub repository at a commit. It returns "" for repositories
// not on GitHub and for "helmrelease:" pseudo-paths.
func GitHubTreeURL(repoURL, sha, path string) string {
	base := githubBase(repoURL)
	if base == "" || strings.HasPrefix(path, "helmrelease:") {
		return ""
	}
	p := strings.TrimRight(strings.TrimLeft(path, "/"), "/")
	return base + "/tree/" + sha + "/" + p
}

// GitHubCommitURL links a commit of a GitHub repository; "" for repositories not on GitHub.
func GitHubCommitURL(repoURL, sha string) string {
	base := githubBase(repoURL)
	if base == "" {
		return ""
	}
	return base + "/commit/" + sha
}

// ContextOf is the context of an inventory's header (without the Topology source).
func ContextOf(h model.InventoryHeader) Context {
	return Context{RepoURL: h.RepoURL, CommitSha: h.CommitSha, Repos: h.Repos}
}

// SourceURL is where an endpoint's manifests live: a GitHub link when the repository allows,
// else the source path. Endpoints of a HelmRelease link to the root the release was found in.
// An external endpoint links to its Topology file, or gives its observation source
// ("observe:pelican").
func SourceURL(ep *model.EndpointView, ctx Context) string {
	if ep.Origin == model.OriginExternal {
		if ctx.TopologyRepoURL != "" && ctx.TopologyCommit != "" && strings.HasPrefix(ep.SourcePath, "topology/") {
			if u := GitHubTreeURL(ctx.TopologyRepoURL, ctx.TopologyCommit, ep.SourcePath); u != "" {
				return u
			}
		}
		return ep.SourcePath
	}
	p := ep.SourcePath
	if strings.HasPrefix(p, "helmrelease:") {
		p = ep.RootParent
	}
	repoURL, commit := ctx.RepoURL, ctx.CommitSha
	if ep.Repo != "" || len(ctx.Repos) > 0 {
		repoURL, commit = "", ""
		for _, r := range ctx.Repos {
			if r.Name == ep.Repo {
				repoURL, commit = r.URL, r.Commit
			}
		}
	}
	if repoURL != "" && commit != "" && p != "" {
		if u := GitHubTreeURL(repoURL, commit, p); u != "" {
			return u
		}
	}
	return ep.SourcePath
}

type bucket struct {
	verdict string
	rows    []model.EndpointView
}

func buckets(inv *model.InventoryResult) []bucket {
	if len(inv.Query.Components) == 0 {
		return []bucket{{"listed", inv.Rows}}
	}
	return []bucket{{"confirmed", inv.Rows}, {"cant-tell", inv.VersionUnknown}, {"not-checked", inv.NotChecked}}
}

// matched are the components a software search is about (all of them without one), including
// those whose version cannot be trusted.
func matched(ep *model.EndpointView, inv *model.InventoryResult) []model.Component {
	if len(inv.Query.Components) == 0 {
		return ep.Components
	}
	var out []model.Component
	for _, c := range ep.Components {
		for _, t := range inv.Query.Components {
			if c.Name == t.Name && (c.Version == nil || c.Unverified || c.Confidence == model.ConfidenceLow ||
				versions.Satisfies(*c.Version, t.Op, t.Version)) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func label(c model.Component) string {
	v := "?"
	if c.Version != nil {
		v = *c.Version
	}
	return c.Name + " " + v
}

func joinMap[T any](xs []T, sep string, f func(T) string) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = f(x)
	}
	return strings.Join(parts, sep)
}

// cell quotes per RFC 4180 and prefixes an apostrophe to cells a spreadsheet would run as a
// formula.
func cell(v string) string {
	s := v
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	if strings.ContainsAny(s, "\",\r\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// Columns are the CSV export's columns.
var Columns = []string{
	"verdict", "address", "hosts", "ports", "type", "cluster", "namespace", "software", "matched",
	"confidence", "evidence", "image", "source", "scanned_at", "model", "notes", "origin",
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// RepoColumn is the CSV column naming an endpoint's repository, added after Columns for a
// multi-repository inventory.
const RepoColumn = "repo"

// CSV renders the inventory as CSV, one row per endpoint with its verdict, CRLF line endings.
func CSV(inv *model.InventoryResult, ctx Context) string {
	multi := len(ctx.Repos) > 0
	var b strings.Builder
	b.WriteString(strings.Join(Columns, ","))
	if multi {
		b.WriteString("," + RepoColumn)
	}
	b.WriteString("\r\n")
	for _, bk := range buckets(inv) {
		for i := range bk.rows {
			ep := &bk.rows[i]
			m := matched(ep, inv)
			fields := []string{
				bk.verdict,
				ep.Address,
				strings.Join(ep.Detail.Hosts, " "),
				joinMap(ep.Detail.Ports, " ", func(p model.PortInfo) string { return strconv.Itoa(p.Port) + "/" + p.Protocol }),
				string(ep.Type),
				ep.Cluster,
				ep.Namespace,
				joinMap(ep.Components, "; ", label),
				joinMap(m, "; ", label),
				joinMap(m, "; ", func(c model.Component) string {
					if c.Unverified {
						return string(c.Confidence) + " (unverified)"
					}
					return string(c.Confidence)
				}),
				joinMap(m, " | ", func(c model.Component) string { return c.Evidence }),
				ep.PrimaryImage,
				SourceURL(ep, ctx),
				deref(ep.ScannedAt),
				deref(ep.Model),
				strings.Join(ep.Notes, "; "),
				originOf(ep),
			}
			if multi {
				fields = append(fields, ep.Repo)
			}
			b.WriteString(joinMap(fields, ",", cell))
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

// Software is one component in the JSON export.
type Software struct {
	Name       string           `json:"name"`
	Version    *string          `json:"version"`
	Role       model.Role       `json:"role"`
	Confidence model.Confidence `json:"confidence"`
	Unverified bool             `json:"unverified"`
	Evidence   string           `json:"evidence"`
	Container  string           `json:"container"`
}

// originOf is the endpoint's origin, GitOps when unset.
func originOf(ep *model.EndpointView) string {
	if ep.Origin == "" {
		return model.OriginGitOps
	}
	return ep.Origin
}

// Row is one endpoint as the JSON export (and the Dependency-Track push) gives it.
type Row struct {
	Key string `json:"key"`
	// Origin is gitops or external.
	Origin string `json:"origin"`
	// Repo is the repository of a multi-repository inventory the endpoint comes from.
	Repo      string             `json:"repo,omitzero"`
	Address   string             `json:"address"`
	Hosts     []string           `json:"hosts"`
	Ports     []model.PortInfo   `json:"ports"`
	Type      model.EndpointType `json:"type"`
	Cluster   string             `json:"cluster"`
	Namespace string             `json:"namespace"`
	Summary   *string            `json:"summary"`
	Software  []Software         `json:"software"`
	// Image is null when the endpoint has none.
	Image     *string           `json:"image"`
	Digests   map[string]string `json:"digests"`
	Source    string            `json:"source"`
	ScannedAt *string           `json:"scannedAt"`
	Model     *string           `json:"model"`
	Notes     []string          `json:"notes"`
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// JSONRow converts an endpoint to its export shape.
func JSONRow(ep *model.EndpointView, ctx Context) Row {
	r := Row{
		Key:       ep.Key,
		Origin:    originOf(ep),
		Repo:      ep.Repo,
		Address:   ep.Address,
		Hosts:     nonNil(ep.Detail.Hosts),
		Ports:     nonNil(ep.Detail.Ports),
		Type:      ep.Type,
		Cluster:   ep.Cluster,
		Namespace: ep.Namespace,
		Summary:   ep.Summary,
		Software:  make([]Software, len(ep.Components)),
		Digests:   ep.Digests,
		Source:    SourceURL(ep, ctx),
		ScannedAt: ep.ScannedAt,
		Model:     ep.Model,
		Notes:     nonNil(ep.Notes),
	}
	if r.Digests == nil {
		r.Digests = map[string]string{}
	}
	if ep.PrimaryImage != "" {
		img := ep.PrimaryImage
		r.Image = &img
	}
	for i, c := range ep.Components {
		r.Software[i] = Software{
			Name: c.Name, Version: c.Version, Role: c.Role, Confidence: c.Confidence,
			Unverified: c.Unverified, Evidence: c.Evidence, Container: c.Container,
		}
	}
	return r
}

// Document is the JSON export. Without a software term the endpoints are in Endpoints; with one
// they are split into Confirmed, CantTell and NotChecked.
type Document struct {
	Query          model.QueryView       `json:"query"`
	Coverage       model.InventoryHeader `json:"coverage"`
	Commit         *string               `json:"commit"`
	MissingSources []model.RenderError   `json:"missingSources"`
	Endpoints      []Row                 `json:"endpoints,omitzero"`
	Confirmed      []Row                 `json:"confirmed,omitzero"`
	CantTell       []Row                 `json:"cantTell,omitzero"`
	NotChecked     []Row                 `json:"notChecked,omitzero"`
}

func rows(eps []model.EndpointView, ctx Context) []Row {
	out := make([]Row, len(eps))
	for i := range eps {
		out[i] = JSONRow(&eps[i], ctx)
	}
	return out
}

// BuildDocument assembles the JSON export of an inventory.
func BuildDocument(inv *model.InventoryResult, ctx Context) Document {
	doc := Document{Query: inv.Query, Coverage: inv.Header, MissingSources: nonNil(inv.Missing)}
	if ctx.CommitSha != "" {
		c := ctx.CommitSha
		doc.Commit = &c
	}
	if len(inv.Query.Components) == 0 {
		doc.Endpoints = rows(inv.Rows, ctx)
	} else {
		doc.Confirmed = rows(inv.Rows, ctx)
		doc.CantTell = rows(inv.VersionUnknown, ctx)
		doc.NotChecked = rows(inv.NotChecked, ctx)
	}
	return doc
}

// JSON renders the JSON export, indented by two spaces.
func JSON(inv *model.InventoryResult, ctx Context) (string, error) {
	b, err := model.MarshalJSONIndent(BuildDocument(inv, ctx), "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
