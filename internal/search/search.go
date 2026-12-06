// Package search implements the inventory's query language and the three-way verdict a software
// search gives each endpoint.
//
// A query is whitespace-separated terms, all of which must hold. origin:<origin>, eol:<status>
// and, in a multi-repository inventory, repo:<name> are filter terms (see FilterOrigin,
// FilterEOL, FilterRepo). Another term shaped like
// name<op>version (op one of < <= > >= = != :) is a software term; anything else, including
// URLs, host:port and dotted names, is free text matched case-insensitively against the
// endpoint's address, cluster, namespace, key, image, summary, hosts and component names.
package search

import (
	"regexp"
	"slices"
	"strings"

	"github.com/djw8605/osg-inventory/internal/jscompat"
	"github.com/djw8605/osg-inventory/internal/model"
	"github.com/djw8605/osg-inventory/internal/versions"
)

// Filter terms: name:value terms that filter on a property of the endpoint, not its software.
const (
	// FilterOrigin keeps endpoints of one origin: origin:gitops or origin:external.
	FilterOrigin = "origin"
	// FilterEOL keeps endpoints with an end-of-life evaluation of a status: eol:yes (or eol:eol),
	// eol:approaching, eol:unknown, eol:supported, eol:distro-supported.
	FilterEOL = "eol"
	// FilterRepo keeps endpoints of one repository of a multi-repository inventory: repo:<name>.
	FilterRepo = "repo"
)

// Row is what the search looks at in an endpoint.
type Row struct {
	// Origin is model.OriginGitOps or model.OriginExternal ("" counts as GitOps).
	Origin string
	// Repo is the repository of a multi-repository inventory.
	Repo         string
	Address      string
	Cluster      string
	Namespace    string
	Key          string
	PrimaryImage string
	Summary      string
	// Scanned is false when the endpoint has never been scanned (no software list to trust
	// yet). Nil means "scanned if it has components".
	Scanned    *bool
	Hosts      []string
	Components []model.Component
	// EOLStatuses are the statuses of the endpoint's end-of-life evaluations.
	EOLStatuses []string
}

// ViewRow is the Row of an EndpointView.
func ViewRow(v *model.EndpointView) Row {
	r := Row{
		Origin:       v.Origin,
		Repo:         v.Repo,
		EOLStatuses:  v.EOLStatuses,
		Address:      v.Address,
		Cluster:      v.Cluster,
		Namespace:    v.Namespace,
		Key:          v.Key,
		PrimaryImage: v.PrimaryImage,
		Scanned:      &v.Scanned,
		Hosts:        v.Detail.Hosts,
		Components:   v.Components,
	}
	if v.Summary != nil {
		r.Summary = *v.Summary
	}
	return r
}

// Result splits the endpoints a query keeps into three verdicts.
type Result[T any] struct {
	// Matches are scanned endpoints where a confidently identified version satisfies every
	// software term (every endpoint passing the text terms when there is no software term).
	Matches []T
	// VersionUnknown run the software, but the version is missing, low-confidence or unverified.
	VersionUnknown []T
	// NotChecked were never scanned, but their image or name mentions the software.
	NotChecked []T
	// Unidentified are software names in the query that no scan has identified anywhere.
	Unidentified []string
}

// componentTerm: a lowercase-ish identifier, an operator, a version. Software names never
// contain dots or slashes; the caller sends terms with a slash to text.
var componentTerm = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9_+-]*?)(<=|>=|!=|=|<|>|:)(.+)$`)

// filterTerm matches a filter term; the value is lowercased. filterTermRepos adds repo:, a
// filter only for a multi-repository inventory.
var (
	filterTerm      = regexp.MustCompile(`(?i)^(origin|eol):(\S+)$`)
	filterTermRepos = regexp.MustCompile(`(?i)^(origin|eol|repo):(\S+)$`)
)

// ParseQuery reads a search box of a single-repository inventory: repo:x is a software term,
// as it has always been.
func ParseQuery(q string) model.ParsedQuery { return ParseQueryFor(q, false) }

// ParseQueryFor reads a search box; with repos (a multi-repository inventory), repo:<name> is a
// filter term.
func ParseQueryFor(q string, repos bool) model.ParsedQuery {
	filters := filterTerm
	if repos {
		filters = filterTermRepos
	}
	out := model.ParsedQuery{Text: []string{}, Components: []model.ComponentTerm{}, Filters: []model.FilterTerm{}}
	for _, term := range jscompat.Fields(q) {
		if f := filters.FindStringSubmatch(term); f != nil {
			out.Filters = append(out.Filters, model.FilterTerm{Name: strings.ToLower(f[1]), Value: strings.ToLower(f[2])})
			continue
		}
		var m []string
		if !strings.Contains(term, "/") {
			m = componentTerm.FindStringSubmatch(term)
		}
		if m != nil {
			out.Components = append(out.Components, model.ComponentTerm{Name: strings.ToLower(m[1]), Op: versions.Op(m[2]), Version: m[3]})
		} else {
			out.Text = append(out.Text, term)
		}
	}
	return out
}

// HasFilter reports whether q has a filter term named name.
func HasFilter(q model.ParsedQuery, name string) bool {
	return slices.ContainsFunc(q.Filters, func(f model.FilterTerm) bool { return f.Name == name })
}

func filterMatches(r *Row, f model.FilterTerm) bool {
	switch f.Name {
	case FilterOrigin:
		origin := r.Origin
		if origin == "" {
			origin = model.OriginGitOps
		}
		return origin == f.Value
	case FilterEOL:
		status := f.Value
		if status == "yes" {
			status = "eol"
		}
		return slices.Contains(r.EOLStatuses, status)
	case FilterRepo:
		return r.Repo == f.Value
	}
	return false
}

func textMatches(r *Row, term string) bool {
	t := strings.ToLower(term)
	has := func(f string) bool { return strings.Contains(strings.ToLower(f), t) }
	if has(r.Address) || has(r.Cluster) || has(r.Namespace) || has(r.Key) || has(r.PrimaryImage) || has(r.Summary) {
		return true
	}
	if slices.ContainsFunc(r.Hosts, has) {
		return true
	}
	return slices.ContainsFunc(r.Components, func(c model.Component) bool { return has(c.Name) })
}

func isScanned(r *Row) bool {
	if r.Scanned != nil {
		return *r.Scanned
	}
	return len(r.Components) > 0
}

// Trusted reports whether a component's version counts as confirmed: present, not
// low-confidence, backed by cited evidence.
func Trusted(c model.Component) bool {
	return c.Version != nil && c.Confidence != model.ConfidenceLow && !c.Unverified
}

// Mentions reports whether the endpoint's image, key or address names the software (name must
// be lowercase), whatever the scan found.
func Mentions(r Row, name string) bool {
	return strings.Contains(strings.ToLower(r.PrimaryImage+" "+r.Key+" "+r.Address), name)
}

type termResult int

const (
	termNone termResult = iota
	termMatch
	termUnknown
	termUnchecked
)

func evalTerm(r *Row, term model.ComponentTerm) termResult {
	if !isScanned(r) {
		if Mentions(*r, term.Name) {
			return termUnchecked
		}
		return termNone
	}
	var same []model.Component
	for _, c := range r.Components {
		if strings.ToLower(c.Name) == term.Name {
			same = append(same, c)
		}
	}
	// Scanned, the scan didn't list it, but the image or name suggests it: nobody has vouched
	// either way.
	if len(same) == 0 {
		if Mentions(*r, term.Name) {
			return termUnknown
		}
		return termNone
	}
	for _, c := range same {
		if Trusted(c) && versions.Satisfies(*c.Version, term.Op, term.Version) {
			return termMatch
		}
	}
	// Anything we can't vouch for stays visible: no version, or a low-confidence/unverified one.
	for _, c := range same {
		if !Trusted(c) {
			return termUnknown
		}
	}
	return termNone
}

// Filter applies q to rows, using toRow to see each one, and keeps the input order within each
// verdict.
func Filter[T any](rows []T, q model.ParsedQuery, toRow func(*T) Row) Result[T] {
	views := make([]Row, len(rows))
	known := map[string]bool{}
	for i := range rows {
		views[i] = toRow(&rows[i])
		for _, c := range views[i].Components {
			known[strings.ToLower(c.Name)] = true
		}
	}
	out := Result[T]{Matches: []T{}, VersionUnknown: []T{}, NotChecked: []T{}, Unidentified: []string{}}
	for _, c := range q.Components {
		if !known[c.Name] && !slices.Contains(out.Unidentified, c.Name) {
			out.Unidentified = append(out.Unidentified, c.Name)
		}
	}
rows:
	for i := range rows {
		r := &views[i]
		for _, f := range q.Filters {
			if !filterMatches(r, f) {
				continue rows
			}
		}
		for _, t := range q.Text {
			if !textMatches(r, t) {
				continue rows
			}
		}
		var unknown, unchecked bool
		for _, c := range q.Components {
			switch evalTerm(r, c) {
			case termNone:
				continue rows
			case termUnchecked:
				unchecked = true
			case termUnknown:
				unknown = true
			case termMatch:
			}
		}
		switch {
		case unchecked:
			out.NotChecked = append(out.NotChecked, rows[i])
		case unknown:
			out.VersionUnknown = append(out.VersionUnknown, rows[i])
		default:
			out.Matches = append(out.Matches, rows[i])
		}
	}
	return out
}

// FilterViews is Filter over endpoint views.
func FilterViews(rows []model.EndpointView, q model.ParsedQuery) Result[model.EndpointView] {
	return Filter(rows, q, ViewRow)
}
