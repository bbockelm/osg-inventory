package eol

import (
	"context"
	"slices"
	"strings"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// CatalogInfo describes the cached endoflife.date catalogue.
type CatalogInfo struct {
	Source      *string `json:"source"`
	FetchedAt   *string `json:"fetchedAt"`
	GeneratedAt *string `json:"generatedAt"`
	Products    int     `json:"products"`
	// LastError is the last failed refresh ("<time> <message>"), cleared by a successful one.
	LastError *string `json:"lastError"`
}

// Group counts the evaluations of one product release and status.
type Group struct {
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	Product   *string `json:"product"`
	Cycle     *string `json:"cycle"`
	EOLDate   *string `json:"eolDate"`
	Status    string  `json:"status"`
	Basis     string  `json:"basis"`
	Endpoints int     `json:"endpoints"`
}

// Report is the end-of-life view the API and the MCP tool give.
type Report struct {
	Catalog    CatalogInfo           `json:"catalog"`
	ComputedAt *string               `json:"computedAt"`
	Counts     map[string]int        `json:"counts"`
	Groups     []Group               `json:"groups"`
	Total      int                   `json:"total"`
	Truncated  bool                  `json:"truncated,omitzero"`
	Items      []model.EOLEvaluation `json:"items"`
}

var statusOrder = map[string]int{StatusEOL: 0, StatusApproaching: 1, StatusUnknown: 2, StatusDistroSupported: 3, StatusSupported: 4}

// Splits a comma-separated parameter into its non-empty values.
func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Query selects evaluations for a Report.
type Query struct {
	// Status, Basis and Kind are comma-separated lists.
	Status   string
	Basis    string
	Kind     string
	Endpoint string
	Name     string
	// Limit caps Items (0: no cap). Counts and Groups cover every match.
	Limit int
}

// BuildReport reads the stored evaluations matching q. Items are ordered by status (eol first),
// then by endpoint.
func BuildReport(ctx context.Context, d *db.DB, q Query) (Report, error) {
	var r Report
	items, err := d.ListEOLEvaluations(ctx, db.EOLFilter{
		Status: splitList(q.Status), Basis: splitList(q.Basis), Kind: splitList(q.Kind), Endpoint: strings.TrimSpace(q.Endpoint),
		Name: strings.TrimSpace(q.Name),
	})
	if err != nil {
		return r, err
	}
	for k, p := range map[string]**string{
		db.StateEOLSource: &r.Catalog.Source, db.StateEOLFetchedAt: &r.Catalog.FetchedAt, db.StateEOLGeneratedAt: &r.Catalog.GeneratedAt,
		db.StateEOLLastError: &r.Catalog.LastError, db.StateEOLComputedAt: &r.ComputedAt,
	} {
		if *p, err = d.GetState(ctx, k); err != nil {
			return r, err
		}
	}
	if err := d.SQL().QueryRowContext(ctx, "SELECT count(*) FROM eol_products").Scan(&r.Catalog.Products); err != nil {
		return r, err
	}
	r.Counts = map[string]int{StatusEOL: 0, StatusApproaching: 0, StatusUnknown: 0, StatusDistroSupported: 0, StatusSupported: 0}
	type gkey struct{ kind, name, product, cycle, status, basis string }
	groups := map[gkey]*Group{}
	groupEndpoints := map[gkey]map[int64]bool{}
	var order []gkey
	for _, e := range items {
		r.Counts[e.Status]++
		k := gkey{e.Kind, strings.ToLower(e.Name), deref(e.Product), deref(e.Cycle), e.Status, e.Basis}
		if e.Product == nil {
			continue
		}
		g, ok := groups[k]
		if !ok {
			g = &Group{Kind: e.Kind, Name: e.Name, Product: e.Product, Cycle: e.Cycle, EOLDate: e.EOLDate, Status: e.Status, Basis: e.Basis}
			groups[k], groupEndpoints[k] = g, map[int64]bool{}
			order = append(order, k)
		}
		if !groupEndpoints[k][e.EndpointID] {
			groupEndpoints[k][e.EndpointID] = true
			g.Endpoints++
		}
	}
	r.Groups = []Group{}
	for _, k := range order {
		r.Groups = append(r.Groups, *groups[k])
	}
	slices.SortStableFunc(r.Groups, func(a, b Group) int {
		if c := statusOrder[a.Status] - statusOrder[b.Status]; c != 0 {
			return c
		}
		if c := b.Endpoints - a.Endpoints; c != 0 {
			return c
		}
		return strings.Compare(deref(a.Product)+" "+deref(a.Cycle), deref(b.Product)+" "+deref(b.Cycle))
	})
	slices.SortStableFunc(items, func(a, b model.EOLEvaluation) int { return statusOrder[a.Status] - statusOrder[b.Status] })
	r.Total = len(items)
	if q.Limit > 0 && len(items) > q.Limit {
		items, r.Truncated = items[:q.Limit], true
	}
	r.Items = items
	return r, nil
}
