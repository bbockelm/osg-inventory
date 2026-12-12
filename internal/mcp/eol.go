package mcp

import (
	"context"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/eol"
	"github.com/djw8605/osg-inventory/internal/model"
)

// DefaultEOLLimit is how many items eol_report lists by default.
const DefaultEOLLimit = 50

const eolHelp = "Status is eol, approaching (within 180 days), supported, distro-supported (a distribution package the " +
	"distribution still maintains with backports, whatever upstream's status) or unknown. Basis says which lifecycle applies: " +
	"distro (package built by the image's distribution), distro-module (RHEL AppStream module stream, own shorter lifecycle), " +
	"third-party (EPEL or another repository the distribution does not support; upstream's lifecycle), upstream (not a " +
	"distribution package), none. Kind os rows are each image's operating system release. Data: endoflife.date, cached daily."

type eolInput struct {
	Status   string `json:"status,omitempty"`
	Basis    string `json:"basis,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Name     string `json:"name,omitempty"`
	Limit    *int   `json:"limit,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

// eolOutput is eol.Report with a page of its items.
type eolOutput struct {
	Catalog    eol.CatalogInfo       `json:"catalog"`
	ComputedAt *string               `json:"computedAt"`
	Counts     map[string]int        `json:"counts"`
	Groups     []eol.Group           `json:"groups"`
	Total      int                   `json:"total"`
	Items      []model.EOLEvaluation `json:"items"`
	paging
}

func addEOLTools(s *sdk.Server, t *tools) {
	sdk.AddTool(s, &sdk.Tool{
		Name:  "eol_report",
		Title: "End-of-life report",
		Description: "End-of-life status of the operating systems and software the scans found, per endpoint and container, " +
			"including external endpoints (the OS an OSG service reports, e.g. AlmaLinux9, and the versions it advertises; " +
			"htcondor, htcondor-ce and pelican have no endoflife.date lifecycle and stay unknown), " +
			"with counts per status and groups per product release (how many endpoints run each). " + eolHelp +
			" Items come eol first; reason explains each verdict." + pagingHelp,
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"status":   str("Comma-separated statuses, e.g. `eol,approaching`. Empty: all."),
				"basis":    str("Comma-separated bases: distro, distro-module, third-party, upstream, none."),
				"kind":     str("os or component."),
				"endpoint": str("Endpoint key (from search_inventory)."),
				"name":     str("Component or OS name, e.g. nginx, openssl, AlmaLinux."),
				"limit":    limitSchema("Items to return; counts and groups cover all matches", DefaultEOLLimit),
				"offset":   offsetSchema(),
			},
			PropertyOrder: []string{"status", "basis", "kind", "endpoint", "name", "limit", "offset"},
		},
		Annotations: readOnly(),
	}, t.eolReport)
}

func (t *tools) eolReport(ctx context.Context, _ *sdk.CallToolRequest, in eolInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	rep, err := eol.BuildReport(ctx, d, eol.Query{Status: in.Status, Basis: in.Basis, Kind: in.Kind, Endpoint: in.Endpoint, Name: in.Name})
	if err != nil {
		return nil, nil, err
	}
	p := t.pager(in.Offset, in.Limit, DefaultEOLLimit, "items", "status, basis, kind, endpoint or name", list{"items", rep.Total})
	return p.fit(func(k int) any {
		return eolOutput{
			Catalog: rep.Catalog, ComputedAt: rep.ComputedAt, Counts: rep.Counts, Groups: rep.Groups, Total: rep.Total,
			Items: pageOf(p, rep.Items, k), paging: p.info(k),
		}
	})
}
