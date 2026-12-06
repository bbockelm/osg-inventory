package mcp

import (
	"context"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/eol"
)

// Item limits of eol_report.
const (
	DefaultEOLLimit = 100
	MaxEOLLimit     = 1000
)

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
}

func addEOLTools(s *sdk.Server, t *tools) {
	minLimit, maxLimit := 1.0, float64(MaxEOLLimit)
	sdk.AddTool(s, &sdk.Tool{
		Name:  "eol_report",
		Title: "End-of-life report",
		Description: "End-of-life status of the operating systems and software the scans found, per endpoint and container, " +
			"including external endpoints (the OS an OSG service reports, e.g. AlmaLinux9, and the versions it advertises; " +
			"htcondor, htcondor-ce and pelican have no endoflife.date lifecycle and stay unknown), " +
			"with counts per status and groups per product release (how many endpoints run each). " + eolHelp +
			" Items come eol first; reason explains each verdict.",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"status":   str("Comma-separated statuses, e.g. `eol,approaching`. Empty: all."),
				"basis":    str("Comma-separated bases: distro, distro-module, third-party, upstream, none."),
				"kind":     str("os or component."),
				"endpoint": str("Endpoint key (from search_inventory)."),
				"name":     str("Component or OS name, e.g. nginx, openssl, AlmaLinux."),
				"limit": {
					Type: "integer", Minimum: &minLimit, Maximum: &maxLimit,
					Description: "Items to return (default 100, max 1000); counts and groups cover all matches.",
				},
			},
			PropertyOrder: []string{"status", "basis", "kind", "endpoint", "name", "limit"},
		},
		Annotations: readOnly(),
	}, t.eolReport)
}

func (t *tools) eolReport(ctx context.Context, _ *sdk.CallToolRequest, in eolInput) (*sdk.CallToolResult, any, error) {
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	limit := DefaultEOLLimit
	if in.Limit != nil {
		limit = *in.Limit
	}
	rep, err := eol.BuildReport(ctx, d, eol.Query{
		Status: in.Status, Basis: in.Basis, Kind: in.Kind, Endpoint: in.Endpoint, Name: in.Name, Limit: limit,
	})
	if err != nil {
		return nil, nil, err
	}
	return text(rep)
}
