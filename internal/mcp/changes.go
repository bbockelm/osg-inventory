package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Event limits of recent_changes.
const (
	DefaultChangesLimit = 50
	MaxChangesLimit     = 500
)

const timeBoundHelp = "An RFC 3339 time, a date (2026-12-01) or a duration back from now (24h, 7d)."

func addChangeTools(s *sdk.Server, t *tools) {
	minLimit, maxLimit := 1.0, float64(MaxChangesLimit)
	kinds := strings.Join([]string{
		model.EventAdded, model.EventRemoved, model.EventRevived, model.EventChanged, model.EventFirstScan,
		model.EventComponentAdded, model.EventComponentRemoved, model.EventVersionChanged, model.EventCheckChanged,
		model.EventEOLChanged,
	}, ", ")
	sdk.AddTool(s, &sdk.Tool{
		Name:  "recent_changes",
		Title: "Recent endpoint changes",
		Description: "What changed in the inventory and when, newest first. Syncs record endpoints added, removed, " +
			"revived and changed (field-level before/after: address, image, hosts, backend workloads; environment, " +
			"ConfigMap contents and custom resource specs are marked redacted, never shown), with the sync run and " +
			"commit. Scans record first_scan (the components found), component_added, component_removed and " +
			"version_changed per container and component, with the scan id. External endpoints (OSG services from " +
			"Topology and observations) get the same kinds with source external (commit = the Topology commit), and " +
			"scan events when the versions they advertise change. Live checks record check_changed (status and findings " +
			"before/after) and the end-of-life evaluation eol_changed (status per item); a first check or evaluation " +
			"records nothing. Filter by time, endpoint key (from search_inventory) and kind.",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"since":    str("Oldest event to include. " + timeBoundHelp),
				"until":    str("Events before this time only. " + timeBoundHelp),
				"endpoint": str("Exact endpoint key."),
				"kinds": {
					Type: "array", Items: &jsonschema.Schema{Type: "string"},
					Description: "Event kinds to include (" + kinds + "); all when empty.",
				},
				"limit": {
					Type: "integer", Minimum: &minLimit, Maximum: &maxLimit,
					Description: fmt.Sprintf("Events to return (default %d, max %d).", DefaultChangesLimit, MaxChangesLimit),
				},
			},
			PropertyOrder: []string{"since", "until", "endpoint", "kinds", "limit"},
		},
		Annotations: readOnly(),
	}, t.recentChanges)
}

type changesInput struct {
	Since    string   `json:"since,omitempty"`
	Until    string   `json:"until,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	Kinds    []string `json:"kinds,omitempty"`
	Limit    *int     `json:"limit,omitempty"`
}

type changesOutput struct {
	model.ChangesResult
	Note string `json:"note,omitzero"`
}

func (t *tools) recentChanges(ctx context.Context, _ *sdk.CallToolRequest, in changesInput) (*sdk.CallToolResult, any, error) {
	now := t.now()
	q := db.ChangeQuery{EndpointKey: strings.TrimSpace(in.Endpoint), Kinds: in.Kinds, Limit: DefaultChangesLimit}
	var err error
	if q.Since, err = config.ParseTimeBound(in.Since, now); err != nil {
		return nil, nil, errors.New("since: " + err.Error())
	}
	if q.Until, err = config.ParseTimeBound(in.Until, now); err != nil {
		return nil, nil, errors.New("until: " + err.Error())
	}
	if in.Limit != nil {
		q.Limit = *in.Limit
	}
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := d.ListChanges(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	out := changesOutput{ChangesResult: res}
	if res.Truncated {
		out.Note = fmt.Sprintf("Cut at %d events; narrow since/until or raise limit (max %d).", q.Limit, MaxChangesLimit)
	}
	return text(out)
}
