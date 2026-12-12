package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// DefaultChangesLimit is how many events recent_changes lists by default.
const DefaultChangesLimit = 50

const timeBoundHelp = "An RFC 3339 time, a date (2026-12-01) or a duration back from now (24h, 7d)."

func addChangeTools(s *sdk.Server, t *tools) {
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
			"records nothing. Filter by time, endpoint key (from search_inventory) and kind." + pagingHelp +
			" The result's until is the bound its pages share: pass it with nextOffset, so that events recorded " +
			"meanwhile do not shift the pages.",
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
				"limit":  limitSchema("Events to return", DefaultChangesLimit),
				"offset": offsetSchema(),
			},
			PropertyOrder: []string{"since", "until", "endpoint", "kinds", "limit", "offset"},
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
	Offset   int      `json:"offset,omitempty"`
}

type changesOutput struct {
	Changes []model.ChangeEvent `json:"changes"`
	// Total is how many events match; Until the exclusive upper bound the pages share.
	Total int    `json:"total"`
	Until string `json:"until,omitzero"`
	paging
}

func (t *tools) recentChanges(ctx context.Context, _ *sdk.CallToolRequest, in changesInput) (*sdk.CallToolResult, any, error) {
	now := t.now()
	q := db.ChangeQuery{EndpointKey: strings.TrimSpace(in.Endpoint), Kinds: in.Kinds, Offset: in.Offset}
	var err error
	if q.Since, err = config.ParseTimeBound(in.Since, now); err != nil {
		return nil, nil, errors.New("since: " + err.Error())
	}
	if q.Until, err = config.ParseTimeBound(in.Until, now); err != nil {
		return nil, nil, errors.New("until: " + err.Error())
	}
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	total, err := d.CountChanges(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	p := t.pager(in.Offset, in.Limit, DefaultChangesLimit, "events", "since, until, endpoint or kinds", list{"changes", total})
	q.Limit = max(p.maxK(), 1)
	res, err := d.ListChanges(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	until := ""
	switch {
	case !q.Until.IsZero():
		until = model.FormatTime(q.Until)
	case in.Offset == 0:
		// Newer events would shift the offsets: later pages keep to what this one saw.
		newest := now
		if len(res.Changes) > 0 {
			if at, err := model.ParseTime(res.Changes[0].At); err == nil && at.After(newest) {
				newest = at
			}
		}
		until = model.FormatTime(newest.Add(time.Millisecond))
	}
	if until != "" {
		p.next = func(next int) string { return fmt.Sprintf("offset=%d and until=%q", next, until) }
	}
	return p.fit(func(k int) any {
		return changesOutput{Changes: res.Changes[:min(k, len(res.Changes))], Total: total, Until: until, paging: p.info(k)}
	})
}
