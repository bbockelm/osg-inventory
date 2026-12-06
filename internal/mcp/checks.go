package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/djw8605/osg-inventory/internal/livecheck"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Row limits of exposure_checks.
const (
	DefaultChecksLimit = 100
	MaxChecksLimit     = 1000
)

type checksInput struct {
	Finding  string `json:"finding,omitempty"`
	Status   string `json:"status,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Days     *int   `json:"days,omitempty"`
	Limit    *int   `json:"limit,omitempty"`
}

type checksOutput struct {
	model.LiveCheckReport
	Truncated bool   `json:"truncated,omitzero"`
	Note      string `json:"note,omitzero"`
}

var checkStatuses = []string{model.CheckOK, model.CheckDNSError, model.CheckNotPublic, model.CheckUnreachable, model.CheckTLSError, model.CheckHTTPError}

func addExposureChecks(s *sdk.Server, t *tools) {
	findings := []any{"any"}
	for _, f := range livecheck.Findings {
		findings = append(findings, f)
	}
	statuses := []any{}
	for _, st := range checkStatuses {
		statuses = append(statuses, st)
	}
	one, maxDays, maxLimit := 1.0, 3650.0, float64(MaxChecksLimit)
	sdk.AddTool(s, &sdk.Tool{
		Name:  "exposure_checks",
		Title: "Live checks of exposed endpoints",
		Description: "Latest live network checks of the inventory's endpoints, external ones included (when the worker runs " +
			"them; external services get TLS and HTTP on Pelican HTTPS ports and a TCP connect elsewhere): DNS, TCP " +
			"connect, TLS (negotiated version, certificate subject/SANs/issuer/notAfter, chain trust, host name match, " +
			"whether TLS 1.0/1.1 are still accepted) and HTTP GET / (status, redirect target, Server/X-Powered-By " +
			"headers, HSTS). Each check lists findings: " + strings.Join(livecheck.Findings, ", ") + ". " +
			"counts covers all checks; filter with finding (or any), status and endpoint. lastRun is null when " +
			"live checks are off or have not run.",
		InputSchema: &jsonschema.Schema{
			Type: "object",
			Properties: map[string]*jsonschema.Schema{
				"finding":  {Type: "string", Enum: findings, Description: "Keep checks with this finding; any keeps checks with at least one."},
				"status":   {Type: "string", Enum: statuses, Description: "Keep checks with this status."},
				"endpoint": str("Substring of the endpoint key, host or address."),
				"days": {
					Type: "integer", Minimum: &one, Maximum: &maxDays,
					Description: fmt.Sprintf("cert_expiring window in days (default %d).", livecheck.DefaultExpiringDays),
				},
				"limit": {
					Type: "integer", Minimum: &one, Maximum: &maxLimit,
					Description: fmt.Sprintf("Checks to return (default %d, max %d).", DefaultChecksLimit, MaxChecksLimit),
				},
			},
			PropertyOrder: []string{"finding", "status", "endpoint", "days", "limit"},
		},
		Annotations: readOnly(),
	}, t.exposureChecks)
}

func (t *tools) exposureChecks(ctx context.Context, _ *sdk.CallToolRequest, in checksInput) (*sdk.CallToolResult, any, error) {
	if !livecheck.ValidFinding(in.Finding) {
		return nil, nil, errors.New("Unknown finding. Use one of: any, " + strings.Join(livecheck.Findings, ", ") + ".")
	}
	if !livecheck.ValidStatus(in.Status) {
		return nil, nil, errors.New("Unknown status. Use one of: " + strings.Join(checkStatuses, ", ") + ".")
	}
	d, err := t.db(ctx)
	if err != nil {
		return nil, nil, err
	}
	f := livecheck.Filter{Finding: in.Finding, Status: in.Status, Endpoint: in.Endpoint}
	if in.Days != nil {
		f.Days = *in.Days
	}
	rep, err := livecheck.Report(ctx, d, f, t.now())
	if err != nil {
		return nil, nil, err
	}
	n := DefaultChecksLimit
	if in.Limit != nil {
		n = *in.Limit
	}
	out := checksOutput{LiveCheckReport: rep}
	if len(rep.Checks) > n {
		out.Checks = rep.Checks[:n]
		out.Truncated = true
		out.Note = fmt.Sprintf("Cut at %d of %d matching checks; narrow the filter or raise limit (max %d).", n, rep.Matched, MaxChecksLimit)
	}
	return text(out)
}
