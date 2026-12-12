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

// DefaultChecksLimit is how many checks exposure_checks lists by default.
const DefaultChecksLimit = 50

type checksInput struct {
	Finding  string `json:"finding,omitempty"`
	Status   string `json:"status,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Days     *int   `json:"days,omitempty"`
	Detail   bool   `json:"detail,omitempty"`
	Limit    *int   `json:"limit,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

// checksOutput is model.LiveCheckReport with a page of its checks, compact (compactCheck)
// unless detail is asked for (model.LiveCheck).
type checksOutput struct {
	LastRun      *model.LiveCheckRun `json:"lastRun"`
	ExpiringDays int                 `json:"expiringDays"`
	Counts       map[string]int      `json:"counts"`
	Total        int                 `json:"total"`
	Matched      int                 `json:"matched"`
	Checks       any                 `json:"checks"`
	paging
}

// compactCheck is a check as exposure_checks lists it by default: what identifies it, its
// findings and, of its result, only what those findings rest on.
type compactCheck struct {
	Source    string             `json:"source"`
	Subject   string             `json:"subject"`
	Address   string             `json:"address,omitzero"`
	Cluster   string             `json:"cluster,omitzero"`
	Namespace string             `json:"namespace,omitzero"`
	Type      model.EndpointType `json:"type,omitzero"`
	CheckedAt string             `json:"checkedAt"`
	ChangedAt string             `json:"changedAt"`
	Findings  []string           `json:"findings"`
	Result    compactResult      `json:"result"`
}

// compactResult is the part of a model.LiveCheckResult its findings rest on, under the same
// names.
type compactResult struct {
	Host   string       `json:"host"`
	Port   int          `json:"port"`
	Probe  string       `json:"probe"`
	Status string       `json:"status"`
	IP     string       `json:"ip,omitzero"`
	Error  string       `json:"error,omitzero"`
	DNS    *compactDNS  `json:"dns,omitempty"`
	TLS    *compactTLS  `json:"tls,omitempty"`
	HTTP   *compactHTTP `json:"http,omitempty"`
}

type compactDNS struct {
	CNAME string   `json:"cname,omitzero"`
	A     []string `json:"a,omitempty"`
	AAAA  []string `json:"aaaa,omitempty"`
	Error string   `json:"error,omitzero"`
}

type compactTLS struct {
	Version    string   `json:"version,omitzero"`
	Error      string   `json:"error,omitzero"`
	Subject    string   `json:"subject,omitzero"`
	SANs       []string `json:"sans,omitempty"`
	Issuer     string   `json:"issuer,omitzero"`
	NotAfter   string   `json:"notAfter,omitzero"`
	ChainError string   `json:"chainError,omitzero"`
	TLS10      *bool    `json:"tls10,omitempty"`
	TLS11      *bool    `json:"tls11,omitempty"`
}

type compactHTTP struct {
	URL      string            `json:"url,omitzero"`
	Status   int               `json:"status,omitzero"`
	Error    string            `json:"error,omitzero"`
	Location string            `json:"location,omitzero"`
	Headers  map[string]string `json:"headers,omitempty"`
}

// evidence keeps of r what each finding (livecheck.FindingsOf) is derived from.
func evidence(r *model.LiveCheckResult, findings []string) compactResult {
	out := compactResult{Host: r.Host, Port: r.Port, Probe: r.Probe, Status: r.Status}
	dns := func() *compactDNS {
		if out.DNS == nil {
			out.DNS = &compactDNS{}
		}
		return out.DNS
	}
	tls := func() *compactTLS {
		if out.TLS == nil {
			out.TLS = &compactTLS{}
		}
		return out.TLS
	}
	http := func() *compactHTTP {
		if out.HTTP == nil {
			out.HTTP = &compactHTTP{URL: r.HTTP.URL}
		}
		return out.HTTP
	}
	for _, f := range findings {
		switch f {
		case model.FindingDNSError:
			dns().Error = r.DNS.Error
		case model.FindingNotPublic:
			d := dns()
			d.CNAME, d.A, d.AAAA = r.DNS.CNAME, r.DNS.A, r.DNS.AAAA
		case model.FindingUnreachable:
			out.IP, out.Error = r.IP, r.Error
		}
		if r.TLS != nil {
			t := r.TLS
			switch f {
			case model.FindingTLSError:
				tls().Error = t.Error
			case model.FindingCertExpired, model.FindingCertExpiring:
				c := tls()
				c.Subject, c.Issuer, c.NotAfter = t.Subject, t.Issuer, t.NotAfter
			case model.FindingCertUntrusted:
				c := tls()
				c.Subject, c.Issuer, c.ChainError = t.Subject, t.Issuer, t.ChainError
			case model.FindingCertNameWrong:
				c := tls()
				c.Subject, c.SANs = t.Subject, t.SANs
			case model.FindingLegacyTLS:
				c := tls()
				c.Version, c.TLS10, c.TLS11 = t.Version, t.TLS10, t.TLS11
			case model.FindingOldTLS:
				tls().Version = t.Version
			}
		}
		if r.HTTP != nil {
			h := r.HTTP
			switch f {
			case model.FindingHTTPError:
				http().Error = h.Error
			case model.FindingVersionHeader:
				http().Headers = h.Headers
			case model.FindingPlainHTTP, model.FindingRedirectToHTTP:
				c := http()
				c.Status, c.Location = h.Status, h.Location
			}
		}
	}
	return out
}

func compactOf(c *model.LiveCheck) compactCheck {
	return compactCheck{
		Source: c.Source, Subject: c.Subject, Address: c.Address, Cluster: c.Cluster, Namespace: c.Namespace, Type: c.Type,
		CheckedAt: c.CheckedAt, ChangedAt: c.ChangedAt, Findings: c.Findings, Result: evidence(&c.Result, c.Findings),
	}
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
	one, maxDays := 1.0, 3650.0
	sdk.AddTool(s, &sdk.Tool{
		Name:  "exposure_checks",
		Title: "Live checks of exposed endpoints",
		Description: "Latest live network checks of the inventory's endpoints, external ones included (when the worker runs " +
			"them; external services get TLS and HTTP on Pelican HTTPS ports and a TCP connect elsewhere): DNS, TCP " +
			"connect, TLS (negotiated version, certificate subject/SANs/issuer/notAfter, chain trust, host name match, " +
			"whether TLS 1.0/1.1 are still accepted) and HTTP GET / (status, redirect target, Server/X-Powered-By " +
			"headers, HSTS). Each check lists findings: " + strings.Join(livecheck.Findings, ", ") + ". " +
			"Each check's result holds host, port, probe and status plus only what its findings rest on (e.g. the " +
			"certificate's subject, issuer and notAfter for cert_expired, the headers for version_header); detail: true " +
			"returns the full results. counts covers all checks; filter with finding (or any), status and endpoint. " +
			"lastRun is null when live checks are off or have not run." + pagingHelp,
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
				"detail": boolSchema("Return each check's full result (DNS, TLS and HTTP), not only the evidence of its findings (default false)."),
				"limit":  limitSchema("Checks to return", DefaultChecksLimit),
				"offset": offsetSchema(),
			},
			PropertyOrder: []string{"finding", "status", "endpoint", "days", "detail", "limit", "offset"},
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
	p := t.pager(in.Offset, in.Limit, DefaultChecksLimit, "checks", "finding, status or endpoint", list{"checks", rep.Matched})
	var compact []compactCheck
	if !in.Detail {
		compact = make([]compactCheck, len(rep.Checks))
		for i := range rep.Checks {
			compact[i] = compactOf(&rep.Checks[i])
		}
	}
	return p.fit(func(k int) any {
		out := checksOutput{
			LastRun: rep.LastRun, ExpiringDays: rep.ExpiringDays, Counts: rep.Counts, Total: rep.Total, Matched: rep.Matched,
			paging: p.info(k),
		}
		if in.Detail {
			out.Checks = pageOf(p, rep.Checks, k)
		} else {
			out.Checks = pageOf(p, compact, k)
		}
		return out
	})
}
