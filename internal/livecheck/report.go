package livecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// DefaultExpiringDays is the window of the cert_expiring finding when none is given.
const DefaultExpiringDays = 30

// Findings lists every finding Report can derive, in the order it reports them.
var Findings = []string{
	model.FindingDNSError, model.FindingNotPublic, model.FindingUnreachable, model.FindingTLSError, model.FindingHTTPError,
	model.FindingCertExpired, model.FindingCertExpiring, model.FindingCertUntrusted, model.FindingCertNameWrong,
	model.FindingLegacyTLS, model.FindingOldTLS, model.FindingVersionHeader, model.FindingNoHSTS, model.FindingPlainHTTP,
	model.FindingRedirectToHTTP,
}

// versionRe matches a version number in a header value ("nginx/1.25.3", "PHP/8.1", "Apache/2").
var versionRe = regexp.MustCompile(`/v?\d|\d+\.\d+`)

// FindingsOf derives the findings of a result as of now. A certificate expiring within days of
// now is cert_expiring; one past its notAfter is cert_expired.
func FindingsOf(r *model.LiveCheckResult, now time.Time, days int) []string {
	out := []string{}
	switch r.Status {
	case model.CheckDNSError:
		return append(out, model.FindingDNSError)
	case model.CheckNotPublic:
		return append(out, model.FindingNotPublic)
	case model.CheckUnreachable:
		return append(out, model.FindingUnreachable)
	case model.CheckTLSError:
		out = append(out, model.FindingTLSError)
	case model.CheckHTTPError:
		out = append(out, model.FindingHTTPError)
	}
	if r.TLS != nil && r.TLS.Version != "" {
		out = append(out, tlsFindings(r.TLS, now, days)...)
	}
	if r.HTTP != nil && r.HTTP.Status > 0 {
		out = append(out, httpFindings(r.Probe, r.HTTP)...)
	}
	return out
}

// Filter selects checks for Report. Empty fields select everything.
type Filter struct {
	// Finding keeps checks with this finding; "any" keeps checks with at least one.
	Finding string
	// Status keeps checks with this status (model.Check*).
	Status string
	// Endpoint keeps checks whose subject, host or address contains it (case-insensitive).
	Endpoint string
	// Days is the cert_expiring window; DefaultExpiringDays when 0.
	Days int
}

// ValidFinding reports whether f is a finding name, "any" or "".
func ValidFinding(f string) bool {
	return f == "" || f == "any" || slices.Contains(Findings, f)
}

// ValidStatus reports whether s is a check status or "".
func ValidStatus(s string) bool {
	switch s {
	case "", model.CheckOK, model.CheckDNSError, model.CheckNotPublic, model.CheckUnreachable, model.CheckTLSError, model.CheckHTTPError:
		return true
	}
	return false
}

// Report reads the stored live checks, derives their findings as of now and applies f.
func Report(ctx context.Context, d *db.DB, f Filter, now time.Time) (model.LiveCheckReport, error) {
	days := f.Days
	if days <= 0 {
		days = DefaultExpiringDays
	}
	out := model.LiveCheckReport{ExpiringDays: days, Counts: map[string]int{}, Checks: []model.LiveCheck{}}
	for _, k := range Findings {
		out.Counts[k] = 0
	}
	last, err := d.GetState(ctx, db.StateLiveCheckLastRun)
	if err != nil {
		return out, err
	}
	if last != nil {
		var run model.LiveCheckRun
		if err := json.Unmarshal([]byte(*last), &run); err == nil {
			out.LastRun = &run
		}
	}
	rows, err := d.ListLiveChecks(ctx)
	if err != nil {
		return out, err
	}
	needle := strings.ToLower(strings.TrimSpace(f.Endpoint))
	for i := range rows {
		row := &rows[i]
		c := model.LiveCheck{Source: row.Source, Subject: row.Subject, CheckedAt: row.CheckedAt, ChangedAt: row.ChangedAt}
		if err := json.Unmarshal([]byte(row.ResultJSON), &c.Result); err != nil {
			return out, fmt.Errorf("live check %s %s:%d: %w", row.Subject, row.Host, row.Port, err)
		}
		if row.Endpoint != nil {
			c.Address, c.Cluster, c.Namespace, c.Type = row.Endpoint.Address, row.Endpoint.Cluster, row.Endpoint.Namespace, row.Endpoint.Type
		}
		c.Findings = FindingsOf(&c.Result, now, days)
		out.Total++
		for _, k := range c.Findings {
			out.Counts[k]++
		}
		if !keep(&c, f, needle) {
			continue
		}
		out.Checks = append(out.Checks, c)
	}
	out.Matched = len(out.Checks)
	return out, nil
}

func keep(c *model.LiveCheck, f Filter, needle string) bool {
	switch {
	case f.Finding == "any" && len(c.Findings) == 0:
		return false
	case f.Finding != "" && f.Finding != "any" && !slices.Contains(c.Findings, f.Finding):
		return false
	case f.Status != "" && c.Result.Status != f.Status:
		return false
	}
	if needle == "" {
		return true
	}
	for _, s := range []string{c.Subject, c.Result.Host, c.Address} {
		if strings.Contains(strings.ToLower(s), needle) {
			return true
		}
	}
	return false
}

func tlsFindings(t *model.LiveTLS, now time.Time, days int) []string {
	var out []string
	if na, err := model.ParseTime(t.NotAfter); err == nil {
		switch {
		case !now.Before(na):
			out = append(out, model.FindingCertExpired)
		case now.Add(time.Duration(days) * 24 * time.Hour).After(na):
			out = append(out, model.FindingCertExpiring)
		}
	}
	if !t.ChainValid {
		out = append(out, model.FindingCertUntrusted)
	}
	if !t.HostnameMatch {
		out = append(out, model.FindingCertNameWrong)
	}
	if (t.TLS10 != nil && *t.TLS10) || (t.TLS11 != nil && *t.TLS11) {
		out = append(out, model.FindingLegacyTLS)
	}
	if t.Version == "TLS 1.0" || t.Version == "TLS 1.1" || strings.HasPrefix(t.Version, "SSL") {
		out = append(out, model.FindingOldTLS)
	}
	return out
}

func httpFindings(probe string, h *model.LiveHTTP) []string {
	var out []string
	for _, v := range h.Headers {
		if versionRe.MatchString(v) {
			out = append(out, model.FindingVersionHeader)
			break
		}
	}
	if probe == model.ProbeHTTPS && h.HSTS == "" {
		out = append(out, model.FindingNoHSTS)
	}
	toHTTPS := h.Status >= 300 && h.Status <= 399 && strings.HasPrefix(strings.ToLower(h.Location), "https://")
	if probe == model.ProbeHTTP && !toHTTPS {
		out = append(out, model.FindingPlainHTTP)
	}
	if probe == model.ProbeHTTPS && strings.HasPrefix(strings.ToLower(h.Location), "http://") {
		out = append(out, model.FindingRedirectToHTTP)
	}
	return out
}
