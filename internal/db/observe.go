package db

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// Observe poll statuses.
const (
	ObserveOK      = "ok"
	ObservePartial = "partial"
	ObserveFailed  = "failed"
)

// ObservePollRecord is one poll of an observation source and what it saw.
type ObservePollRecord struct {
	Source string
	// Target names what was polled (collector addresses, director URLs).
	Target     string
	StartedAt  time.Time
	FinishedAt time.Time
	// Status is ObserveOK, ObservePartial or ObserveFailed.
	Status string
	// Error is empty when there is none.
	Error string
	// Observations are stored under Source with last_seen = StartedAt; their own Source and
	// timestamps are ignored.
	Observations []model.ServiceObservation
	// Census is the execute-point census of the poll; nil when the poll took none.
	Census []model.CensusGroup
}

// RecordObservePoll stores a poll in one transaction: the poll row, an upsert of every
// observation (changed_at moves only when OS, arch or software differ) and the census rows.
// Then it drops polls (with their census) and observations older than retention, keeping each
// source's latest usable poll.
func (d *DB) RecordObservePoll(ctx context.Context, r ObservePollRecord, retention time.Duration) error {
	err := d.tx(ctx, func(q querier) error {
		res, err := q.ExecContext(ctx,
			"INSERT INTO observe_polls (source, target, started_at, finished_at, status, error, observed) VALUES (?, ?, ?, ?, ?, ?, ?)",
			r.Source, r.Target, model.FormatTime(r.StartedAt), model.FormatTime(r.FinishedAt), r.Status, nullIfEmpty(r.Error), len(r.Observations))
		if err != nil {
			return err
		}
		pollID, err := res.LastInsertId()
		if err != nil {
			return err
		}
		seen := model.FormatTime(r.StartedAt)
		for i := range r.Observations {
			if err := upsertObservation(ctx, q, r.Source, &r.Observations[i], seen); err != nil {
				return err
			}
		}
		for _, g := range r.Census {
			_, err := q.ExecContext(ctx, `INSERT INTO startd_census
                (poll_id, site, resource, os, condor_version, kernel, arch, startds, slots, cpus)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				pollID, g.Site, g.Resource, g.OS, g.CondorVersion, g.Kernel, g.Arch, g.Startds, g.Slots, g.Cpus)
			if err != nil {
				return err
			}
		}
		return pruneObservations(ctx, q, r.FinishedAt.Add(-retention))
	})
	if err != nil {
		return fmt.Errorf("record %s observations: %w", r.Source, err)
	}
	return nil
}

func upsertObservation(ctx context.Context, q querier, source string, o *model.ServiceObservation, seen string) error {
	sw := o.Software
	if sw == nil {
		sw = []model.AdvertisedSoftware{}
	}
	attrs := o.Attrs
	if attrs == nil {
		attrs = map[string]string{}
	}
	swJSON, err := marshalString(sw)
	if err != nil {
		return err
	}
	attrsJSON, err := marshalString(attrs)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `INSERT INTO service_observations
          (source, fqdn, port, service, name, os, arch, software_json, attrs_json, first_seen, last_seen, changed_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (source, fqdn, port, service, name) DO UPDATE SET
          changed_at = CASE WHEN service_observations.os IS NOT excluded.os
                              OR service_observations.arch IS NOT excluded.arch
                              OR service_observations.software_json IS NOT excluded.software_json
                            THEN excluded.changed_at ELSE service_observations.changed_at END,
          os = excluded.os, arch = excluded.arch, software_json = excluded.software_json,
          attrs_json = excluded.attrs_json, last_seen = excluded.last_seen`,
		source, o.FQDN, o.Port, o.Service, o.Name, ptrOrNil(o.OS), ptrOrNil(o.Arch), swJSON, attrsJSON, seen, seen, seen)
	return err
}

func ptrOrNil(s *string) any {
	if s == nil || *s == "" {
		return nil
	}
	return *s
}

func pruneObservations(ctx context.Context, q querier, cutoff time.Time) error {
	c := model.FormatTime(cutoff)
	_, err := q.ExecContext(ctx, `DELETE FROM observe_polls WHERE finished_at < ? AND id NOT IN
          (SELECT max(id) FROM observe_polls WHERE status != 'failed' GROUP BY source)
          AND id NOT IN (SELECT max(id) FROM observe_polls GROUP BY source)`, c)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, "DELETE FROM service_observations WHERE last_seen < ?", c)
	return err
}

func scanPoll(sc interface{ Scan(...any) error }) (model.ObservePoll, error) {
	var p model.ObservePoll
	var e sql.NullString
	if err := sc.Scan(&p.Source, &p.Target, &p.StartedAt, &p.FinishedAt, &p.Status, &e, &p.Observed); err != nil {
		return p, err
	}
	if e.Valid {
		p.Error = &e.String
	}
	return p, nil
}

const pollColumns = "source, target, started_at, finished_at, status, error, observed"

// observeSources returns each source's latest poll and latest usable (ok or partial) poll.
func observeSources(ctx context.Context, q querier) ([]model.ObserveSourceStatus, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+pollColumns+" FROM observe_polls WHERE id IN (SELECT max(id) FROM observe_polls GROUP BY source) ORDER BY source")
	if err != nil {
		return nil, err
	}
	var out []model.ObserveSourceStatus
	for rows.Next() {
		p, err := scanPoll(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, model.ObserveSourceStatus{Source: p.Source, Latest: p})
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Latest.Status != ObserveFailed {
			p := out[i].Latest
			out[i].LastOK = &p
			continue
		}
		p, err := scanPoll(q.QueryRowContext(ctx,
			"SELECT "+pollColumns+" FROM observe_polls WHERE source=? AND status != 'failed' ORDER BY id DESC LIMIT 1", out[i].Source))
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return nil, err
		default:
			out[i].LastOK = &p
		}
	}
	return out, nil
}

func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return err
}

func listObservations(ctx context.Context, q querier, lastOK map[string]string) ([]model.ServiceObservation, error) {
	rows, err := q.QueryContext(ctx, `SELECT source, fqdn, port, service, name, os, arch, software_json, attrs_json,
          first_seen, last_seen, changed_at FROM service_observations ORDER BY source, service, fqdn, port, name`)
	if err != nil {
		return nil, err
	}
	out := []model.ServiceObservation{}
	for rows.Next() {
		var o model.ServiceObservation
		var osName, arch sql.NullString
		var sw, attrs string
		if err := rows.Scan(&o.Source, &o.FQDN, &o.Port, &o.Service, &o.Name, &osName, &arch, &sw, &attrs,
			&o.FirstSeen, &o.LastSeen, &o.ChangedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if osName.Valid {
			o.OS = &osName.String
		}
		if arch.Valid {
			o.Arch = &arch.String
		}
		if err := json.Unmarshal([]byte(sw), &o.Software); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("software of %s %s: %w", o.Source, o.FQDN, err)
		}
		if err := json.Unmarshal([]byte(attrs), &o.Attrs); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("attributes of %s %s: %w", o.Source, o.FQDN, err)
		}
		if ok, has := lastOK[o.Source]; has {
			o.Current = o.LastSeen >= ok
		}
		out = append(out, o)
	}
	return out, closeRows(rows)
}

func matchesObservation(o *model.ServiceObservation, p *model.ObservationsParams) bool {
	if !p.IncludeStale && !o.Current {
		return false
	}
	if p.Source != "" && !strings.EqualFold(o.Source, p.Source) {
		return false
	}
	if p.Service != "" && !strings.EqualFold(o.Service, p.Service) {
		return false
	}
	if p.Software != "" && !slices.ContainsFunc(o.Software, func(s model.AdvertisedSoftware) bool { return strings.EqualFold(s.Name, p.Software) }) {
		return false
	}
	if p.Q == "" {
		return true
	}
	q := strings.ToLower(p.Q)
	if strings.Contains(strings.ToLower(o.FQDN), q) || strings.Contains(strings.ToLower(o.Name), q) {
		return true
	}
	for _, v := range o.Attrs {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

// latestCensus returns the census of the latest poll that took one, or nil.
func latestCensus(ctx context.Context, q querier) (*model.CensusView, error) {
	var pollID int64
	var v model.CensusView
	err := q.QueryRowContext(ctx, `SELECT p.id, p.started_at, p.target FROM observe_polls p
          WHERE p.id = (SELECT max(poll_id) FROM startd_census)`).Scan(&pollID, &v.PolledAt, &v.Target)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT site, resource, os, condor_version, kernel, arch, startds, slots, cpus
          FROM startd_census WHERE poll_id=? ORDER BY startds DESC, site, resource, os, condor_version, kernel, arch`, pollID)
	if err != nil {
		return nil, err
	}
	v.Groups = []model.CensusGroup{}
	for rows.Next() {
		var g model.CensusGroup
		if err := rows.Scan(&g.Site, &g.Resource, &g.OS, &g.CondorVersion, &g.Kernel, &g.Arch, &g.Startds, &g.Slots, &g.Cpus); err != nil {
			_ = rows.Close()
			return nil, err
		}
		v.Groups = append(v.Groups, g)
	}
	if err := closeRows(rows); err != nil {
		return nil, err
	}
	RollUpCensus(&v)
	return &v, nil
}

// RollUpCensus fills the totals and per-dimension counts of v from its groups.
func RollUpCensus(v *model.CensusView) {
	v.Totals = model.CensusCount{Value: "all"}
	by := func(key func(g *model.CensusGroup) string) []model.CensusCount {
		idx := map[string]int{}
		out := []model.CensusCount{}
		for i := range v.Groups {
			g := &v.Groups[i]
			k := key(g)
			j, ok := idx[k]
			if !ok {
				j = len(out)
				idx[k] = j
				out = append(out, model.CensusCount{Value: k})
			}
			out[j].Startds += g.Startds
			out[j].Slots += g.Slots
			out[j].Cpus += g.Cpus
		}
		slices.SortFunc(out, func(a, b model.CensusCount) int {
			return cmp.Or(cmp.Compare(b.Startds, a.Startds), cmp.Compare(a.Value, b.Value))
		})
		return out
	}
	for _, g := range v.Groups {
		v.Totals.Startds += g.Startds
		v.Totals.Slots += g.Slots
		v.Totals.Cpus += g.Cpus
	}
	v.ByOS = by(func(g *model.CensusGroup) string { return g.OS })
	v.ByCondorVersion = by(func(g *model.CensusGroup) string { return g.CondorVersion })
	v.ByKernel = by(func(g *model.CensusGroup) string { return g.Kernel })
	v.BySite = by(func(g *model.CensusGroup) string { return g.Site })
}

// GetObservations returns the sources' poll status, the observations matching p and the
// latest execute-point census.
func (d *DB) GetObservations(ctx context.Context, p model.ObservationsParams) (model.ObservationsResult, error) {
	res := model.ObservationsResult{Sources: []model.ObserveSourceStatus{}, Observations: []model.ServiceObservation{}}
	var err error
	if res.Sources, err = observeSources(ctx, d.sql); err != nil {
		return res, fmt.Errorf("observation sources: %w", err)
	}
	if res.Sources == nil {
		res.Sources = []model.ObserveSourceStatus{}
	}
	lastOK := map[string]string{}
	for _, s := range res.Sources {
		if s.LastOK != nil {
			lastOK[s.Source] = s.LastOK.StartedAt
		}
	}
	all, err := listObservations(ctx, d.sql, lastOK)
	if err != nil {
		return res, fmt.Errorf("observations: %w", err)
	}
	for i := range all {
		if matchesObservation(&all[i], &p) {
			res.Observations = append(res.Observations, all[i])
		}
	}
	if res.Census, err = latestCensus(ctx, d.sql); err != nil {
		return res, fmt.Errorf("census: %w", err)
	}
	return res, nil
}
