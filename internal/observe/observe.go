// Package observe records what external OSG services advertise about themselves: the
// HTCondor-CEs in the CE central collector, the OSPool's access points (schedd ads) and an
// aggregated census of its execute points (startd ads), and the Pelican/OSDF director's origins
// and caches. Each source is polled on the worker's observe interval; collectors are queried
// anonymously with explicit projections, the director over its public JSON API.
package observe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"

	"github.com/djw8605/osg-inventory/internal/config"
	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// queryTimeout bounds one collector query or director request.
const queryTimeout = 2 * time.Minute

// Source names, as stored in the database.
const (
	SourceCE      = config.ObserveSourceCE
	SourceOSPool  = config.ObserveSourceOSPool
	SourcePelican = config.ObserveSourcePelican
)

// Collector queries an HTCondor collector. Query asks address (a comma-separated list is one
// highly available collector) for the ads of adType, projected to projection, and calls each
// for every ad; an error from each ends the query and is returned.
type Collector interface {
	Query(ctx context.Context, address, adType string, projection []string, each func(*classad.ClassAd) error) error
}

// Deps are the runner's collaborators.
type Deps struct {
	// Collector defaults to anonymous queries with golang-htcondor.
	Collector Collector
	// HTTP is used for the Pelican directors.
	HTTP *http.Client
	Now  func() time.Time
	Log  *slog.Logger
}

// Runner polls the configured sources.
type Runner struct {
	cfg  config.ObserveConfig
	deps Deps
}

// New returns a Runner for cfg.
func New(cfg *config.ObserveConfig, deps Deps) *Runner {
	if deps.Collector == nil {
		deps.Collector = NewHTCondorCollector()
	}
	if deps.HTTP == nil {
		deps.HTTP = &http.Client{}
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
	return &Runner{cfg: *cfg, deps: deps}
}

// result is what polling one source found. errs holds the failed parts; when every part failed
// the poll failed.
type result struct {
	target       string
	observations []model.ServiceObservation
	census       []model.CensusGroup
	parts        int
	errs         []error
}

func (r *result) fail(err error) { r.errs = append(r.errs, err) }

func (r *result) status() string {
	switch {
	case len(r.errs) == 0:
		return db.ObserveOK
	case len(r.errs) < r.parts:
		return db.ObservePartial
	default:
		return db.ObserveFailed
	}
}

// Once polls every enabled source and records each poll. A source that cannot be reached is
// recorded as a failed (or partial) poll and logged; only database errors are returned.
func (r *Runner) Once(ctx context.Context, d *db.DB) error {
	type source struct {
		name string
		poll func(ctx context.Context) *result
	}
	var sources []source
	if r.cfg.CECollector != "" {
		sources = append(sources, source{SourceCE, r.pollCE})
	}
	if r.cfg.OSPoolCollector != "" {
		sources = append(sources, source{SourceOSPool, r.pollOSPool})
	}
	if len(r.cfg.PelicanDirectors) > 0 {
		sources = append(sources, source{SourcePelican, r.pollPelican})
	}
	var dbErrs []error
	for _, s := range sources {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		started := r.deps.Now()
		res := s.poll(ctx)
		if ctx.Err() != nil {
			return ctx.Err() // shutting down: not a failed poll
		}
		rec := db.ObservePollRecord{
			Source: s.name, Target: res.target, StartedAt: started, FinishedAt: r.deps.Now(),
			Status: res.status(), Observations: res.observations, Census: res.census,
		}
		if len(res.errs) > 0 {
			rec.Error = errors.Join(res.errs...).Error()
		}
		if err := d.RecordObservePoll(ctx, rec, r.cfg.Retention); err != nil {
			dbErrs = append(dbErrs, err)
			continue
		}
		fields := []any{"source", s.name, "status", rec.Status, "observed", len(rec.Observations), "censusGroups", len(rec.Census),
			"seconds", int(rec.FinishedAt.Sub(started).Round(time.Second).Seconds())}
		if rec.Error != "" {
			r.deps.Log.Warn("observe.poll", append(fields, "error", rec.Error)...)
		} else {
			r.deps.Log.Info("observe.poll", fields...)
		}
	}
	return errors.Join(dbErrs...)
}

// query runs one collector query with the query timeout.
func (r *Runner) query(ctx context.Context, address, adType string, projection []string, each func(*classad.ClassAd) error) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if err := r.deps.Collector.Query(ctx, address, adType, projection, each); err != nil {
		return fmt.Errorf("query %s ads from %s: %w", strings.ToLower(adType), address, err)
	}
	return nil
}
