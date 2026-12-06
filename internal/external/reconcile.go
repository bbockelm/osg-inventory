package external

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// rulesVersion changes when Build's rules change, so an unchanged input is reconciled again.
const rulesVersion = "1"

// DefaultInterval is how often the worker checks whether the Topology commit or the observations
// changed since the last reconcile.
const DefaultInterval = 5 * time.Minute

// Options configure Reconcile.
type Options struct {
	// Force reconciles even when the inputs are unchanged.
	Force bool
	// WaitForTopology skips the reconcile until a Topology commit is stored (the worker sets it
	// when it ingests Topology), so that a first run does not list every observed service as
	// unregistered.
	WaitForTopology bool
	Now             func() time.Time
}

// Reconcile lists the external endpoints the stored Topology and observations give, through
// the same writes as the GitOps sync (scoped to the external origin, attributed to the Topology
// commit): new, changed and revived endpoints are upserted, external endpoints no longer derived
// are marked removed. An endpoint whose advertised software differs from its current scan gets
// a new observe scan, whose component events record the change. It does nothing (and returns
// nil) when the inputs are what the last run read, or when there is neither a Topology commit
// nor an observation yet (no Topology commit, with WaitForTopology).
func Reconcile(ctx context.Context, d *db.DB, o Options) (*model.ExternalRun, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	inputs, err := d.ExternalInputsFingerprint(ctx, rulesVersion)
	if err != nil {
		return nil, err
	}
	if !o.Force {
		last, err := d.GetState(ctx, db.StateExternalInputs)
		if err != nil {
			return nil, err
		}
		if last != nil && *last == inputs {
			return nil, nil
		}
	}
	commit, err := d.TopologyCommit(ctx)
	if err != nil {
		return nil, err
	}
	var services []model.TopologyService
	if commit != "" {
		if services, err = d.RegisteredServices(ctx); err != nil {
			return nil, err
		}
	}
	obs, err := d.GetObservations(ctx, model.ObservationsParams{IncludeStale: true})
	if err != nil {
		return nil, err
	}
	if commit == "" && (o.WaitForTopology || len(obs.Observations) == 0) {
		return nil, nil
	}
	now := o.Now()
	built := Build(services, obs.Observations, commit, now)
	run := &model.ExternalRun{At: model.FormatTime(now), TopologyCommit: commit, Endpoints: len(built)}
	records := make([]model.EndpointRecord, len(built))
	keys := make([]string, len(built))
	for i := range built {
		records[i], keys[i] = built[i].Record, built[i].Record.Key
		switch {
		case built[i].Registered && built[i].Observed:
			run.Registered++
			run.Observed++
		case built[i].Registered:
			run.Registered++
		default:
			run.Unregistered++
		}
	}
	cause := db.ExternalCause(commit)
	up, err := d.UpsertEndpointsFor(ctx, cause, records, now)
	if err != nil {
		return nil, err
	}
	run.Added, run.Changed = up.Added, up.Changed
	if run.Removed, err = d.MarkRemovedFor(ctx, cause, keys, nil, now); err != nil {
		return nil, err
	}
	if run.VersionScans, err = writeVersionScans(ctx, d, built, now); err != nil {
		return nil, err
	}
	b, err := model.MarshalJSON(run)
	if err != nil {
		return nil, err
	}
	if err := d.SetState(ctx, db.StateExternalLastRun, string(b)); err != nil {
		return nil, err
	}
	if err := d.SetState(ctx, db.StateExternalInputs, inputs); err != nil {
		return nil, err
	}
	return run, nil
}

// componentKey is what an observe scan compares: container, name and version.
type componentKey struct{ container, name, version string }

func componentKeys(cs []model.Component) []componentKey {
	out := make([]componentKey, 0, len(cs))
	for _, c := range cs {
		v := ""
		if c.Version != nil {
			v = *c.Version
		}
		out = append(out, componentKey{c.Container, c.Name, v})
	}
	slices.SortFunc(out, func(a, b componentKey) int {
		return cmp.Or(cmp.Compare(a.container, b.container), cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version))
	})
	return out
}

// writeVersionScans saves an observe scan for each listed external endpoint whose advertised
// software differs from its current scan (or that has software and no scan yet), and returns
// how many it saved.
func writeVersionScans(ctx context.Context, d *db.DB, built []Endpoint, now time.Time) (int, error) {
	views, err := d.ListEndpointViews(ctx)
	if err != nil {
		return 0, err
	}
	byKey := map[string]*model.EndpointView{}
	for i := range views {
		if views[i].Origin == model.OriginExternal {
			byKey[views[i].Key] = &views[i]
		}
	}
	n := 0
	for i := range built {
		b := &built[i]
		v := byKey[b.Record.Key]
		if v == nil {
			continue
		}
		if v.CurrentScanID == nil && len(b.Components) == 0 {
			continue
		}
		if v.CurrentScanID != nil && slices.Equal(componentKeys(v.Components), componentKeys(b.Components)) {
			continue
		}
		comps := b.Components
		if comps == nil {
			comps = []model.Component{}
		}
		summary := b.Summary
		if summary == "" {
			summary = "Advertises no software versions."
		}
		_, err := d.SaveScanSuccess(ctx, v.ID, db.ScanSuccess{
			Model: ScanModel, ContextHash: v.ContextHash, Digests: map[string]string{},
			Output: model.ScanOutput{Summary: summary, Components: comps}, StartedAt: now, FinishedAt: now,
		}, 0)
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RemoveAll marks every listed external endpoint removed (when the reconcile is turned off) and
// forgets the last run. It returns how many it removed.
func RemoveAll(ctx context.Context, d *db.DB, now time.Time) (int, error) {
	n, err := d.MarkRemovedFor(ctx, db.ExternalCause(""), nil, nil, now)
	if err != nil {
		return 0, err
	}
	for _, k := range []string{db.StateExternalInputs, db.StateExternalLastRun} {
		if err := d.DeleteState(ctx, k); err != nil {
			return n, err
		}
	}
	return n, nil
}
