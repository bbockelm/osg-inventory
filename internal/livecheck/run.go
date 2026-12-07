package livecheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// Defaults of Deps.
const (
	DefaultConcurrency = 4
	DefaultHostPause   = 250 * time.Millisecond
)

// Deps configure Run.
type Deps struct {
	Prober *Prober
	// Concurrency is how many hosts are probed at once; DefaultConcurrency when 0. A host's
	// targets are always probed one after another.
	Concurrency int
	// HostPause is the wait between two probes of the same host; DefaultHostPause when 0,
	// none when negative.
	HostPause time.Duration
	// External includes external endpoints; without it only GitOps endpoints are probed and
	// stored checks of external endpoints are pruned.
	External bool
	Now      func() time.Time
	Log      *slog.Logger
}

func (deps *Deps) defaults() {
	if deps.Prober == nil {
		deps.Prober = &Prober{}
	}
	if deps.Concurrency <= 0 {
		deps.Concurrency = DefaultConcurrency
	}
	if deps.HostPause == 0 {
		deps.HostPause = DefaultHostPause
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
}

// probeKey is one distinct probe; endpoints sharing a host and port share it.
type probeKey struct {
	Host  string
	Port  int
	Probe string
}

// Run checks every listed endpoint once, stores the results, removes the results of targets
// that no longer exist, and records the run in worker state. A cancelled run stores what it
// finished and removes nothing.
func Run(ctx context.Context, d *db.DB, deps Deps) (model.LiveCheckRun, error) {
	deps.defaults()
	run := model.LiveCheckRun{StartedAt: model.FormatTime(deps.Now())}
	eps, err := d.ListedEndpoints(ctx)
	if err != nil {
		return run, err
	}
	run.Endpoints = len(eps)
	subjects := map[probeKey][]string{}
	byHost := map[string][]probeKey{}
	var keep []db.LiveCheckKey
	for i := range eps {
		if eps[i].Origin == model.OriginExternal && !deps.External {
			run.Excluded++
			continue
		}
		ts := TargetsFor(&eps[i].EndpointRecord)
		if len(ts) == 0 {
			run.NoAddress++
			continue
		}
		for _, t := range ts {
			k := probeKey(t)
			if _, ok := subjects[k]; !ok {
				byHost[t.Host] = append(byHost[t.Host], k)
			}
			subjects[k] = append(subjects[k], eps[i].Key)
			keep = append(keep, db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: eps[i].Key, Host: t.Host, Port: t.Port})
		}
	}
	run.Targets = len(subjects)
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)

	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr == nil {
			firstErr = err
		}
	}
	queue := make(chan string)
	for range min(deps.Concurrency, len(hosts)) {
		wg.Go(func() {
			for h := range queue {
				for i, k := range byHost[h] {
					if i > 0 && deps.HostPause > 0 && !sleep(ctx, deps.HostPause) {
						break
					}
					if ctx.Err() != nil {
						break
					}
					n, err := checkAndStore(ctx, d, &deps, k, subjects[k])
					if err != nil {
						fail(err)
						continue
					}
					mu.Lock()
					run.Changed += n
					mu.Unlock()
				}
			}
		})
	}
	for _, h := range hosts {
		select {
		case queue <- h:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(queue)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return run, err
	}
	if firstErr != nil {
		return run, firstErr
	}
	if _, err := d.PruneLiveChecks(ctx, db.LiveCheckSourceEndpoint, keep); err != nil {
		return run, err
	}
	run.FinishedAt = model.FormatTime(deps.Now())
	b, err := model.MarshalJSON(run)
	if err != nil {
		return run, err
	}
	return run, d.SetState(ctx, db.StateLiveCheckLastRun, string(b))
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// checkAndStore probes k and stores the result for each subject; it returns how many stored
// results changed.
func checkAndStore(ctx context.Context, d *db.DB, deps *Deps, k probeKey, subjects []string) (int, error) {
	t := Target(k)
	r := deps.Prober.Check(ctx, t)
	if ctx.Err() != nil {
		return 0, nil // a cancelled probe's result says nothing about the target
	}
	b, err := model.MarshalJSON(r)
	if err != nil {
		return 0, fmt.Errorf("live check %s: %w", t, err)
	}
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	deps.Log.Debug("livecheck.result", "target", t.String(), "status", r.Status)
	changed := 0
	now := deps.Now()
	for _, s := range subjects {
		c, err := d.SaveLiveCheck(ctx, db.LiveCheckRecord{
			LiveCheckKey: db.LiveCheckKey{Source: db.LiveCheckSourceEndpoint, Subject: s, Host: t.Host, Port: t.Port},
			Probe:        t.Probe, Status: r.Status, ResultJSON: string(b), Hash: hash,
			Compare: func(prev string) *db.LiveCheckChange { return CompareResults(prev, &r, now) },
		}, now)
		if err != nil {
			return changed, err
		}
		if c {
			changed++
		}
	}
	return changed, nil
}

// Step is the worker's live check step: it runs when the last run finished at least interval
// ago (so a restarting worker does not probe again early) and otherwise returns the time left.
func Step(d *db.DB, interval time.Duration, deps Deps) func(ctx context.Context) (time.Duration, error) {
	deps.defaults()
	return func(ctx context.Context) (time.Duration, error) {
		last, err := d.GetState(ctx, db.StateLiveCheckLastRun)
		if err != nil {
			return 0, err
		}
		if last != nil {
			var prev model.LiveCheckRun
			if json.Unmarshal([]byte(*last), &prev) == nil {
				if fin, err := model.ParseTime(prev.FinishedAt); err == nil {
					if wait := fin.Add(interval).Sub(deps.Now()); wait > 0 {
						return wait, nil
					}
				}
			}
		}
		started := time.Now()
		run, err := Run(ctx, d, deps)
		if err != nil {
			return 0, err
		}
		deps.Log.Info("livecheck.done", "endpoints", run.Endpoints, "targets", run.Targets, "noAddress", run.NoAddress,
			"excluded", run.Excluded, "changed", run.Changed, "seconds", int(time.Since(started).Round(time.Second).Seconds()))
		return 0, nil
	}
}
