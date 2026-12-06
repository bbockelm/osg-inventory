package eol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/djw8605/osg-inventory/internal/db"
	"github.com/djw8605/osg-inventory/internal/model"
)

// rulesVersion changes when the evaluation rules change, so stored evaluations are recomputed.
const rulesVersion = "2"

// RetryAfter is how long the worker waits after a failed catalogue refresh.
const RetryAfter = time.Hour

// StepInterval is how often the worker's end-of-life loop runs: it refreshes the catalogue
// when due and recomputes the evaluations when their inputs changed.
const StepInterval = 10 * time.Minute

// Deps is what Step needs.
type Deps struct {
	// API is the endoflife.date API base URL.
	API string
	// RefreshEvery is the catalogue's refresh interval.
	RefreshEvery time.Duration
	HTTP         *http.Client
	Now          func() time.Time
	Log          *slog.Logger
}

// LoadCatalog reads the cached catalogue.
func LoadCatalog(ctx context.Context, d *db.DB) (*Catalog, error) {
	products, err := d.EOLCatalog(ctx)
	if err != nil {
		return nil, err
	}
	return NewCatalog(products), nil
}

// refreshDue reports whether the catalogue should be fetched at now.
func refreshDue(ctx context.Context, d *db.DB, every time.Duration, now time.Time) (bool, error) {
	next, err := d.GetState(ctx, db.StateEOLNextFetch)
	if err != nil {
		return false, err
	}
	if next != nil {
		if t, err := model.ParseTime(*next); err == nil && now.Before(t) {
			return false, nil
		}
	}
	fetched, err := d.GetState(ctx, db.StateEOLFetchedAt)
	if err != nil {
		return false, err
	}
	if fetched == nil {
		return true, nil
	}
	t, err := model.ParseTime(*fetched)
	return err != nil || now.Sub(t) >= every, nil
}

// Refresh fetches the catalogue and stores it when it is due. A failed fetch keeps the cached
// catalogue, is recorded for /api/eol and retried after RetryAfter; it is returned only when
// recording it fails.
func Refresh(ctx context.Context, d *db.DB, deps Deps) (bool, error) {
	now := deps.Now()
	due, err := refreshDue(ctx, d, deps.RefreshEvery, now)
	if err != nil || !due {
		return false, err
	}
	cat, ferr := Fetch(ctx, deps.HTTP, deps.API)
	if ferr == nil {
		ferr = d.ReplaceEOLCatalog(ctx, cat.Products, db.EOLCatalogMeta{Source: deps.API, GeneratedAt: cat.GeneratedAt, FetchedAt: now})
	}
	if ferr != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		deps.Log.Warn("eol.refresh_failed", "api", deps.API, "error", ferr.Error())
		if err := d.SetState(ctx, db.StateEOLLastError, model.FormatTime(now)+" "+ferr.Error()); err != nil {
			return false, err
		}
		return false, d.SetState(ctx, db.StateEOLNextFetch, model.FormatTime(now.Add(RetryAfter)))
	}
	deps.Log.Info("eol.refreshed", "api", deps.API, "products", len(cat.Products), "generatedAt", cat.GeneratedAt)
	return true, d.DeleteState(ctx, db.StateEOLNextFetch)
}

func inputsExtra(now time.Time) string {
	sum := sha256.Sum256(productsJSON)
	return rulesVersion + " " + hex.EncodeToString(sum[:8]) + " " + now.UTC().Format(dateLayout)
}

// Recompute evaluates every scanned endpoint and every observed external endpoint and replaces
// the stored evaluations, unless nothing they depend on (catalogue, current scans, SBOMs, OS
// facts, the OS external hosts report, rules, the day) changed since the last run. It reports
// whether it recomputed.
func Recompute(ctx context.Context, d *db.DB, now time.Time) (bool, error) {
	inputs, err := d.EOLInputsFingerprint(ctx, inputsExtra(now))
	if err != nil {
		return false, err
	}
	last, err := d.GetState(ctx, db.StateEOLInputs)
	if err != nil {
		return false, err
	}
	if last != nil && *last == inputs {
		return false, nil
	}
	cat, err := LoadCatalog(ctx, d)
	if err != nil {
		return false, err
	}
	views, err := d.ListEndpointViews(ctx)
	if err != nil {
		return false, err
	}
	images := map[string]*Image{}
	var evals []model.EOLEvaluation
	for i := range views {
		ep := &views[i]
		if ep.Origin == model.OriginExternal {
			evals = append(evals, cat.EvaluateExternal(ep, now)...)
			continue
		}
		if !ep.Scanned {
			continue
		}
		for _, digest := range ep.Digests {
			if _, ok := images[digest]; ok || digest == "" {
				continue
			}
			img, err := loadImage(ctx, d, digest)
			if err != nil {
				return false, err
			}
			images[digest] = img
		}
		evals = append(evals, cat.Evaluate(ep, images, now)...)
	}
	if err := d.ReplaceEOLEvaluations(ctx, evals, inputs, now); err != nil {
		return false, err
	}
	return true, nil
}

func loadImage(ctx context.Context, d *db.DB, digest string) (*Image, error) {
	img := &Image{Digest: digest}
	sb, err := d.GetSbom(ctx, digest)
	if err != nil {
		return nil, err
	}
	if sb == nil {
		return img, nil
	}
	img.HaveSbom = true
	if err := json.Unmarshal(sb.Packages, &img.Packages); err != nil {
		return nil, fmt.Errorf("packages of %s: %w", digest, err)
	}
	if img.Facts, err = d.GetOSFacts(ctx, digest); err != nil {
		return nil, err
	}
	return img, nil
}

// Step is one run of the worker's end-of-life loop: refresh the catalogue when due, then
// recompute the evaluations when their inputs changed.
func Step(ctx context.Context, d *db.DB, deps Deps) error {
	if _, err := Refresh(ctx, d, deps); err != nil {
		return err
	}
	changed, err := Recompute(ctx, d, deps.Now())
	if err != nil {
		return err
	}
	if changed {
		deps.Log.Info("eol.evaluated")
	}
	return nil
}
