package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/djw8605/osg-inventory/internal/model"
)

// ScanBackoff is the delay before retrying an endpoint after its 1st, 2nd and 3rd-or-later
// consecutive failed scan.
var ScanBackoff = []time.Duration{1 * time.Hour, 6 * time.Hour, 24 * time.Hour}

// PeekQueue returns up to limit endpoints due for scanning at now, in scan priority order:
// never scanned first, then those whose context changed, then the longest unscanned.
// Endpoints without an image are never queued.
func (d *DB) PeekQueue(ctx context.Context, now time.Time, limit int) ([]model.EndpointRow, error) {
	out, err := queryEndpoints(ctx, d.sql,
		`SELECT `+endpointColumns+` FROM endpoints
       WHERE removed_at IS NULL AND primary_image IS NOT NULL
         AND (next_scan_at IS NULL OR next_scan_at <= ?)
       ORDER BY (current_scan_id IS NOT NULL) ASC, needs_rescan DESC, last_scanned_at ASC NULLS FIRST, id ASC
       LIMIT ?`, model.FormatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("peek scan queue: %w", err)
	}
	return out, nil
}

// PickNextEndpoint returns the endpoint to scan next, or nil when none is due.
func (d *DB) PickNextEndpoint(ctx context.Context, now time.Time) (*model.EndpointRow, error) {
	q, err := d.PeekQueue(ctx, now, 1)
	if err != nil || len(q) == 0 {
		return nil, err
	}
	return &q[0], nil
}

// ScanSuccess is a finished, successful scan.
type ScanSuccess struct {
	Model string
	// ContextHash is the endpoint's context hash the scan saw.
	ContextHash string
	// Digests maps container name to image digest.
	Digests    map[string]string
	Output     model.ScanOutput
	StartedAt  time.Time
	FinishedAt time.Time
}

// SaveScanSuccess records a successful scan and its components, makes it the endpoint's current
// scan, clears its failure count and schedules the next scan rescanAfter later. If a sync changed
// the endpoint while the scan ran (its context hash differs from s.ContextHash), the endpoint
// stays queued for another scan. In the same transaction it records how the components differ
// from the previous current scan's (see scanEvents). It returns the scan id.
func (d *DB) SaveScanSuccess(ctx context.Context, endpointID int64, s ScanSuccess, rescanAfter time.Duration) (int64, error) {
	finished := s.FinishedAt.Truncate(time.Millisecond)
	nextScan := model.FormatTime(finished.Add(rescanAfter))
	digests := s.Digests
	if digests == nil {
		digests = map[string]string{}
	}
	digestsJSON, err := marshalString(digests)
	if err != nil {
		return 0, fmt.Errorf("save scan: digests: %w", err)
	}
	var scanID int64
	err = d.tx(ctx, func(q querier) error {
		var key string
		var prevScan sql.NullInt64
		if err := q.QueryRowContext(ctx, "SELECT key, current_scan_id FROM endpoints WHERE id=?", endpointID).Scan(&key, &prevScan); err != nil {
			return err
		}
		res, err := q.ExecContext(ctx,
			`INSERT INTO scans (endpoint_id, started_at, finished_at, status, model, context_hash, digests_json, summary)
         VALUES (?, ?, ?, 'ok', ?, ?, ?, ?)`,
			endpointID, model.FormatTime(s.StartedAt), model.FormatTime(finished), s.Model, s.ContextHash, digestsJSON, s.Output.Summary)
		if err != nil {
			return err
		}
		if scanID, err = res.LastInsertId(); err != nil {
			return err
		}
		for _, c := range s.Output.Components {
			var version any
			if c.Version != nil {
				version = *c.Version
			}
			unverified := 0
			if c.Unverified {
				unverified = 1
			}
			_, err := q.ExecContext(ctx,
				`INSERT INTO components (scan_id, endpoint_id, container, name, display_name, version, role, evidence, confidence, unverified)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				scanID, endpointID, c.Container, c.Name, c.DisplayName, version, string(c.Role), c.Evidence, string(c.Confidence), unverified)
			if err != nil {
				return err
			}
		}
		_, err = q.ExecContext(ctx,
			`UPDATE endpoints SET current_scan_id=@scanId, scan_failures=0, last_scanned_at=@finishedAt,
         needs_rescan = CASE WHEN context_hash = @hash THEN 0 ELSE 1 END,
         next_scan_at = CASE WHEN context_hash = @hash THEN @nextScan ELSE NULL END
       WHERE id=@id`,
			sql.Named("scanId", scanID), sql.Named("finishedAt", model.FormatTime(finished)), sql.Named("hash", s.ContextHash),
			sql.Named("nextScan", nextScan), sql.Named("id", endpointID))
		if err != nil {
			return err
		}
		return scanEvents(ctx, q, endpointID, key, prevScan, scanID, s.Output.Components, finished)
	})
	if err != nil {
		return 0, fmt.Errorf("save scan of endpoint %d: %w", endpointID, err)
	}
	return scanID, nil
}

// ScanFailure is a finished, failed scan.
type ScanFailure struct {
	// Model is the model the scan used, if it got that far.
	Model      string
	Error      string
	StartedAt  time.Time
	FinishedAt time.Time
}

// SaveScanFailure records a failed scan and backs the endpoint off per ScanBackoff. The
// endpoint's current scan, if any, stays.
func (d *DB) SaveScanFailure(ctx context.Context, endpointID int64, f ScanFailure) error {
	finished := f.FinishedAt.Truncate(time.Millisecond)
	err := d.tx(ctx, func(q querier) error {
		_, err := q.ExecContext(ctx,
			`INSERT INTO scans (endpoint_id, started_at, finished_at, status, error, model) VALUES (?, ?, ?, 'failed', ?, ?)`,
			endpointID, model.FormatTime(f.StartedAt), model.FormatTime(finished), f.Error, nullIfEmpty(f.Model))
		if err != nil {
			return err
		}
		var prev int
		if err := q.QueryRowContext(ctx, "SELECT scan_failures FROM endpoints WHERE id=?", endpointID).Scan(&prev); err != nil {
			return err
		}
		n := prev + 1
		delay := ScanBackoff[min(n, len(ScanBackoff))-1]
		_, err = q.ExecContext(ctx, "UPDATE endpoints SET scan_failures=?, next_scan_at=? WHERE id=?",
			n, model.FormatTime(finished.Add(delay)), endpointID)
		return err
	})
	if err != nil {
		return fmt.Errorf("save failed scan of endpoint %d: %w", endpointID, err)
	}
	return nil
}

// MarkNeedsRescan queues the endpoint for a scan now.
func (d *DB) MarkNeedsRescan(ctx context.Context, endpointID int64) error {
	if _, err := d.sql.ExecContext(ctx, "UPDATE endpoints SET needs_rescan=1, next_scan_at=NULL WHERE id=?", endpointID); err != nil {
		return fmt.Errorf("mark endpoint %d for rescan: %w", endpointID, err)
	}
	return nil
}

// CurrentDigests returns the image digests of the endpoint's current scan, or nil when it has
// no current scan (or the scan recorded none).
func (d *DB) CurrentDigests(ctx context.Context, endpointID int64) (map[string]string, error) {
	var js sql.NullString
	err := d.sql.QueryRowContext(ctx,
		`SELECT s.digests_json FROM endpoints e JOIN scans s ON s.id = e.current_scan_id WHERE e.id=?`, endpointID).Scan(&js)
	if errors.Is(err, sql.ErrNoRows) || js.String == "" {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("current digests of endpoint %d: %w", endpointID, err)
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(js.String), &out); err != nil {
		return nil, fmt.Errorf("current digests of endpoint %d: %w", endpointID, err)
	}
	return out, nil
}

// Image is a resolved image reference.
type Image struct {
	Digest     string
	ResolvedAt string
}

// GetImage returns the cached digest of an image reference, or nil.
func (d *DB) GetImage(ctx context.Context, ref string) (*Image, error) {
	var img Image
	err := d.sql.QueryRowContext(ctx, "SELECT digest, resolved_at FROM images WHERE ref=?", ref).Scan(&img.Digest, &img.ResolvedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get image %s: %w", ref, err)
	}
	return &img, nil
}

// PutImage caches the digest an image reference resolved to.
func (d *DB) PutImage(ctx context.Context, ref, digest string, now time.Time) error {
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO images (ref, digest, resolved_at) VALUES (?, ?, ?)
     ON CONFLICT(ref) DO UPDATE SET digest=excluded.digest, resolved_at=excluded.resolved_at`,
		ref, digest, model.FormatTime(now))
	if err != nil {
		return fmt.Errorf("put image %s: %w", ref, err)
	}
	return nil
}

// Sbom is a cached software catalogue of an image digest. ImageConfig is a JSON value and
// Packages a JSON array, stored as given.
type Sbom struct {
	GeneratedAt string
	SyftVersion string
	ImageConfig json.RawMessage
	Packages    json.RawMessage
}

// GetSbom returns the cached SBOM of a digest, or nil.
func (d *DB) GetSbom(ctx context.Context, digest string) (*Sbom, error) {
	var s Sbom
	var cfg, pkgs string
	err := d.sql.QueryRowContext(ctx,
		"SELECT generated_at, syft_version, image_config_json, packages_json FROM sboms WHERE digest=?", digest).
		Scan(&s.GeneratedAt, &s.SyftVersion, &cfg, &pkgs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get sbom %s: %w", digest, err)
	}
	s.ImageConfig = json.RawMessage(cfg)
	s.Packages = json.RawMessage(pkgs)
	return &s, nil
}

// PutSbom caches an SBOM (GeneratedAt is ignored: now is stored). The JSON is stored compacted.
func (d *DB) PutSbom(ctx context.Context, digest string, s Sbom, now time.Time) error {
	var cfg, pkgs bytes.Buffer
	if err := json.Compact(&cfg, s.ImageConfig); err != nil {
		return fmt.Errorf("put sbom %s: image config: %w", digest, err)
	}
	if err := json.Compact(&pkgs, s.Packages); err != nil {
		return fmt.Errorf("put sbom %s: packages: %w", digest, err)
	}
	_, err := d.sql.ExecContext(ctx,
		`INSERT INTO sboms (digest, generated_at, syft_version, image_config_json, packages_json) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(digest) DO UPDATE SET generated_at=excluded.generated_at, syft_version=excluded.syft_version,
       image_config_json=excluded.image_config_json, packages_json=excluded.packages_json`,
		digest, model.FormatTime(now), s.SyftVersion, cfg.String(), pkgs.String())
	if err != nil {
		return fmt.Errorf("put sbom %s: %w", digest, err)
	}
	return nil
}

// scanComponents returns the components a scan recorded, in the order it recorded them.
func scanComponents(ctx context.Context, q querier, scanID int64) ([]model.Component, error) {
	var out []model.Component
	err := scanAll(ctx, q, "SELECT container, name, display_name, version FROM components WHERE scan_id=? ORDER BY id",
		[]any{scanID}, func(s scanner) error {
			var c model.Component
			var version sql.NullString
			if err := s.Scan(&c.Container, &c.Name, &c.DisplayName, &version); err != nil {
				return err
			}
			c.Version = strPtr(version)
			out = append(out, c)
			return nil
		})
	return out, err
}

// scanEvents records the events of a successful scan. The first scan of an endpoint records one
// first_scan event listing what it found, not a component_added per component; later scans
// record component_added, component_removed and version_changed against the previous current
// scan. A scan that finds what the previous one did records nothing.
func scanEvents(ctx context.Context, q querier, endpointID int64, key string, prevScan sql.NullInt64, scanID int64,
	found []model.Component, at time.Time) error {
	base := Event{At: at, Source: model.EventSourceScan, EndpointKey: key, EndpointID: &endpointID, ScanID: &scanID}
	if !prevScan.Valid {
		e := base
		e.Kind = model.EventFirstScan
		e.Summary = fmt.Sprintf("first scan: %d components", len(found))
		e.Changes = []model.FieldChange{firstScanChange(found)}
		return AppendEvent(ctx, q, e)
	}
	before, err := scanComponents(ctx, q, prevScan.Int64)
	if err != nil {
		return err
	}
	for _, c := range componentEvents(before, found) {
		e := base
		e.Kind, e.Container, e.Component, e.Summary, e.Changes = c.kind, c.container, c.name, c.summary, c.changes
		if err := AppendEvent(ctx, q, e); err != nil {
			return err
		}
	}
	return nil
}
