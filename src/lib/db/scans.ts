import type { EndpointRow, ScanOutput } from "../types";
import type { DB } from "./db";
import { rowToEndpoint } from "./endpoints";

const HOUR = 3_600_000;
const BACKOFF_MS = [1 * HOUR, 6 * HOUR, 24 * HOUR];

/** Up to `limit` endpoints due for scanning, in scan priority order. */
export function peekQueue(db: DB, now: string, limit: number): EndpointRow[] {
  return db
    .prepare(
      `SELECT * FROM endpoints
       WHERE removed_at IS NULL AND primary_image IS NOT NULL
         AND (next_scan_at IS NULL OR next_scan_at <= ?)
       ORDER BY (current_scan_id IS NOT NULL) ASC, needs_rescan DESC, last_scanned_at ASC NULLS FIRST, id ASC
       LIMIT ?`,
    )
    .all(now, limit)
    .map(rowToEndpoint);
}

export function pickNextEndpoint(db: DB, now: string): EndpointRow | undefined {
  return peekQueue(db, now, 1)[0];
}

export function saveScanSuccess(
  db: DB,
  endpointId: number,
  s: {
    model: string;
    contextHash: string;
    digests: Record<string, string>;
    output: ScanOutput;
    startedAt: string;
    finishedAt: string;
  },
  rescanAfterMs: number,
): number {
  const nextScan = new Date(Date.parse(s.finishedAt) + rescanAfterMs).toISOString();
  return db.transaction(() => {
    const r = db
      .prepare(
        `INSERT INTO scans (endpoint_id, started_at, finished_at, status, model, context_hash, digests_json, summary)
         VALUES (?, ?, ?, 'ok', ?, ?, ?, ?)`,
      )
      .run(endpointId, s.startedAt, s.finishedAt, s.model, s.contextHash, JSON.stringify(s.digests), s.output.summary);
    const scanId = Number(r.lastInsertRowid);
    const ins = db.prepare(
      `INSERT INTO components (scan_id, endpoint_id, container, name, display_name, version, role, evidence, confidence, unverified)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const c of s.output.components) {
      ins.run(
        scanId,
        endpointId,
        c.container,
        c.name,
        c.displayName,
        c.version,
        c.role,
        c.evidence,
        c.confidence,
        c.unverified ? 1 : 0,
      );
    }
    // If a sync changed the endpoint while this scan ran, keep it queued for another scan.
    db.prepare(
      `UPDATE endpoints SET current_scan_id=@scanId, scan_failures=0, last_scanned_at=@finishedAt,
         needs_rescan = CASE WHEN context_hash = @hash THEN 0 ELSE 1 END,
         next_scan_at = CASE WHEN context_hash = @hash THEN @nextScan ELSE NULL END
       WHERE id=@id`,
    ).run({ scanId, finishedAt: s.finishedAt, hash: s.contextHash, nextScan, id: endpointId });
    return scanId;
  })();
}

export function saveScanFailure(
  db: DB,
  endpointId: number,
  f: { model?: string; error: string; startedAt: string; finishedAt: string },
): void {
  db.transaction(() => {
    db.prepare(
      `INSERT INTO scans (endpoint_id, started_at, finished_at, status, error, model) VALUES (?, ?, ?, 'failed', ?, ?)`,
    ).run(endpointId, f.startedAt, f.finishedAt, f.error, f.model ?? null);
    const { scan_failures: prev } = db.prepare("SELECT scan_failures FROM endpoints WHERE id=?").get(endpointId) as {
      scan_failures: number;
    };
    const n = prev + 1;
    const delay = BACKOFF_MS[Math.min(n, BACKOFF_MS.length) - 1];
    const next = new Date(Date.parse(f.finishedAt) + delay).toISOString();
    db.prepare("UPDATE endpoints SET scan_failures=?, next_scan_at=? WHERE id=?").run(n, next, endpointId);
  })();
}

export function markNeedsRescan(db: DB, endpointId: number): void {
  db.prepare("UPDATE endpoints SET needs_rescan=1, next_scan_at=NULL WHERE id=?").run(endpointId);
}

export function currentDigests(db: DB, endpointId: number): Record<string, string> | undefined {
  const row = db
    .prepare(
      `SELECT s.digests_json FROM endpoints e JOIN scans s ON s.id = e.current_scan_id WHERE e.id=?`,
    )
    .get(endpointId) as { digests_json: string | null } | undefined;
  return row?.digests_json ? JSON.parse(row.digests_json) : undefined;
}

export function getImage(db: DB, ref: string): { digest: string; resolvedAt: string } | undefined {
  const row = db.prepare("SELECT digest, resolved_at FROM images WHERE ref=?").get(ref) as
    | { digest: string; resolved_at: string }
    | undefined;
  return row ? { digest: row.digest, resolvedAt: row.resolved_at } : undefined;
}

export function putImage(db: DB, ref: string, digest: string, now: string): void {
  db.prepare(
    `INSERT INTO images (ref, digest, resolved_at) VALUES (?, ?, ?)
     ON CONFLICT(ref) DO UPDATE SET digest=excluded.digest, resolved_at=excluded.resolved_at`,
  ).run(ref, digest, now);
}

export function getSbom(
  db: DB,
  digest: string,
): { generatedAt: string; syftVersion: string; imageConfig: unknown; packages: unknown[] } | undefined {
  const row = db
    .prepare("SELECT generated_at, syft_version, image_config_json, packages_json FROM sboms WHERE digest=?")
    .get(digest) as
    | { generated_at: string; syft_version: string; image_config_json: string; packages_json: string }
    | undefined;
  if (!row) return undefined;
  return {
    generatedAt: row.generated_at,
    syftVersion: row.syft_version,
    imageConfig: JSON.parse(row.image_config_json),
    packages: JSON.parse(row.packages_json),
  };
}

export function putSbom(
  db: DB,
  digest: string,
  s: { syftVersion: string; imageConfig: unknown; packages: unknown[] },
  now: string,
): void {
  db.prepare(
    `INSERT INTO sboms (digest, generated_at, syft_version, image_config_json, packages_json) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(digest) DO UPDATE SET generated_at=excluded.generated_at, syft_version=excluded.syft_version,
       image_config_json=excluded.image_config_json, packages_json=excluded.packages_json`,
  ).run(digest, now, s.syftVersion, JSON.stringify(s.imageConfig), JSON.stringify(s.packages));
}
