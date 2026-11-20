/* eslint-disable @typescript-eslint/no-explicit-any */
import { filterEndpoints, parseQuery } from "../search";
import type { Component, EndpointRow, RootOrigin } from "../types";
import type { DB } from "./db";
import { rowToEndpoint } from "./endpoints";
import { getState } from "./syncRuns";

export interface EndpointView extends EndpointRow {
  summary: string | null;
  scannedAt: string | null;
  model: string | null;
  digests: Record<string, string>;
  components: Component[];
  rootOrigin?: RootOrigin;
  rootParent?: string;
}

export interface InventoryParams {
  q?: string;
  cluster?: string;
  namespace?: string;
  type?: string;
}

export interface InventoryHeader {
  commitSha?: string;
  syncedAt?: string;
  total: number;
  scanned: number;
  queued: number;
  renderErrors: number;
  repoUrl?: string;
}

export interface InventoryResult {
  header: InventoryHeader;
  rows: EndpointView[];
  versionUnknown: EndpointView[];
  facets: { clusters: string[]; namespaces: string[]; types: string[] };
}

function rowToComponent(r: any): Component {
  return {
    container: r.container,
    name: r.name,
    displayName: r.display_name,
    version: r.version ?? null,
    role: r.role,
    evidence: r.evidence,
    confidence: r.confidence,
    unverified: Boolean(r.unverified),
  };
}

function latestRunId(db: DB): number | undefined {
  const r = db.prepare("SELECT id FROM sync_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1").get() as
    | { id: number }
    | undefined;
  return r?.id;
}

function header(db: DB, now: string): InventoryHeader {
  const h: InventoryHeader = { total: 0, scanned: 0, queued: 0, renderErrors: 0 };
  const ok = db
    .prepare("SELECT commit_sha, finished_at FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1")
    .get() as { commit_sha: string; finished_at: string } | undefined;
  if (ok) {
    h.commitSha = ok.commit_sha;
    h.syncedAt = ok.finished_at;
  }
  const counts = db
    .prepare(
      `SELECT count(*) AS total,
              sum(current_scan_id IS NOT NULL) AS scanned,
              sum(primary_image IS NOT NULL AND (next_scan_at IS NULL OR next_scan_at <= ?)) AS queued
       FROM endpoints WHERE removed_at IS NULL`,
    )
    .get(now) as { total: number; scanned: number | null; queued: number | null };
  h.total = counts.total;
  h.scanned = counts.scanned ?? 0;
  h.queued = counts.queued ?? 0;
  const run = latestRunId(db);
  if (run !== undefined) {
    h.renderErrors = (db.prepare("SELECT count(*) c FROM render_errors WHERE sync_run_id=?").get(run) as { c: number }).c;
  }
  const repoUrl = getState(db, "repo_url");
  if (repoUrl) h.repoUrl = repoUrl;
  return h;
}

export function listEndpointViews(db: DB): EndpointView[] {
  const rows = db
    .prepare(
      `SELECT e.*, s.summary AS scan_summary, s.finished_at AS scan_finished_at, s.model AS scan_model, s.digests_json AS scan_digests
       FROM endpoints e LEFT JOIN scans s ON s.id = e.current_scan_id
       WHERE e.removed_at IS NULL`,
    )
    .all() as any[];
  const comps = db
    .prepare(
      `SELECT c.* FROM components c JOIN endpoints e ON e.current_scan_id = c.scan_id
       WHERE e.removed_at IS NULL ORDER BY c.id`,
    )
    .all() as any[];
  const byEndpoint = new Map<number, Component[]>();
  for (const c of comps) {
    const arr = byEndpoint.get(c.endpoint_id) ?? [];
    arr.push(rowToComponent(c));
    byEndpoint.set(c.endpoint_id, arr);
  }
  const run = latestRunId(db);
  const roots = new Map<string, { origin: RootOrigin; parent: string | null }>();
  if (run !== undefined) {
    for (const r of db.prepare("SELECT path, origin, parent FROM roots WHERE sync_run_id=?").all(run) as any[]) {
      if (!roots.has(r.path)) roots.set(r.path, { origin: r.origin, parent: r.parent });
    }
  }
  const views = rows.map((r) => {
    const v: EndpointView = {
      ...rowToEndpoint(r),
      summary: r.scan_summary ?? null,
      scannedAt: r.scan_finished_at ?? null,
      model: r.scan_model ?? null,
      digests: r.scan_digests ? JSON.parse(r.scan_digests) : {},
      components: byEndpoint.get(r.id) ?? [],
    };
    const root = roots.get(v.sourcePath);
    if (root) {
      v.rootOrigin = root.origin;
      if (root.parent) v.rootParent = root.parent;
    }
    return v;
  });
  views.sort(
    (a, b) =>
      a.cluster.localeCompare(b.cluster) || a.namespace.localeCompare(b.namespace) || a.address.localeCompare(b.address),
  );
  return views;
}

function uniqSorted(xs: string[]): string[] {
  return [...new Set(xs)].sort();
}

export function getInventory(db: DB, p: InventoryParams, now: string = new Date().toISOString()): InventoryResult {
  const all = listEndpointViews(db);
  const facets = {
    clusters: uniqSorted(all.map((r) => r.cluster)),
    namespaces: uniqSorted(all.map((r) => r.namespace)),
    types: uniqSorted(all.map((r) => r.type)),
  };
  const filtered = all.filter(
    (r) =>
      (!p.cluster || r.cluster === p.cluster) &&
      (!p.namespace || r.namespace === p.namespace) &&
      (!p.type || r.type === p.type),
  );
  const { matches, versionUnknown } = filterEndpoints(filtered, parseQuery(p.q ?? ""));
  return { header: header(db, now), rows: matches, versionUnknown, facets };
}
