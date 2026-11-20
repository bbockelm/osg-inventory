import type { DB } from "@/lib/db/db";
import { markRemoved, noteStale, upsertEndpoints } from "@/lib/db/endpoints";
import {
  finishSyncRun,
  lastSuccessfulSync,
  recordRenderErrors,
  recordRoots,
  setState,
  startSyncRun,
} from "@/lib/db/syncRuns";
import type { EndpointRecord, InventoryConfig, K8sObject } from "@/lib/types";
import { resolveBackend } from "./extract/backends";
import { extractExposures } from "./extract/exposures";
import { stableHash } from "./extract/hash";
import { extractHostEndpoints } from "./extract/hostEndpoints";
import { renderAll, type RenderDeps, type RenderResult } from "./render/roots";

export interface SyncDeps {
  syncRepo(): Promise<{ commit: string; repoPath: string }>;
  loadConfig(): { config: InventoryConfig; hash: string };
  makeRenderDeps(repoPath: string): RenderDeps;
  now(): Date;
  /** Re-render an unchanged commit after this long when some roots failed (transient chart/registry errors). */
  renderRetryMs?: number;
}

export interface SyncResult {
  skipped: boolean;
  commit: string;
  endpoints: number;
  errors: number;
  removed: number;
}

export function buildEndpointRecords(r: RenderResult): EndpointRecord[] {
  const scopes = new Map<string, K8sObject[]>();
  for (const l of r.objects) {
    const k = `${l.cluster}|${l.namespace}`;
    const arr = scopes.get(k) ?? [];
    arr.push(l.obj);
    scopes.set(k, arr);
  }
  const out: EndpointRecord[] = [];
  const seen = new Set<string>();
  const push = (rec: EndpointRecord) => {
    if (seen.has(rec.key)) return;
    seen.add(rec.key);
    out.push(rec);
  };

  for (const ex of extractExposures(r.objects)) {
    const scope = scopes.get(`${ex.cluster}|${ex.namespace}`) ?? [];
    const { backend, related } = resolveBackend(ex.serviceRefs, scope);
    const notes = [...(r.rootNotes[ex.sourcePath] ?? [])];
    if (backend.unresolved) notes.push(`unresolved backend: ${backend.unresolved}`);
    const primary = backend.workloads[0]?.containers.find((c) => c.primary);
    const rec: EndpointRecord = {
      key: ex.key,
      cluster: ex.cluster,
      namespace: ex.namespace,
      sourceKind: ex.sourceKind,
      sourceName: ex.sourceName,
      sourcePath: ex.sourcePath,
      type: ex.type,
      address: ex.address,
      detail: ex.detail,
      backend,
      notes,
      contextHash: stableHash([ex.source, ...related]),
      rootChain: ex.rootChain,
    };
    if (!backend.unresolved && primary?.image) rec.primaryImage = primary.image;
    push(rec);
  }

  for (const h of extractHostEndpoints(r.objects)) {
    push({ ...h, notes: [...(r.rootNotes[h.sourcePath] ?? [])] });
  }
  return out;
}

export async function runSync(db: DB, deps: SyncDeps): Promise<SyncResult> {
  const { commit, repoPath } = await deps.syncRepo();
  const { config, hash } = deps.loadConfig();
  setState(db, "repo_url", config.repo.url);
  const last = lastSuccessfulSync(db);
  const retryMs = deps.renderRetryMs ?? 3_600_000;
  const unchanged = last && last.commitSha === commit && last.configHash === hash;
  const retryDue = last && last.rootsFailed > 0 && deps.now().getTime() - Date.parse(last.finishedAt) >= retryMs;
  if (unchanged && !retryDue) {
    return { skipped: true, commit, endpoints: 0, errors: 0, removed: 0 };
  }

  const now = deps.now().toISOString();
  const runId = startSyncRun(db, commit, hash, now);
  try {
    const rendered = await renderAll(repoPath, config, deps.makeRenderDeps(repoPath));
    const records = buildEndpointRecords(rendered);
    const seenKeys = records.map((r) => r.key);
    const failedPaths = rendered.roots.filter((r) => r.status === "failed").map((r) => r.path);

    upsertEndpoints(db, records, now);
    const removed = markRemoved(db, seenKeys, failedPaths, now);
    noteStale(db, seenKeys, failedPaths, `stale: root failed to render at ${commit.slice(0, 12)}`);
    recordRoots(db, runId, rendered.roots);
    recordRenderErrors(db, runId, rendered.errors);
    finishSyncRun(
      db,
      runId,
      { status: "ok", rootsOk: rendered.roots.length - failedPaths.length, rootsFailed: failedPaths.length },
      deps.now().toISOString(),
    );
    return { skipped: false, commit, endpoints: records.length, errors: rendered.errors.length, removed };
  } catch (e) {
    finishSyncRun(
      db,
      runId,
      { status: "failed", rootsOk: 0, rootsFailed: 0, error: e instanceof Error ? e.message : String(e) },
      deps.now().toISOString(),
    );
    throw e;
  }
}
