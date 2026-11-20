import type { RenderError, RootSummary } from "../types";
import type { DB } from "./db";

export function startSyncRun(db: DB, commitSha: string, configHash: string, now: string): number {
  const r = db
    .prepare("INSERT INTO sync_runs (commit_sha, config_hash, started_at) VALUES (?, ?, ?)")
    .run(commitSha, configHash, now);
  return Number(r.lastInsertRowid);
}

export function finishSyncRun(
  db: DB,
  id: number,
  r: { status: "ok" | "failed"; rootsOk: number; rootsFailed: number; error?: string },
  now: string,
): void {
  db.prepare(
    "UPDATE sync_runs SET status=?, roots_ok=?, roots_failed=?, error=?, finished_at=? WHERE id=?",
  ).run(r.status, r.rootsOk, r.rootsFailed, r.error ?? null, now, id);
}

export function lastSuccessfulSync(
  db: DB,
): { commitSha: string; configHash: string; rootsFailed: number; finishedAt: string } | undefined {
  const row = db
    .prepare(
      "SELECT commit_sha, config_hash, roots_failed, finished_at FROM sync_runs WHERE status='ok' ORDER BY id DESC LIMIT 1",
    )
    .get() as { commit_sha: string; config_hash: string; roots_failed: number; finished_at: string } | undefined;
  return row
    ? { commitSha: row.commit_sha, configHash: row.config_hash, rootsFailed: row.roots_failed, finishedAt: row.finished_at }
    : undefined;
}

export function recordRoots(db: DB, runId: number, roots: RootSummary[]): void {
  const stmt = db.prepare(
    "INSERT INTO roots (sync_run_id, cluster, namespace, path, origin, parent, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  db.transaction(() => {
    for (const r of roots) stmt.run(runId, r.cluster, r.namespace, r.path, r.origin, r.parent ?? null, r.status);
  })();
}

export function recordRenderErrors(db: DB, runId: number, errors: RenderError[]): void {
  const stmt = db.prepare(
    "INSERT INTO render_errors (sync_run_id, cluster, namespace, path, stage, object, message) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  db.transaction(() => {
    for (const e of errors) stmt.run(runId, e.cluster, e.namespace, e.path, e.stage, e.object ?? null, e.message);
  })();
}

export function setState(db: DB, key: string, value: string | null): void {
  if (value === null) {
    db.prepare("DELETE FROM worker_state WHERE key=?").run(key);
  } else {
    db.prepare(
      "INSERT INTO worker_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    ).run(key, value);
  }
}

export function getState(db: DB, key: string): string | null {
  const row = db.prepare("SELECT value FROM worker_state WHERE key=?").get(key) as { value: string } | undefined;
  return row?.value ?? null;
}
