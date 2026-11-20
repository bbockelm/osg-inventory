/* eslint-disable @typescript-eslint/no-explicit-any */
import type { EndpointRecord, EndpointRow } from "../types";
import type { DB } from "./db";

export function rowToEndpoint(row: any): EndpointRow {
  return {
    id: row.id,
    key: row.key,
    cluster: row.cluster,
    namespace: row.namespace,
    sourceKind: row.source_kind,
    sourceName: row.source_name,
    sourcePath: row.source_path,
    type: row.type,
    address: row.address,
    addressSource: row.address_source ?? undefined,
    detail: JSON.parse(row.detail_json),
    backend: JSON.parse(row.backend_json),
    primaryImage: row.primary_image ?? undefined,
    notes: JSON.parse(row.notes_json),
    contextHash: row.context_hash,
    rootChain: JSON.parse(row.root_chain_json ?? "[]"),
    currentScanId: row.current_scan_id ?? null,
    firstSeen: row.first_seen,
    lastSeen: row.last_seen,
    removedAt: row.removed_at ?? null,
    nextScanAt: row.next_scan_at ?? null,
    needsRescan: Boolean(row.needs_rescan),
    lastScannedAt: row.last_scanned_at ?? null,
    scanFailures: row.scan_failures,
  };
}

export function getEndpoint(db: DB, id: number): EndpointRow | undefined {
  const row = db.prepare("SELECT * FROM endpoints WHERE id=?").get(id);
  return row ? rowToEndpoint(row) : undefined;
}

export function upsertEndpoints(db: DB, recs: EndpointRecord[], now: string): { added: number; changed: number } {
  const select = db.prepare("SELECT id, context_hash FROM endpoints WHERE key=?");
  const insert = db.prepare(`INSERT INTO endpoints
    (key, cluster, namespace, source_kind, source_name, source_path, type, address, address_source,
     detail_json, backend_json, primary_image, notes_json, context_hash, root_chain_json, first_seen, last_seen)
    VALUES (@key, @cluster, @namespace, @sourceKind, @sourceName, @sourcePath, @type, @address, @addressSource,
     @detail, @backend, @primaryImage, @notes, @contextHash, @rootChain, @now, @now)`);
  const update = db.prepare(`UPDATE endpoints SET
    cluster=@cluster, namespace=@namespace, source_kind=@sourceKind, source_name=@sourceName,
    source_path=@sourcePath, type=@type, address=@address, address_source=@addressSource,
    detail_json=@detail, backend_json=@backend, primary_image=@primaryImage, notes_json=@notes,
    context_hash=@contextHash, root_chain_json=@rootChain, last_seen=@now, removed_at=NULL,
    needs_rescan = CASE WHEN @changed THEN 1 ELSE needs_rescan END,
    next_scan_at = CASE WHEN @changed THEN @now ELSE next_scan_at END
    WHERE id=@id`);
  let added = 0;
  let changed = 0;
  db.transaction(() => {
    for (const r of recs) {
      const params = {
        key: r.key,
        cluster: r.cluster,
        namespace: r.namespace,
        sourceKind: r.sourceKind,
        sourceName: r.sourceName,
        sourcePath: r.sourcePath,
        type: r.type,
        address: r.address,
        addressSource: r.addressSource ?? null,
        detail: JSON.stringify(r.detail),
        backend: JSON.stringify(r.backend),
        primaryImage: r.primaryImage ?? null,
        notes: JSON.stringify(r.notes),
        contextHash: r.contextHash,
        rootChain: JSON.stringify(r.rootChain ?? [r.sourcePath]),
        now,
      };
      const existing = select.get(r.key) as { id: number; context_hash: string } | undefined;
      if (!existing) {
        insert.run(params);
        added++;
      } else {
        const isChanged = existing.context_hash !== r.contextHash;
        if (isChanged) changed++;
        update.run({ ...params, id: existing.id, changed: isChanged ? 1 : 0 });
      }
    }
  })();
  return { added, changed };
}

function reachedThrough(r: { source_path: string; root_chain_json: string }, paths: Set<string>): boolean {
  if (paths.has(r.source_path)) return true;
  return (JSON.parse(r.root_chain_json || "[]") as string[]).some((p) => paths.has(p));
}

export function markRemoved(db: DB, seenKeys: string[], failedRootPaths: string[], now: string): number {
  const seen = new Set(seenKeys);
  const failed = new Set(failedRootPaths);
  const rows = db.prepare("SELECT id, key, source_path, root_chain_json FROM endpoints WHERE removed_at IS NULL").all() as {
    id: number;
    key: string;
    source_path: string;
    root_chain_json: string;
  }[];
  const mark = db.prepare("UPDATE endpoints SET removed_at=? WHERE id=?");
  let n = 0;
  db.transaction(() => {
    for (const r of rows) {
      if (seen.has(r.key) || reachedThrough(r, failed)) continue;
      mark.run(now, r.id);
      n++;
    }
  })();
  return n;
}

/** Append `note` to unseen, non-removed endpoints from the given root paths, replacing earlier "stale: " notes. */
export function noteStale(db: DB, seenKeys: string[], rootPaths: string[], note: string): number {
  if (rootPaths.length === 0) return 0;
  const seen = new Set(seenKeys);
  const paths = new Set(rootPaths);
  const rows = db
    .prepare("SELECT id, key, source_path, root_chain_json, notes_json FROM endpoints WHERE removed_at IS NULL")
    .all() as {
    id: number;
    key: string;
    source_path: string;
    root_chain_json: string;
    notes_json: string;
  }[];
  const upd = db.prepare("UPDATE endpoints SET notes_json=? WHERE id=?");
  let n = 0;
  db.transaction(() => {
    for (const r of rows) {
      if (seen.has(r.key) || !reachedThrough(r, paths)) continue;
      const notes = (JSON.parse(r.notes_json) as string[]).filter((x) => !x.startsWith("stale: "));
      notes.push(note);
      upd.run(JSON.stringify(notes), r.id);
      n++;
    }
  })();
  return n;
}
