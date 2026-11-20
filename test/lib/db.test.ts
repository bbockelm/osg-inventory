import { beforeEach, describe, expect, test } from "vitest";
import { migrate, openDb, type DB } from "@/lib/db/db";
import {
  finishSyncRun,
  getState,
  lastSuccessfulSync,
  recordRenderErrors,
  recordRoots,
  setState,
  startSyncRun,
} from "@/lib/db/syncRuns";
import { getEndpoint, markRemoved, noteStale, rowToEndpoint, upsertEndpoints } from "@/lib/db/endpoints";
import {
  currentDigests,
  getImage,
  getSbom,
  markNeedsRescan,
  pickNextEndpoint,
  putImage,
  putSbom,
  saveScanFailure,
  saveScanSuccess,
} from "@/lib/db/scans";
import type { EndpointRecord, ScanOutput } from "@/lib/types";

const T0 = "2026-11-19T00:00:00.000Z";
const T1 = "2026-11-19T01:00:00.000Z";
const T2 = "2026-11-19T02:00:00.000Z";
const DAY = 86_400_000;

function rec(key: string, o: Partial<EndpointRecord> = {}): EndpointRecord {
  return {
    key,
    cluster: "tiger",
    namespace: "osg",
    sourceKind: "Ingress",
    sourceName: key,
    sourcePath: "manifests/production",
    type: "http",
    address: `https://${key}.example.org`,
    detail: { hosts: [`${key}.example.org`], paths: ["/"], ports: [], tls: true },
    backend: { services: [{ name: "web", port: 80 }], workloads: [] },
    primaryImage: "nginx:1",
    notes: [],
    contextHash: "h1",
    ...o,
  };
}

const OUT: ScanOutput = {
  summary: "A web server.",
  components: [
    {
      container: "web",
      name: "nginx",
      displayName: "nginx",
      version: "1.27.3",
      role: "server",
      evidence: "syft apk nginx 1.27.3",
      confidence: "high",
      unverified: false,
    },
    {
      container: "web",
      name: "openjdk",
      displayName: "OpenJDK",
      version: null,
      role: "runtime",
      evidence: "env JAVA_HOME",
      confidence: "low",
      unverified: false,
    },
  ],
};

let db: DB;
beforeEach(() => {
  db = openDb(":memory:");
});

function idOf(key: string): number {
  return (db.prepare("select id from endpoints where key=?").get(key) as { id: number }).id;
}

describe("schema", () => {
  test("migrate is idempotent", () => {
    migrate(db);
    migrate(db);
    expect(db.pragma("user_version", { simple: true })).toBe(3);
  });
});

describe("sync runs and state", () => {
  test("lastSuccessfulSync returns latest ok run", () => {
    expect(lastSuccessfulSync(db)).toBeUndefined();
    const a = startSyncRun(db, "aaa", "c1", T0);
    finishSyncRun(db, a, { status: "ok", rootsOk: 3, rootsFailed: 0 }, T0);
    const b = startSyncRun(db, "bbb", "c2", T1);
    finishSyncRun(db, b, { status: "failed", rootsOk: 0, rootsFailed: 0, error: "x" }, T1);
    expect(lastSuccessfulSync(db)).toEqual({ commitSha: "aaa", configHash: "c1", rootsFailed: 0, finishedAt: T0 });
  });

  test("roots and render errors are stored per run", () => {
    const id = startSyncRun(db, "aaa", "c1", T0);
    recordRoots(db, id, [
      { cluster: "tiger", namespace: "osg", path: "manifests/production", origin: "entrypoint", status: "ok" },
    ]);
    recordRenderErrors(db, id, [
      { cluster: "tiger", namespace: "empty", path: "manifests/tiger/empty", stage: "kustomize", message: "empty" },
    ]);
    expect(db.prepare("select count(*) c from roots where sync_run_id=?").get(id)).toEqual({ c: 1 });
    expect(db.prepare("select stage, message from render_errors where sync_run_id=?").get(id)).toEqual({
      stage: "kustomize",
      message: "empty",
    });
  });

  test("worker state get/set/clear", () => {
    expect(getState(db, "scan_disabled")).toBeNull();
    setState(db, "scan_disabled", "NRP_MODEL not set");
    expect(getState(db, "scan_disabled")).toBe("NRP_MODEL not set");
    setState(db, "scan_disabled", null);
    expect(getState(db, "scan_disabled")).toBeNull();
  });
});

describe("endpoints", () => {
  test("upsert detects new and changed endpoints", () => {
    expect(upsertEndpoints(db, [rec("a", { contextHash: "h1" })], T0)).toEqual({ added: 1, changed: 0 });
    expect(upsertEndpoints(db, [rec("a", { contextHash: "h1" })], T1)).toEqual({ added: 0, changed: 0 });
    expect(upsertEndpoints(db, [rec("a", { contextHash: "h2" })], T2)).toEqual({ added: 0, changed: 1 });
    const row = rowToEndpoint(db.prepare("select * from endpoints where key='a'").get());
    expect(row).toMatchObject({ needsRescan: true, nextScanAt: T2, lastSeen: T2, firstSeen: T0, contextHash: "h2" });
    expect(row.detail.hosts).toEqual(["a.example.org"]);
    expect(row.backend.services).toEqual([{ name: "web", port: 80 }]);
  });

  test("a new endpoint is not flagged for rescan (never-scanned priority covers it)", () => {
    upsertEndpoints(db, [rec("a")], T0);
    expect(getEndpoint(db, idOf("a"))).toMatchObject({ needsRescan: false, nextScanAt: null, currentScanId: null });
  });

  test("markRemoved keeps endpoints whose root failed to render", () => {
    upsertEndpoints(db, [rec("a", { sourcePath: "manifests/x" }), rec("b", { sourcePath: "manifests/y" })], T0);
    expect(markRemoved(db, [], ["manifests/y"], T1)).toBe(1);
    expect(getEndpoint(db, idOf("a"))!.removedAt).toBe(T1);
    expect(getEndpoint(db, idOf("b"))!.removedAt).toBeNull();
  });

  test("noteStale flags unseen endpoints of failed roots, replacing older stale notes", () => {
    upsertEndpoints(db, [rec("a", { sourcePath: "manifests/x", notes: ["keep me"] }), rec("b", { sourcePath: "manifests/y" })], T0);
    expect(noteStale(db, [], ["manifests/x"], "stale: root failed to render at abc")).toBe(1);
    expect(noteStale(db, [], ["manifests/x"], "stale: root failed to render at def")).toBe(1);
    expect(getEndpoint(db, idOf("a"))!.notes).toEqual(["keep me", "stale: root failed to render at def"]);
    expect(getEndpoint(db, idOf("b"))!.notes).toEqual([]);
    expect(noteStale(db, ["a"], ["manifests/x"], "stale: x")).toBe(0);
  });

  test("markRemoved keeps seen endpoints and re-upsert revives removed ones", () => {
    upsertEndpoints(db, [rec("a"), rec("b")], T0);
    expect(markRemoved(db, ["a"], [], T1)).toBe(1);
    expect(getEndpoint(db, idOf("b"))!.removedAt).toBe(T1);
    upsertEndpoints(db, [rec("b")], T2);
    expect(getEndpoint(db, idOf("b"))!.removedAt).toBeNull();
  });
});

describe("scan queue", () => {
  test("order: never scanned > needs rescan > stale; skips future, removed, imageless", () => {
    upsertEndpoints(
      db,
      [rec("stale"), rec("changed"), rec("never"), rec("future"), rec("removed"), rec("noimage", { primaryImage: undefined })],
      T0,
    );
    // give 'stale', 'changed', 'future' a successful scan; 'removed' gets removed
    for (const k of ["stale", "changed", "future"]) {
      saveScanSuccess(db, idOf(k), { model: "m", contextHash: "h1", digests: {}, output: OUT, startedAt: T0, finishedAt: T0 }, DAY);
    }
    markRemoved(db, ["stale", "changed", "never", "future", "noimage"], [], T0);
    upsertEndpoints(db, [rec("changed", { contextHash: "h2" })], T1);
    // 'future' is scanned and not yet due; 'stale' is due after one day
    const later = new Date(Date.parse(T0) + DAY + 1000).toISOString();
    db.prepare("update endpoints set next_scan_at=? where key='future'").run(new Date(Date.parse(T0) + 30 * DAY).toISOString());

    const order: string[] = [];
    for (let i = 0; i < 5; i++) {
      const ep = pickNextEndpoint(db, later);
      if (!ep) break;
      order.push(ep.key);
      saveScanSuccess(db, ep.id, { model: "m", contextHash: ep.contextHash, digests: {}, output: OUT, startedAt: later, finishedAt: later }, DAY);
    }
    expect(order).toEqual(["never", "changed", "stale"]);
  });

  test("failure backoff 1h, 6h, 24h, 24h", () => {
    upsertEndpoints(db, [rec("a")], T0);
    const id = idOf("a");
    for (const [n, h] of [
      [1, 1],
      [2, 6],
      [3, 24],
      [4, 24],
    ]) {
      saveScanFailure(db, id, { error: "boom", startedAt: T0, finishedAt: T0 });
      const ep = getEndpoint(db, id)!;
      expect(ep.scanFailures).toBe(n);
      expect(Date.parse(ep.nextScanAt!) - Date.parse(T0)).toBe(h * 3_600_000);
    }
    expect(db.prepare("select status, error from scans where endpoint_id=? order by id desc").get(id)).toEqual({
      status: "failed",
      error: "boom",
    });
  });

  test("saveScanSuccess writes components and resets state", () => {
    upsertEndpoints(db, [rec("a")], T0);
    const id = idOf("a");
    saveScanFailure(db, id, { error: "x", startedAt: T0, finishedAt: T0 });
    markNeedsRescan(db, id);
    const sid = saveScanSuccess(
      db,
      id,
      { model: "m", contextHash: "h1", digests: { web: "sha256:1" }, output: OUT, startedAt: T0, finishedAt: T1 },
      7 * DAY,
    );
    const ep = getEndpoint(db, id)!;
    expect(ep).toMatchObject({ currentScanId: sid, scanFailures: 0, needsRescan: false, lastScannedAt: T1 });
    expect(Date.parse(ep.nextScanAt!) - Date.parse(T1)).toBe(7 * DAY);
    expect(currentDigests(db, id)).toEqual({ web: "sha256:1" });
    expect(db.prepare("select count(*) c from components where scan_id=?").get(sid)).toEqual({ c: 2 });
    expect(db.prepare("select version, unverified from components where scan_id=? and name='openjdk'").get(sid)).toEqual({
      version: null,
      unverified: 0,
    });
  });

  test("a scan of an outdated context does not clear a pending rescan", () => {
    upsertEndpoints(db, [rec("a", { contextHash: "h1" })], T0);
    const id = idOf("a");
    upsertEndpoints(db, [rec("a", { contextHash: "h2" })], T1); // sync changed it while the scan ran
    saveScanSuccess(db, id, { model: "m", contextHash: "h1", digests: {}, output: OUT, startedAt: T0, finishedAt: T2 }, DAY);
    const ep = getEndpoint(db, id)!;
    expect(ep.currentScanId).not.toBeNull();
    expect(ep.needsRescan).toBe(true);
    expect(pickNextEndpoint(db, T2)?.key).toBe("a");
  });

  test("markNeedsRescan makes the endpoint due now", () => {
    upsertEndpoints(db, [rec("a")], T0);
    const id = idOf("a");
    saveScanSuccess(db, id, { model: "m", contextHash: "h1", digests: {}, output: OUT, startedAt: T0, finishedAt: T0 }, DAY);
    expect(pickNextEndpoint(db, T1)).toBeUndefined();
    markNeedsRescan(db, id);
    expect(pickNextEndpoint(db, T1)?.key).toBe("a");
  });
});

describe("image and sbom cache", () => {
  test("images upsert", () => {
    expect(getImage(db, "nginx:1")).toBeUndefined();
    putImage(db, "nginx:1", "sha256:a", T0);
    putImage(db, "nginx:1", "sha256:b", T1);
    expect(getImage(db, "nginx:1")).toEqual({ digest: "sha256:b", resolvedAt: T1 });
  });

  test("sboms roundtrip", () => {
    putSbom(db, "sha256:a", { syftVersion: "1.0", imageConfig: { entrypoint: ["x"] }, packages: [{ name: "nginx" }] }, T0);
    expect(getSbom(db, "sha256:a")).toEqual({
      generatedAt: T0,
      syftVersion: "1.0",
      imageConfig: { entrypoint: ["x"] },
      packages: [{ name: "nginx" }],
    });
  });
});
