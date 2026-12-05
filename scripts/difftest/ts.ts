/**
 * TypeScript side of the Go/TypeScript differential check (see difftest_test.go).
 *
 *   npx tsx scripts/difftest/ts.ts empty <db>                     create an empty, migrated database
 *   npx tsx scripts/difftest/ts.ts fixture                        print the fixture's write operations (JSON)
 *   npx tsx scripts/difftest/ts.ts apply <ops.json> <db>          apply write operations to a database
 *   npx tsx scripts/difftest/ts.ts dump <db> <queries.json> <now> print schema, inventory, status and exports (JSON)
 */
import fs from "node:fs";
import { openDb, type DB } from "../../src/lib/db/db";
import { markRemoved, noteStale, upsertEndpoints } from "../../src/lib/db/endpoints";
import { getInventory, getStatus, listEndpointViews, type InventoryParams } from "../../src/lib/db/read";
import { markNeedsRescan, putImage, putSbom, saveScanFailure, saveScanSuccess } from "../../src/lib/db/scans";
import { finishSyncRun, getState, recordRenderErrors, recordRoots, setState, startSyncRun } from "../../src/lib/db/syncRuns";
import { toCsv, toJson } from "../../src/lib/export";
import type { Component, EndpointRecord, RenderError, RootSummary } from "../../src/lib/types";
import { slimEndpoint } from "../../src/lib/view";

/* eslint-disable @typescript-eslint/no-explicit-any */
type Op = { op: string; [k: string]: any };

const T = (h: number) => new Date(Date.parse("2026-11-19T00:00:00.000Z") + h * 3_600_000).toISOString();
const DAY = 86_400_000;

function rec(key: string, o: Partial<EndpointRecord> = {}): EndpointRecord {
  const [cluster, namespace, kind, name] = key.split("/");
  return {
    key,
    cluster,
    namespace,
    sourceKind: kind,
    sourceName: name ?? kind,
    sourcePath: "manifests/production",
    type: "http",
    address: `https://${name}.example.org`,
    detail: { hosts: [`${name}.example.org`], paths: ["/"], ports: [{ port: 443, protocol: "TCP" }], tls: true },
    backend: { services: [{ name, port: 80 }], workloads: [] },
    primaryImage: `img/${name}:1`,
    notes: [],
    contextHash: `h-${key}`,
    ...o,
  };
}

function comp(name: string, version: string | null, o: Partial<Component> = {}): Component {
  return {
    container: "app",
    name,
    displayName: name.toUpperCase(),
    version,
    role: "server",
    evidence: `${name} ${version ?? "?"} from the image`,
    confidence: "high",
    unverified: false,
    ...o,
  };
}

const WEB = "tiger/osg/Ingress/web/web.example.org";
const XROOTD = "tiger/osg/Service/xrootd/xrootd.example.org:1094";
const CACHE = "edge/svc/Deployment/cache";
const ORIGIN = "river/osg-prod/Ingress/origin/Origin.Example.org";
const REDIS = "river/osg-prod/Service/redis";
const HOST = "tiger/osg/Host/node1";
const GONE = "tiger/osg/Ingress/gone/gone.example.org";
const FORMULA = "tiger/osg/Ingress/formula";
const API = "tiger/osg-dev/Ingress/api/api.example.org";
const ES = "edge/svc/Service/elasticsearch";
const AB = ["tiger/osg/Ingress/ab1", "tiger/osg/Ingress/ab2", "tiger/osg/Ingress/ab3", "tiger/osg/Ingress/ab4"];

function endpoints(apiHash: string): EndpointRecord[] {
  return [
    rec(WEB, {
      address: "https://web.example.org",
      addressSource: "ingress",
      detail: { hosts: ["web.example.org", "www.example.org"], paths: ["/", "/api"], ports: [{ port: 443, protocol: "TCP", name: "https" }], tls: true },
      backend: {
        services: [{ name: "web", port: "http" }],
        workloads: [
          {
            kind: "Deployment",
            name: "web",
            containers: [
              {
                name: "app",
                image: "hub.opensciencegrid.org/library/tomcat:9.0.85-jdk17",
                primary: true,
                command: ["/bin/sh", "-c"],
                args: [],
                ports: [{ name: "http", containerPort: 8080, protocol: "TCP" }, { containerPort: 9090, hostPort: 0 }],
                env: [
                  { name: "JAVA_OPTS", value: "-Xmx1g <&>" },
                  { name: "EMPTY", value: "" },
                  { name: "TOKEN", from: "secret:web/token" },
                ],
                mounts: [
                  { mountPath: "/etc/app", configMap: "web-config", configMapData: { "z.conf": "z=1", "a.conf": "a=2" } },
                  { mountPath: "/empty", configMap: "empty", configMapData: {} },
                  { mountPath: "/secret", secret: "web-tls" },
                ],
              },
              { name: "sidecar", image: "busybox:1.36", primary: false, ports: [], env: [], mounts: [] },
            ],
          },
        ],
      },
      primaryImage: "hub.opensciencegrid.org/library/tomcat:9.0.85-jdk17",
      notes: ["note, with comma", 'and "quotes"'],
    }),
    rec(XROOTD, {
      type: "tcp",
      address: "xrootd.example.org:1094",
      detail: { hosts: ["xrootd.example.org"], paths: [], ports: [{ port: 1094, protocol: "TCP" }], tls: false },
      primaryImage: "hub.opensciencegrid.org/opensciencegrid/xrootd-standalone:v5.6.4",
    }),
    rec(CACHE, {
      type: "loadbalancer",
      address: "cache.example.org",
      sourcePath: "helmrelease:remote/cache",
      rootChain: ["manifests/production", "manifests/tiger/remote", "helmrelease:remote/cache"],
      detail: { hosts: ["cache.example.org"], paths: [], ports: [{ port: 8443, protocol: "TCP" }, { port: 8444, protocol: "UDP" }], tls: true },
      primaryImage: "hub.opensciencegrid.org/pelican_platform/cache:v7.10.2",
    }),
    rec(ORIGIN, {
      address: "https://Origin.Example.org",
      sourcePath: "manifests/river",
      detail: { hosts: ["Origin.Example.org"], paths: ["/"], ports: [], tls: true },
      primaryImage: "hub.opensciencegrid.org/pelican_platform/osdf-origin:v7.26.2",
    }),
    rec(REDIS, { type: "tcp", address: "10.0.0.5:6379", sourcePath: "manifests/river", primaryImage: "redis:7" }),
    rec(HOST, {
      type: "host",
      address: "node1.example.org",
      addressSource: "hostNetwork",
      sourceKind: "DaemonSet",
      primaryImage: undefined,
      backend: { services: [], workloads: [] },
    }),
    rec(GONE, { address: "https://gone.example.org" }),
    rec(FORMULA, {
      address: "=cmd|' /C calc'!A0",
      detail: { hosts: ["ünïcode.example.org", "+plus.example.org"], paths: ["/"], ports: [], tls: false },
      notes: ["-starts with minus", "@at"],
    }),
    rec(API, {
      contextHash: apiHash,
      address: "https://api.example.org",
      backend: {
        services: [{ name: "api-kb-http", port: 5601 }],
        workloads: [
          {
            kind: "Kibana",
            name: "api",
            containers: [{ name: "kibana", image: "docker.elastic.co/kibana/kibana:8.11.1", primary: true, ports: [], env: [], mounts: [] }],
            customResource: { kind: "Kibana", name: "api", version: "8.11.1", spec: { version: "8.11.1", count: 1, http: { tls: { selfSignedCertificate: { disabled: true } } } } },
          },
        ],
      },
      primaryImage: "docker.elastic.co/kibana/kibana:8.11.1",
    }),
    rec(ES, {
      type: "loadbalancer",
      address: "es.example.org",
      primaryImage: undefined,
      backend: { services: [{ name: "elasticsearch", port: 9200 }], workloads: [], unresolved: "service elasticsearch not found" },
      notes: ["unresolved backend: service elasticsearch not found"],
    }),
    rec(AB[0], { address: "https://a-b.example.org" }),
    rec(AB[1], { address: "https://a_b.example.org" }),
    rec(AB[2], { address: "https://ab.example.org" }),
    rec(AB[3], { address: "https://AB.example.org" }),
  ];
}

function scan(key: string, at: string, components: Component[], o: Record<string, unknown> = {}): Op {
  return {
    op: "saveScanSuccess",
    key,
    model: "qwen3",
    contextHash: `h-${key}`,
    digests: { app: `sha256:${key.length}` },
    summary: `Scan of ${key}.`,
    components,
    startedAt: at,
    finishedAt: at,
    rescanAfterMs: 7 * DAY,
    ...o,
  };
}

function fixture(): Op[] {
  const roots1: RootSummary[] = [
    { cluster: "tiger", namespace: "osg", path: "manifests/production", origin: "entrypoint", status: "ok" },
    { cluster: "river", namespace: "osg-prod", path: "manifests/river", origin: "entrypoint", status: "ok" },
    { cluster: "tiger", namespace: "osg", path: "manifests/tiger/remote", origin: "flux-kustomization", parent: "manifests/production", status: "ok" },
    { cluster: "edge", namespace: "svc", path: "helmrelease:remote/cache", origin: "helmrelease", parent: "manifests/tiger/remote", status: "ok" },
  ];
  const errors1: RenderError[] = [{ cluster: "tiger", namespace: "x", path: "manifests/x", stage: "kustomize", message: "first run error" }];
  const roots3: RootSummary[] = [
    roots1[0],
    { ...roots1[1], status: "failed" },
    roots1[2],
    roots1[3],
    { cluster: "tiger", namespace: "osg", path: "manifests/production", origin: "entrypoint", status: "ok" },
  ];
  const errors3: RenderError[] = [
    { cluster: "river", namespace: "osg-prod", path: "manifests/river", stage: "kustomize", message: "accumulating resources: boom" },
    { cluster: "tiger", namespace: "osg", path: "manifests/tiger/remote", stage: "hop", object: "Kustomization/elsewhere", message: "not followed: other cluster" },
    { cluster: "edge", namespace: "svc", path: "helmrelease:remote/cache", stage: "helm", object: "HelmRelease/cache", message: 'chart "cache" not found' },
  ];
  const all = endpoints("h-api-1");
  // The second sync does not see GONE (removed) nor the river endpoints (their root failed: kept, noted stale).
  const unseen = new Set([GONE, ORIGIN, REDIS]);
  const seen = all.map((e) => e.key).filter((k) => !unseen.has(k));
  return [
    { op: "startSyncRun", commit: "aaa1111", configHash: "cfg1", now: T(0) },
    { op: "recordRoots", run: 0, roots: roots1 },
    { op: "recordRenderErrors", run: 0, errors: errors1 },
    { op: "finishSyncRun", run: 0, status: "ok", rootsOk: 4, rootsFailed: 0, now: T(0.1) },
    { op: "setState", key: "repo_url", value: "ssh://git@github.com/opensciencegrid/tiger-osg-config.git" },
    { op: "upsertEndpoints", recs: all, now: T(0.1) },
    scan(WEB, T(1), [
      comp("tomcat", "9.0.85", { displayName: "Apache Tomcat", evidence: "jar tomcat-catalina-9.0.85.jar" }),
      comp("openjdk", "17.0.2", { role: "runtime", confidence: "medium" }),
    ], { digests: { sidecar: "sha256:bbb", app: "sha256:aaa" } }),
    scan(XROOTD, T(1), [comp("xrootd", "5.6.4")]),
    scan(CACHE, T(1), [comp("pelican", "7.10.2"), comp("xrootd", "5.7.0", { confidence: "low", container: "xrootd" })]),
    scan(REDIS, T(1), [comp("redis", "7.2.4", { unverified: true })]),
    scan(API, T(1), [
      comp("nginx", "1.25.3", { container: "web" }),
      comp("nginx", "1.27.0", { container: "proxy", confidence: "medium", role: "proxy" }),
      comp("openjdk", null, { role: "runtime", confidence: "low", evidence: "JAVA_HOME set; no version" }),
      comp("kibana", "8.11.1", { role: "application" }),
    ]),
    scan(FORMULA, T(1), [comp("tomcat", "10.1.0-M1", { evidence: '=HYPERLINK("http://evil")\nline2' })], {
      summary: 'He said "hi",\nthen =1+1',
    }),
    scan(GONE, T(1), [comp("httpd", "2.4.58")]),
    scan(AB[0], T(1), [comp("nginx", "1.25.0")]),
    scan(AB[1], T(1), [comp("nginx", "v1.24.0-alpine")]),
    scan(AB[3], T(1), [comp("NGINX", "1.26.1")], { digests: {} }),
    { op: "saveScanFailure", key: XROOTD, error: "registry unreachable: dial tcp", model: "qwen3", startedAt: T(2), finishedAt: T(2) },
    { op: "saveScanFailure", key: ORIGIN, error: "first failure", startedAt: T(1.5), finishedAt: T(1.5) },
    { op: "saveScanFailure", key: ORIGIN, error: "second failure", model: "qwen3", startedAt: T(3), finishedAt: T(3) },
    { op: "saveScanFailure", key: GONE, error: "gone failure", startedAt: T(2), finishedAt: T(2) },
    { op: "markNeedsRescan", key: CACHE },
    { op: "startSyncRun", commit: "fff0000", configHash: "cfg1", now: T(4) },
    { op: "finishSyncRun", run: 1, status: "failed", rootsOk: 0, rootsFailed: 0, error: "git fetch: timeout", now: T(4.5) },
    { op: "startSyncRun", commit: "bbb2222", configHash: "cfg2", now: T(5) },
    { op: "recordRoots", run: 2, roots: roots3 },
    { op: "recordRenderErrors", run: 2, errors: errors3 },
    { op: "upsertEndpoints", recs: endpoints("h-api-2").filter((e) => !unseen.has(e.key)), now: T(5.5) },
    { op: "markRemoved", seen, failed: ["manifests/river"], now: T(5.5) },
    { op: "noteStale", seen, roots: ["manifests/river"], note: "stale: root failed to render at fff0000" },
    { op: "noteStale", seen, roots: ["manifests/river"], note: "stale: root failed to render at bbb2222" },
    { op: "finishSyncRun", run: 2, status: "ok", rootsOk: 4, rootsFailed: 1, now: T(6) },
    { op: "startSyncRun", commit: "ccc3333", configHash: "cfg2", now: T(7) },
    { op: "setState", key: "scan_disabled", value: "NRP_MODEL is not set" },
    { op: "setState", key: "rate_limited_until", value: T(30) },
    { op: "setState", key: "last_sync_error", value: `${T(4.5)} git fetch: timeout` },
    { op: "setState", key: "last_sync_error", value: null },
    { op: "setState", key: "backup_target", value: "https://s3.example.org/inv-backup/osg" },
    { op: "setState", key: "backup_last_ok", value: T(6) },
    { op: "putImage", ref: "redis:7", digest: "sha256:redis", now: T(1) },
    { op: "putImage", ref: "redis:7", digest: "sha256:redis2", now: T(2) },
    { op: "putSbom", digest: "sha256:redis2", syftVersion: "1.18.0", imageConfig: { Env: ["A=1"], Entrypoint: ["redis-server"] }, packages: [{ name: "redis", version: "7.2.4" }], now: T(2) },
  ];
}

function apply(db: DB, ops: Op[]): void {
  const runs: number[] = [];
  const id = (key: string) => (db.prepare("SELECT id FROM endpoints WHERE key=?").get(key) as { id: number }).id;
  for (const o of ops) {
    switch (o.op) {
      case "startSyncRun":
        runs.push(startSyncRun(db, o.commit, o.configHash, o.now));
        break;
      case "finishSyncRun":
        finishSyncRun(db, runs[o.run], { status: o.status, rootsOk: o.rootsOk, rootsFailed: o.rootsFailed, error: o.error }, o.now);
        break;
      case "recordRoots":
        recordRoots(db, runs[o.run], o.roots);
        break;
      case "recordRenderErrors":
        recordRenderErrors(db, runs[o.run], o.errors);
        break;
      case "setState":
        setState(db, o.key, o.value);
        break;
      case "upsertEndpoints":
        upsertEndpoints(db, o.recs, o.now);
        break;
      case "markRemoved":
        markRemoved(db, o.seen, o.failed, o.now);
        break;
      case "noteStale":
        noteStale(db, o.seen, o.roots, o.note);
        break;
      case "saveScanSuccess":
        saveScanSuccess(
          db,
          id(o.key),
          {
            model: o.model,
            contextHash: o.contextHash,
            digests: o.digests,
            output: { summary: o.summary, components: o.components },
            startedAt: o.startedAt,
            finishedAt: o.finishedAt,
          },
          o.rescanAfterMs,
        );
        break;
      case "saveScanFailure":
        saveScanFailure(db, id(o.key), { model: o.model, error: o.error, startedAt: o.startedAt, finishedAt: o.finishedAt });
        break;
      case "markNeedsRescan":
        markNeedsRescan(db, id(o.key));
        break;
      case "putImage":
        putImage(db, o.ref, o.digest, o.now);
        break;
      case "putSbom":
        putSbom(db, o.digest, { syftVersion: o.syftVersion, imageConfig: o.imageConfig, packages: o.packages }, o.now);
        break;
      default:
        throw new Error(`unknown op ${o.op}`);
    }
  }
}

function dump(db: DB, queries: InventoryParams[], now: string): unknown {
  const schema = db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name").all();
  const inventory = queries.map((p) => {
    const inv = getInventory(db, p, now);
    const ctx = { repoUrl: inv.header.repoUrl, commitSha: inv.header.commitSha };
    return {
      params: p,
      result: inv,
      slimRows: inv.rows.map(slimEndpoint),
      csv: toCsv(inv, ctx),
      json: toJson(inv, ctx),
      csvNoCtx: toCsv(inv, {}),
    };
  });
  const status: Record<string, unknown> = { ...getStatus(db, now) };
  if (!("backup" in status)) {
    // The status page's backup section (from the backup-snapshots branch), when this checkout predates it.
    const target = getState(db, "backup_target");
    status.backup = target ? { target, lastOk: getState(db, "backup_last_ok"), lastError: getState(db, "backup_last_error") } : null;
  }
  return {
    userVersion: db.pragma("user_version", { simple: true }),
    schema,
    views: listEndpointViews(db),
    inventory,
    status,
  };
}

function main(): void {
  const [cmd, ...args] = process.argv.slice(2);
  switch (cmd) {
    case "empty":
      openDb(args[0]).close();
      break;
    case "fixture":
      process.stdout.write(JSON.stringify(fixture(), null, 1));
      break;
    case "apply": {
      const db = openDb(args[1]);
      apply(db, JSON.parse(fs.readFileSync(args[0], "utf8")));
      db.close();
      break;
    }
    case "dump": {
      const db = openDb(args[0], { readonly: true });
      process.stdout.write(JSON.stringify(dump(db, JSON.parse(fs.readFileSync(args[1], "utf8")), args[2])));
      db.close();
      break;
    }
    default:
      process.stderr.write("usage: ts.ts empty|fixture|apply|dump ...\n");
      process.exit(2);
  }
}

main();
