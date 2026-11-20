import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { beforeEach, describe, expect, test } from "vitest";
import { openDb, type DB } from "@/lib/db/db";
import { markRemoved, upsertEndpoints } from "@/lib/db/endpoints";
import { putImage, saveScanSuccess } from "@/lib/db/scans";
import { finishSyncRun, startSyncRun } from "@/lib/db/syncRuns";
import type { EndpointRecord } from "@/lib/types";
import { dtApi, pushInventory } from "@/worker/dtrack/push";
import { cyclonedxFile } from "@/worker/scan/image";
import { fakeDt } from "../helpers/fakeDt";

const T0 = "2026-11-20T00:00:00.000Z";
const GRAFANA = "docker.io/grafana/grafana:11.2.0";
const NGINX = "docker.io/library/nginx:1.27";

function rec(key: string, o: Partial<EndpointRecord> = {}): EndpointRecord {
  const host = key.split("/").pop()!;
  return {
    key,
    cluster: "tiger",
    namespace: "osg",
    sourceKind: "Ingress",
    sourceName: "x",
    sourcePath: "manifests/production",
    type: "http",
    address: `https://${host}`,
    detail: { hosts: [host], paths: ["/"], ports: [], tls: true },
    backend: { services: [], workloads: [] },
    primaryImage: GRAFANA,
    notes: [],
    contextHash: "h",
    ...o,
  };
}

let db: DB;
let sbomDir: string;
let dt: ReturnType<typeof fakeDt>;

/** The inventory after a sync: these endpoints, and nothing else. */
function sync(records: EndpointRecord[], commit = "abc123") {
  const run = startSyncRun(db, commit, "cfg", T0);
  upsertEndpoints(db, records, T0);
  markRemoved(db, records.map((r) => r.key), [], T0);
  finishSyncRun(db, run, { status: "ok", rootsOk: 1, rootsFailed: 0 }, T0);
}

function scan(key: string, summary: string) {
  const id = (db.prepare("SELECT id FROM endpoints WHERE key=?").get(key) as { id: number }).id;
  saveScanSuccess(
    db,
    id,
    {
      model: "qwen3",
      contextHash: "h",
      digests: {},
      output: {
        summary,
        components: [{ container: "grafana", name: "grafana", displayName: "Grafana", version: "11.2.0", role: "server", evidence: "binary", confidence: "high", unverified: false }],
      },
      startedAt: T0,
      finishedAt: T0,
    },
    86_400_000,
  );
}

const push = (signal?: AbortSignal) => pushInventory(db, { dt: dtApi("http://dt:8080", dt.apiKey, dt.fetch), sbomDir, signal });
const bomsFor = (name: string) => dt.boms.filter((b) => dt.projects.find((p) => p.uuid === b.project)?.name === name);

beforeEach(() => {
  db = openDb(":memory:");
  sbomDir = fs.mkdtempSync(path.join(os.tmpdir(), "sboms-"));
  dt = fakeDt({ rules: [{ name: "Worklist: weekday digest" }] });
});

describe("pushInventory", () => {
  test("nothing to push before the first sync", async () => {
    expect(await push()).toBeNull();
    expect(dt.calls).toEqual([]);
  });

  test("first push: cluster -> namespace -> one project per endpoint, each with properties and a BOM", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })]);
    scan("tiger/osg/Ingress/a/a.org", "Grafana dashboards.");
    const r = await push();
    expect(r).toMatchObject({ endpoints: 2, pushed: 2, unchanged: 0, failed: 0, retired: 0 });
    expect(dt.containers()).toEqual(["https://a.org@11.2.0", "https://b.org@1.27"]);
    const cluster = dt.project("tiger")!;
    const ns = dt.project("tiger/osg")!;
    expect(ns.parent).toBe(cluster.uuid);
    const a = dt.project("https://a.org")!;
    expect(a).toMatchObject({ parent: ns.uuid, isLatest: true, active: true, description: "Grafana dashboards." });
    expect(a.tags).toContain("scanned");
    expect(a.properties.get("summary")).toBe("Grafana dashboards.");
    expect(a.properties.get("endpoint")).toBe("tiger/osg/Ingress/a/a.org");
    expect(bomsFor("https://a.org")).toHaveLength(1);
    expect(dt.rules![0].projects).toEqual([cluster.uuid]); // the digest covers the cluster
  });

  test("the API key goes in X-Api-Key; a wrong key fails the run", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    await expect(pushInventory(db, { dt: dtApi("http://dt:8080", "wrong", dt.fetch), sbomDir })).rejects.toThrow(/401/);
  });

  test("a second push with nothing changed writes nothing", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })]);
    await push();
    const before = dt.calls.length;
    expect(await push()).toMatchObject({ pushed: 0, unchanged: 2 });
    expect(dt.calls.slice(before).filter((c) => !c.startsWith("GET"))).toEqual([]);
    expect(dt.boms).toHaveLength(2);
  });

  test("only the endpoint whose data changed is pushed again", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })]);
    await push();
    scan("tiger/osg/Ingress/a/a.org", "Now scanned.");
    expect(await push()).toMatchObject({ pushed: 1, unchanged: 1 });
    expect(bomsFor("https://a.org")).toHaveLength(2);
    expect(bomsFor("https://b.org")).toHaveLength(1);
    expect(dt.project("https://a.org")!.properties.get("summary")).toBe("Now scanned.");
  });

  test("the image's CycloneDX SBOM from the scan goes into the BOM", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    putImage(db, GRAFANA, "sha256:abc", T0);
    fs.writeFileSync(
      cyclonedxFile(sbomDir, "sha256:abc"),
      JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ type: "library", name: "openssl", version: "3.0.1", purl: "pkg:apk/alpine/openssl@3.0.1" }] }),
    );
    await push();
    const a = dt.project("https://a.org")!;
    expect(a.tags).toContain("sbom:syft");
    expect(a.properties.get("digest")).toBe("sha256:abc");
    const bom = bomsFor("https://a.org")[0].bom as { components: { name: string }[] };
    expect(bom.components.map((c) => c.name)).toContain("openssl");
  });

  test("a new image: the old version stays as an inactive version; the new one is the latest", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    await push();
    sync([rec("tiger/osg/Ingress/a/a.org", { primaryImage: "docker.io/grafana/grafana:11.3.0" })], "def456");
    await push();
    expect(dt.containers()).toEqual(["https://a.org@11.2.0 (inactive)", "https://a.org@11.3.0"]);
    expect(dt.project("https://a.org", "11.3.0")!.isLatest).toBe(true);
  });

  test("an endpoint gone from the inventory is set inactive, and comes back when it returns", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })]);
    await push();
    sync([rec("tiger/osg/Ingress/a/a.org")], "def456");
    expect(await push()).toMatchObject({ retired: 1, unchanged: 1 });
    expect(dt.containers()).toEqual(["https://a.org@11.2.0", "https://b.org@1.27 (inactive)"]);
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })], "ghi789");
    expect(await push()).toMatchObject({ pushed: 1, unchanged: 1 });
    expect(dt.containers()).toEqual(["https://a.org@11.2.0", "https://b.org@1.27"]);
  });

  test("a project deleted in Dependency-Track is created again", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    await push();
    dt.remove(dt.project("https://a.org")!.uuid);
    expect(await push()).toMatchObject({ pushed: 1 });
    expect(dt.containers()).toEqual(["https://a.org@11.2.0"]);
  });

  test("without permission to read notification rules, the digest step is skipped quietly", async () => {
    dt = fakeDt({ rules: "forbidden" });
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    expect(await push()).toMatchObject({ pushed: 1, failed: 0 });
  });

  test("a tag that moves back and forth between two images keeps every old image, without name clashes", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    for (const digest of ["sha256:aaa", "sha256:bbb", "sha256:aaa", "sha256:bbb"]) {
      putImage(db, GRAFANA, digest, T0);
      expect(await push()).toMatchObject({ pushed: 1, failed: 0 });
    }
    expect(dt.containers()).toEqual([
      "https://a.org@11.2.0",
      "https://a.org@11.2.0 (aaa) (inactive)",
      "https://a.org@11.2.0 (aaa) 2 (inactive)",
      "https://a.org@11.2.0 (bbb) (inactive)",
    ]);
    expect(dt.project("https://a.org", "11.2.0")!.properties.get("digest")).toBe("sha256:bbb");
  });

  test("an endpoint whose upload failed is pushed again next time", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })]);
    dt.failBoms(true);
    expect(await push()).toMatchObject({ pushed: 0, failed: 2 });
    dt.failBoms(false);
    expect(await push()).toMatchObject({ pushed: 2, unchanged: 0, failed: 0 });
    expect(dt.boms).toHaveLength(2);
  });

  test("five endpoints failing in a row end the run (DT is probably down)", async () => {
    sync(["a", "b", "c", "d", "e", "f"].map((h) => rec(`tiger/osg/Ingress/${h}/${h}.org`)));
    dt.failBoms(true);
    await expect(push()).rejects.toThrow(/5 endpoints in a row failed/);
  });

  test("projects the inventory did not create are left alone, even with a cluster tag", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org")]);
    await push();
    dt.projects.push({ uuid: "foreign", name: "someone-elses-app", classifier: "APPLICATION", active: true, isLatest: true, tags: ["cluster:tiger"], properties: new Map() });
    await push();
    expect(dt.project("someone-elses-app")!.active).toBe(true);
    expect(dt.project("tiger")!.active).toBe(true);
    expect(dt.project("tiger/osg")!.active).toBe(true);
  });

  test("more endpoints than one page of DT's project list", async () => {
    sync(Array.from({ length: 105 }, (_, i) => rec(`tiger/osg/Ingress/e${i}/e${i}.org`)));
    expect(await push()).toMatchObject({ pushed: 105 });
    expect(await push()).toMatchObject({ pushed: 0, unchanged: 105, retired: 0 });
  });

  test("stopped mid-run: nothing is set inactive", async () => {
    sync([rec("tiger/osg/Ingress/a/a.org"), rec("tiger/osg/Ingress/b/b.org", { primaryImage: NGINX })]);
    await push();
    sync([rec("tiger/osg/Ingress/a/a.org", { primaryImage: "docker.io/grafana/grafana:11.3.0" })], "def456");
    const ac = new AbortController();
    ac.abort();
    expect(await push(ac.signal)).toMatchObject({ aborted: true, retired: 0 });
    expect(dt.containers()).toContain("https://b.org@1.27");
  });
});
