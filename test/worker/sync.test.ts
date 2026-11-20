import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { beforeEach, describe, expect, test } from "vitest";
import { loadConfig } from "@/lib/config";
import { openDb, type DB } from "@/lib/db/db";
import { rowToEndpoint } from "@/lib/db/endpoints";
import { getState } from "@/lib/db/syncRuns";
import type { EndpointRow, K8sObject } from "@/lib/types";
import { kustomizeBuild } from "@/worker/render/kustomize";
import type { RenderDeps } from "@/worker/render/roots";
import { runSync, type SyncDeps } from "@/worker/sync";

const FIXTURE = path.resolve(__dirname, "../fixtures/repo");
const CFG_PATH = path.resolve(__dirname, "../fixtures/inventory.yaml");

const CACHE_DEPLOYMENT: K8sObject = {
  apiVersion: "apps/v1",
  kind: "Deployment",
  metadata: { name: "cache" },
  spec: {
    selector: { matchLabels: { app: "cache" } },
    template: {
      metadata: { labels: { app: "cache" } },
      spec: {
        hostNetwork: true,
        containers: [
          {
            name: "pelican",
            image: "hub.example.org/pelican/cache:v7.10.2",
            ports: [{ containerPort: 8443 }],
            env: [{ name: "PELICAN_SERVER_HOSTNAME", value: "cache.example.org" }],
          },
        ],
      },
    },
  },
};

let repo: string;
let db: DB;
let commit: string;
let cfgPath: string;
let clock: number;

function deps(): SyncDeps {
  return {
    syncRepo: async () => ({ commit, repoPath: repo }),
    loadConfig: () => loadConfig(cfgPath),
    makeRenderDeps: (repoPath: string): RenderDeps => ({
      kustomizeBuild: (p) => kustomizeBuild(repoPath, p),
      renderHelmRelease: async () => ({ objects: [structuredClone(CACHE_DEPLOYMENT)], notes: ["postRenderers skipped"] }),
    }),
    now: () => new Date(clock),
  };
}

function keys(): string[] {
  return (db.prepare("SELECT key FROM endpoints WHERE removed_at IS NULL ORDER BY key").all() as { key: string }[]).map(
    (r) => r.key,
  );
}

function endpoint(key: string): EndpointRow {
  return rowToEndpoint(db.prepare("SELECT * FROM endpoints WHERE key=?").get(key));
}

beforeEach(() => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sync-"));
  repo = path.join(tmp, "repo");
  fs.cpSync(FIXTURE, repo, { recursive: true, verbatimSymlinks: true });
  cfgPath = path.join(tmp, "inventory.yaml");
  fs.copyFileSync(CFG_PATH, cfgPath);
  db = openDb(":memory:");
  commit = "c1";
  clock = Date.parse("2026-11-19T00:00:00Z");
});

describe("runSync", () => {
  test("fixture sync produces expected endpoints, errors and roots", async () => {
    const r = await runSync(db, deps());
    expect(r).toMatchObject({ skipped: false, commit: "c1", endpoints: 4, removed: 0 });
    expect(keys()).toEqual([
      "edge/svc/Deployment/cache",
      "edge/svc/Deployment/origin",
      "tiger/osg/Ingress/web/web.example.org",
      "tiger/osg/Service/collector",
    ]);
    expect(r.errors).toBe(2); // tiger/empty kustomize error + 'other' hop not followed

    const web = endpoint("tiger/osg/Ingress/web/web.example.org");
    expect(web).toMatchObject({
      primaryImage: "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0",
      sourcePath: "manifests/tiger/osg",
      address: "https://web.example.org",
      type: "http",
    });
    expect(web.notes).toEqual([]);
    const collector = endpoint("tiger/osg/Service/collector");
    expect(collector).toMatchObject({ address: "collector.example.org", primaryImage: "htcondor/mini:23.0", type: "loadbalancer" });
    const cache = endpoint("edge/svc/Deployment/cache");
    expect(cache).toMatchObject({ address: "cache.example.org", addressSource: "env:PELICAN_SERVER_HOSTNAME", type: "host" });
    expect(cache.notes).toContain("postRenderers skipped");
    expect(endpoint("edge/svc/Deployment/origin").address).toBe("origin-cert.example.org");

    const run = db.prepare("SELECT status, roots_ok, roots_failed, commit_sha FROM sync_runs").get();
    expect(run).toEqual({ status: "ok", roots_ok: 4, roots_failed: 1, commit_sha: "c1" });
    expect(db.prepare("SELECT count(*) c FROM render_errors").get()).toEqual({ c: 2 });
    expect(db.prepare("SELECT count(*) c FROM roots").get()).toEqual({ c: 5 });
    expect(getState(db, "repo_url")).toBe("ssh://git@github.com/example/fixture-repo.git");
  });

  test("same commit and config → skipped; config change → re-sync", async () => {
    await runSync(db, deps());
    expect((await runSync(db, deps())).skipped).toBe(true);
    fs.appendFileSync(cfgPath, "\n# touched\n");
    expect((await runSync(db, deps())).skipped).toBe(false);
  });

  test("a broken root keeps its endpoints, flagged stale", async () => {
    await runSync(db, deps());
    fs.writeFileSync(path.join(repo, "manifests/production/ingress.yaml"), "not: [yaml\n");
    commit = "c2";
    clock += 60_000;
    const r = await runSync(db, deps());
    expect(r.removed).toBe(0);
    const web = endpoint("tiger/osg/Ingress/web/web.example.org");
    expect(web.removedAt).toBeNull();
    expect(web.notes).toEqual(["stale: root failed to render at c2"]);
    expect(endpoint("tiger/osg/Service/collector").removedAt).toBeNull();
  });

  test("a broken parent root keeps the endpoints it reached through Flux hops and HelmReleases", async () => {
    await runSync(db, deps());
    fs.writeFileSync(path.join(repo, "manifests/tiger/remote-prod/sync.yaml"), "not: [yaml\n");
    commit = "c2";
    clock += 60_000;
    const r = await runSync(db, deps());
    expect(r.removed).toBe(0);
    for (const key of ["edge/svc/Deployment/origin", "edge/svc/Deployment/cache"]) {
      expect(endpoint(key).removedAt).toBeNull();
      expect(endpoint(key).notes).toContain("stale: root failed to render at c2");
    }
  });

  test("a sync with failed roots is retried after an hour even without a new commit", async () => {
    let helmUp = false;
    const flaky = (): SyncDeps => ({
      ...deps(),
      makeRenderDeps: (repoPath: string): RenderDeps => ({
        kustomizeBuild: (p) => kustomizeBuild(repoPath, p),
        renderHelmRelease: async () => {
          if (!helmUp) throw new Error("chart repo unreachable");
          return { objects: [structuredClone(CACHE_DEPLOYMENT)], notes: [] };
        },
      }),
    });
    await runSync(db, flaky());
    expect(keys()).not.toContain("edge/svc/Deployment/cache");
    helmUp = true;
    clock += 10 * 60_000;
    expect((await runSync(db, flaky())).skipped).toBe(true);
    clock += 60 * 60_000;
    expect((await runSync(db, flaky())).skipped).toBe(false);
    expect(keys()).toContain("edge/svc/Deployment/cache");
  });

  test("a removed object gets removed_at", async () => {
    await runSync(db, deps());
    fs.rmSync(path.join(repo, "manifests/production/collector.yaml"));
    fs.writeFileSync(
      path.join(repo, "manifests/production/kustomization.yaml"),
      "namespace: osg\nresources:\n  - ../base/web\n  - ingress.yaml\n",
    );
    commit = "c2";
    const r = await runSync(db, deps());
    expect(r.removed).toBe(1);
    expect(endpoint("tiger/osg/Service/collector").removedAt).not.toBeNull();
    expect(keys()).not.toContain("tiger/osg/Service/collector");
  });

  test("context change marks an endpoint for rescan", async () => {
    await runSync(db, deps());
    const cm = path.join(repo, "manifests/base/web/configmap.yaml");
    fs.writeFileSync(cm, fs.readFileSync(cm, "utf8").replace("listen 8080", "listen 8081"));
    commit = "c2";
    await runSync(db, deps());
    expect(endpoint("tiger/osg/Ingress/web/web.example.org").needsRescan).toBe(true);
    expect(endpoint("tiger/osg/Service/collector").needsRescan).toBe(false);
  });
});
