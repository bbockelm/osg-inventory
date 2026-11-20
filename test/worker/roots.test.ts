import path from "node:path";
import { describe, expect, test } from "vitest";
import { loadConfig } from "@/lib/config";
import type { InventoryConfig } from "@/lib/types";
import { kustomizeBuild } from "@/worker/render/kustomize";
import { renderAll, sameRepo, type HelmContext, type RenderDeps } from "@/worker/render/roots";

const FIXTURE = path.resolve(__dirname, "../fixtures/repo");
const CFG = loadConfig(path.resolve(__dirname, "../fixtures/inventory.yaml")).config;

function deps(helmCalls: HelmContext[] = []): RenderDeps {
  return {
    kustomizeBuild: (p) => kustomizeBuild(FIXTURE, p),
    renderHelmRelease: async (_hr, ctx) => {
      helmCalls.push(ctx);
      return { objects: [], notes: ["postRenderers skipped"] };
    },
  };
}

describe("sameRepo", () => {
  test("normalizes ssh, https and scp forms", () => {
    const a = "ssh://git@github.com/opensciencegrid/tiger-osg-config.git";
    expect(sameRepo(a, "https://github.com/opensciencegrid/tiger-osg-config")).toBe(true);
    expect(sameRepo(a, "git@github.com:opensciencegrid/tiger-osg-config.git")).toBe(true);
    expect(sameRepo(a, "https://github.com/OpenScienceGrid/tiger-osg-config/")).toBe(true);
    expect(sameRepo(a, "https://github.com/example/elsewhere")).toBe(false);
  });
});

describe("kustomizeBuild", () => {
  test("renders a root through a symlink", async () => {
    const objs = await kustomizeBuild(FIXTURE, "manifests/tiger/osg");
    expect(objs.map((o) => `${o.kind}/${o.metadata.name}`).sort()).toEqual([
      "ConfigMap/web-conf",
      "Deployment/collector",
      "Deployment/web",
      "Ingress/web",
      "Service/collector",
      "Service/web",
    ]);
  });

  test("empty kustomization fails", async () => {
    await expect(kustomizeBuild(FIXTURE, "manifests/tiger/empty")).rejects.toThrow();
  });
});

describe("renderAll", () => {
  test("entry points, hop to edge/svc, helm dispatch, errors", async () => {
    const helmCalls: HelmContext[] = [];
    const r = await renderAll(FIXTURE, CFG, deps(helmCalls));
    expect(r.roots.map((x) => `${x.cluster}/${x.namespace}/${x.origin}/${x.status}`).sort()).toEqual([
      "edge/svc/flux-kustomization/ok",
      "edge/svc/helmrelease/ok",
      "tiger/empty/entrypoint/failed",
      "tiger/osg/entrypoint/ok",
      "tiger/remote-prod/entrypoint/ok",
    ]);
    const hop = r.roots.find((x) => x.origin === "flux-kustomization")!;
    expect(hop).toMatchObject({ path: "manifests/edge/svc", parent: "manifests/tiger/remote-prod" });

    expect(r.objects.find((o) => o.obj.metadata.name === "origin")).toMatchObject({
      cluster: "edge",
      namespace: "svc",
      rootPath: "manifests/edge/svc",
    });
    expect(r.objects.find((o) => o.obj.kind === "Ingress")).toMatchObject({
      cluster: "tiger",
      namespace: "osg",
      rootPath: "manifests/tiger/osg",
    });
    expect(helmCalls).toHaveLength(1);
    expect(helmCalls[0]).toMatchObject({ cluster: "edge", namespace: "svc" });
    expect(helmCalls[0].repoObjects.some((o) => o.kind === "GitRepository")).toBe(true);

    expect(r.errors.map((e) => e.stage).sort()).toEqual(["hop", "kustomize"]);
    expect(r.errors.find((e) => e.stage === "hop")!.message).toMatch(/not followed: https:\/\/github.com\/example\/elsewhere/);
    expect(r.rootNotes["helmrelease:remote-prod/cache"]).toEqual(["postRenderers skipped"]);
  });

  test("an entry point that is also a hop target renders once", async () => {
    const cfg: InventoryConfig = {
      ...CFG,
      entrypoints: [...CFG.entrypoints, { cluster: "edge", namespace: "svc", path: "manifests/edge/svc", enabled: true }],
    };
    const r = await renderAll(FIXTURE, cfg, deps());
    expect(r.roots.filter((x) => x.path === "manifests/edge/svc")).toHaveLength(1);
    expect(r.objects.filter((o) => o.obj.metadata.name === "origin")).toHaveLength(1);
  });

  test("disabled entry points are skipped", async () => {
    const cfg: InventoryConfig = {
      ...CFG,
      entrypoints: CFG.entrypoints.map((e) => (e.namespace === "empty" ? { ...e, enabled: false } : e)),
    };
    const r = await renderAll(FIXTURE, cfg, deps());
    expect(r.roots.some((x) => x.namespace === "empty")).toBe(false);
    expect(r.errors.map((e) => e.stage)).toEqual(["hop"]);
  });

  test("unmapped kubeConfig → cluster unknown:<name> and a hop error", async () => {
    const r = await renderAll(FIXTURE, { ...CFG, kubeconfigs: {} }, deps());
    expect(r.objects.find((o) => o.obj.metadata.name === "origin")!.cluster).toBe("unknown:edge-kubeconfig");
    expect(r.errors.filter((e) => e.stage === "hop").map((e) => e.message)).toEqual(
      expect.arrayContaining([expect.stringMatching(/kubeConfig secret edge-kubeconfig is not mapped/)]),
    );
  });

  test("paths that escape the repository are refused", async () => {
    const calls: string[] = [];
    const cfg: InventoryConfig = {
      ...CFG,
      entrypoints: [{ cluster: "tiger", namespace: "x", path: "../../etc", enabled: true }],
    };
    const r = await renderAll(FIXTURE, cfg, {
      ...deps(),
      kustomizeBuild: async (p) => {
        calls.push(p);
        return [];
      },
    });
    expect(calls).toEqual([]);
    expect(r.roots[0].status).toBe("failed");
    expect(r.errors[0]).toMatchObject({ stage: "kustomize", message: expect.stringMatching(/outside the repository/) });
  });

  test("helm renderer errors become helm render errors and a failed root", async () => {
    const r = await renderAll(FIXTURE, CFG, {
      ...deps(),
      renderHelmRelease: async () => {
        throw new Error("no such chart");
      },
    });
    expect(r.roots.find((x) => x.origin === "helmrelease")!.status).toBe("failed");
    expect(r.errors.find((e) => e.stage === "helm")).toMatchObject({
      path: "helmrelease:remote-prod/cache",
      object: "HelmRelease/cache",
      message: expect.stringMatching(/no such chart/),
    });
  });
});
