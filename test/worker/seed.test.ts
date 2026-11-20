import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";
import YAML from "yaml";
import { parseConfig } from "@/lib/config";
import {
  DEFAULT_CLUSTERS,
  DEFAULT_HELM_REPOSITORIES,
  mapKubeconfigName,
  renderSeedConfig,
  seedEntrypoints,
  seedKubeconfigs,
} from "@/worker/render/seed";

const FIXTURE = path.resolve(__dirname, "../fixtures/repo");

describe("seedEntrypoints", () => {
  test("fixture: symlinked root kept, namespace from kustomization, empty disabled", () => {
    const e = seedEntrypoints(FIXTURE, ["tiger", "edge"]);
    expect(e).toContainEqual({ cluster: "tiger", namespace: "osg", path: "manifests/tiger/osg", enabled: true });
    expect(e).toContainEqual({ cluster: "tiger", namespace: "remote-prod", path: "manifests/tiger/remote-prod", enabled: true });
    expect(e).toContainEqual({
      cluster: "tiger",
      namespace: "empty",
      path: "manifests/tiger/empty",
      enabled: false,
      note: "empty kustomization",
    });
    expect(e.filter((x) => x.cluster === "edge")).toEqual([
      { cluster: "edge", namespace: "svc", path: "manifests/edge/svc", enabled: true },
    ]);
  });

  test("symlinks to the same directory within a cluster collapse to the one named like the namespace", () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), "seed-"));
    const river = path.join(repo, "manifests/river");
    fs.mkdirSync(path.join(river, "production"), { recursive: true });
    fs.writeFileSync(path.join(river, "production/kustomization.yaml"), "namespace: osg-prod\nresources: []\n");
    fs.symlinkSync("production", path.join(river, "osg-prod"));
    fs.mkdirSync(path.join(river, "development"), { recursive: true });
    fs.writeFileSync(path.join(river, "development/kustomization.yaml"), "namespace: osg-dev\nresources: []\n");
    fs.symlinkSync("development", path.join(river, "devlink"));
    fs.mkdirSync(path.join(river, "no-kustomization"));
    expect(seedEntrypoints(repo, ["river", "missing-cluster"])).toEqual([
      { cluster: "river", namespace: "osg-dev", path: "manifests/river/development", enabled: true },
      { cluster: "river", namespace: "osg-prod", path: "manifests/river/osg-prod", enabled: true },
    ]);
  });
});

describe("kubeconfigs", () => {
  test("mapping rule", () => {
    expect(mapKubeconfigName("osg-services-nautilus-kubeconfig")).toBe("nautilus");
    expect(mapKubeconfigName("nautilus-kubeconfig")).toBe("nautilus");
    expect(mapKubeconfigName("path-tacc-kubeconfig")).toBe("path-tacc");
    expect(mapKubeconfigName("geddes-kubeconfig")).toBe("geddes");
  });

  test("collected from the repo", () => {
    expect(seedKubeconfigs(FIXTURE)).toEqual({ "edge-kubeconfig": "edge" });
  });
});

describe("defaults", () => {
  test("helm repositories from tiger-cluster-config", () => {
    expect(DEFAULT_HELM_REPOSITORIES.map((r) => r.name)).toEqual(
      expect.arrayContaining(["jupyterhub", "harbor", "harbor-osg", "harbor-osg-htc", "harbor-pelican", "dex-k8s-authenticator", "binderhub-service"]),
    );
    expect(DEFAULT_CLUSTERS).toContain("tiger");
    expect(DEFAULT_CLUSTERS).toHaveLength(12);
  });

  test("rendered seed config parses and round-trips", () => {
    const text = renderSeedConfig(FIXTURE, "ssh://git@github.com/example/fixture-repo.git", ["tiger", "edge"]);
    const cfg = parseConfig(text);
    expect(cfg.repo).toEqual({ url: "ssh://git@github.com/example/fixture-repo.git", branch: "master" });
    expect(cfg.entrypoints).toHaveLength(4);
    expect(cfg.kubeconfigs).toEqual({ "edge-kubeconfig": "edge" });
    expect(cfg.helmRepositories.length).toBe(DEFAULT_HELM_REPOSITORIES.length);
    expect(YAML.parse(text)).toBeTruthy();
    expect(text.startsWith("#")).toBe(true);
  });
});
