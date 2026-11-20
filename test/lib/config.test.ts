import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";
import { ConfigError, loadConfig, loadEnv, parseConfig, parseDuration } from "@/lib/config";

const YAML_OK = `
repo: { url: ssh://git@github.com/example/r.git, branch: master }
entrypoints:
  - { cluster: tiger, namespace: osg, path: manifests/production }
  - { cluster: river, namespace: osg-prod, path: manifests/river/production, enabled: false, note: dead }
kubeconfigs: { geddes-kubeconfig: geddes }
helmRepositories: [{ name: jupyterhub, url: "https://jupyterhub.github.io/helm-chart/" }]
`;

describe("parseConfig", () => {
  test("parses config with defaults", () => {
    const c = parseConfig(YAML_OK);
    expect(c.repo).toEqual({ url: "ssh://git@github.com/example/r.git", branch: "master" });
    expect(c.entrypoints[0]).toEqual({
      cluster: "tiger",
      namespace: "osg",
      path: "manifests/production",
      enabled: true,
    });
    expect(c.entrypoints[1]).toEqual({
      cluster: "river",
      namespace: "osg-prod",
      path: "manifests/river/production",
      enabled: false,
      note: "dead",
    });
    expect(c.kubeconfigs["geddes-kubeconfig"]).toBe("geddes");
    expect(c.helmRepositories).toEqual([
      { name: "jupyterhub", url: "https://jupyterhub.github.io/helm-chart/" },
    ]);
  });

  test("missing optional sections default to empty", () => {
    const c = parseConfig(`repo: {url: x, branch: main}\nentrypoints: [{cluster: a, namespace: b, path: c}]`);
    expect(c.kubeconfigs).toEqual({});
    expect(c.helmRepositories).toEqual([]);
  });

  test("branch defaults to master", () => {
    const c = parseConfig(`repo: {url: x}\nentrypoints: []`);
    expect(c.repo.branch).toBe("master");
  });

  test("names the bad field", () => {
    expect(() =>
      parseConfig(`repo: {url: x, branch: m}\nentrypoints: [{cluster: a, namespace: b}]`),
    ).toThrow(/entrypoints\[0\]\.path/);
    expect(() => parseConfig(`entrypoints: []`)).toThrow(/repo\.url/);
    expect(() => parseConfig(`repo: {url: x}\nentrypoints: []\nhelmRepositories: [{name: a}]`)).toThrow(
      /helmRepositories\[0\]\.url/,
    );
    expect(() => parseConfig(`repo: {url: x}\nentrypoints: []`)).not.toThrow();
    expect(() => parseConfig(`repo: {url: x}\nentrypoints: []`)).not.toThrow(ConfigError);
  });
});

describe("loadConfig", () => {
  test("hash follows content", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cfg-"));
    const a = path.join(dir, "a.yaml");
    const b = path.join(dir, "b.yaml");
    const c = path.join(dir, "c.yaml");
    fs.writeFileSync(a, YAML_OK);
    fs.writeFileSync(b, YAML_OK);
    fs.writeFileSync(c, YAML_OK + "\n# changed\n");
    const ra = loadConfig(a);
    expect(ra.config.entrypoints).toHaveLength(2);
    expect(ra.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(loadConfig(b).hash).toBe(ra.hash);
    expect(loadConfig(c).hash).not.toBe(ra.hash);
  });
});

describe("parseDuration", () => {
  test("units", () => {
    expect(parseDuration("90s")).toBe(90_000);
    expect(parseDuration("10m")).toBe(600_000);
    expect(parseDuration("1h")).toBe(3_600_000);
    expect(parseDuration("7d")).toBe(604_800_000);
  });
  test("rejects garbage", () => {
    expect(() => parseDuration("ten")).toThrow(ConfigError);
    expect(() => parseDuration("5")).toThrow(ConfigError);
  });
});

describe("loadEnv", () => {
  test("defaults", () => {
    const e = loadEnv({ INVENTORY_CONFIG: "/c.yaml" });
    expect(e).toMatchObject({
      inventoryConfig: "/c.yaml",
      syncIntervalMs: 600_000,
      scanIntervalMs: 300_000,
      rescanAfterMs: 604_800_000,
      nrpApiBase: "https://ellm.nrp-nautilus.io/v1",
      dbPath: "data/inventory.db",
      workDir: "work",
    });
    expect(e.nrpModel).toBeUndefined();
    expect(e.nrpApiKey).toBeUndefined();
  });

  test("overrides", () => {
    const e = loadEnv({
      INVENTORY_CONFIG: "/c.yaml",
      SYNC_INTERVAL: "1m",
      SCAN_INTERVAL: "10s",
      RESCAN_AFTER: "1d",
      NRP_MODEL: "qwen3",
      NRP_API_KEY: "k",
      REPO_PATH: "/repo",
      GIT_SSH_KEY_PATH: "/key",
      REGISTRY_AUTH: "/auth/config.json",
      DB_PATH: "/data/x.db",
      WORK_DIR: "/w",
    });
    expect(e).toMatchObject({
      syncIntervalMs: 60_000,
      scanIntervalMs: 10_000,
      rescanAfterMs: 86_400_000,
      nrpModel: "qwen3",
      nrpApiKey: "k",
      repoPath: "/repo",
      gitSshKeyPath: "/key",
      registryAuth: "/auth/config.json",
      dbPath: "/data/x.db",
      workDir: "/w",
    });
  });

  test("requires INVENTORY_CONFIG", () => {
    expect(() => loadEnv({})).toThrow(/INVENTORY_CONFIG/);
  });

  test("Dependency-Track push is off unless both DT_URL and DT_API_KEY are set; hourly by default", () => {
    expect(loadEnv({ INVENTORY_CONFIG: "/c.yaml" }).dependencyTrack).toBeUndefined();
    expect(loadEnv({ INVENTORY_CONFIG: "/c.yaml", DT_URL: "http://dt:8080" }).dependencyTrack).toBeUndefined();
    expect(loadEnv({ INVENTORY_CONFIG: "/c.yaml", DT_URL: "http://dt:8080/", DT_API_KEY: "odt_x" }).dependencyTrack).toEqual({
      url: "http://dt:8080",
      apiKey: "odt_x",
      intervalMs: 3_600_000,
    });
    expect(
      loadEnv({ INVENTORY_CONFIG: "/c.yaml", DT_URL: "http://dt:8080", DT_API_KEY: "odt_x", DT_PUSH_INTERVAL: "15m" }).dependencyTrack
        ?.intervalMs,
    ).toBe(900_000);
  });

  test("CycloneDX SBOMs are kept under WORK_DIR", () => {
    expect(loadEnv({ INVENTORY_CONFIG: "/c.yaml", WORK_DIR: "/data/work" }).sbomDir).toBe("/data/work/sboms");
  });
});
