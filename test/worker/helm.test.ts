import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import type { InventoryConfig, K8sObject } from "@/lib/types";
import { collectValues, helmManifestText, makeHelmRenderer, resolveChartSource } from "@/worker/render/helm";
import { parseManifests } from "@/worker/render/kustomize";

const CFG: InventoryConfig = {
  repo: { url: "ssh://git@github.com/example/fixture-repo.git", branch: "master" },
  entrypoints: [],
  kubeconfigs: {},
  helmRepositories: [],
};

function cfgWith(...repos: InventoryConfig["helmRepositories"]): InventoryConfig {
  return { ...CFG, helmRepositories: repos };
}

function hr(sourceName: string, extra: Record<string, unknown> = {}): K8sObject {
  return {
    apiVersion: "helm.toolkit.fluxcd.io/v2",
    kind: "HelmRelease",
    metadata: { name: "cache", namespace: "ns" },
    spec: {
      chart: { spec: { chart: "pelican-cache", version: "0.1.0", sourceRef: { kind: "HelmRepository", name: sourceName } } },
      ...extra,
    },
  };
}

function helmRepo(name: string, namespace: string, url: string, type?: string): K8sObject {
  return {
    apiVersion: "source.toolkit.fluxcd.io/v1",
    kind: "HelmRepository",
    metadata: { name, namespace },
    spec: { url, ...(type ? { type } : {}) },
  };
}

function cm(name: string, key: string, value: string): K8sObject {
  return { apiVersion: "v1", kind: "ConfigMap", metadata: { name, namespace: "ns" }, data: { [key]: value } };
}

describe("resolveChartSource", () => {
  test("rendered HelmRepository first", () => {
    expect(resolveChartSource(hr("charts"), [helmRepo("charts", "ns", "https://c.example/")], CFG)).toEqual({
      kind: "http",
      repoUrl: "https://c.example/",
      chart: "pelican-cache",
      version: "0.1.0",
    });
  });

  test("rendered HelmRepository in another namespace does not match an unqualified sourceRef", () => {
    expect(resolveChartSource(hr("charts"), [helmRepo("charts", "other", "https://c.example/")], CFG)).toEqual({
      error: expect.stringMatching(/HelmRepository charts/),
    });
  });

  test("config fallback (http and oci)", () => {
    expect(
      resolveChartSource(hr("jupyterhub"), [], cfgWith({ name: "jupyterhub", url: "https://jupyterhub.github.io/helm-chart/" })),
    ).toMatchObject({ kind: "http", repoUrl: "https://jupyterhub.github.io/helm-chart/" });
    expect(
      resolveChartSource(hr("harbor-pelican"), [], cfgWith({ name: "harbor-pelican", url: "oci://hub.opensciencegrid.org/pelican_platform" })),
    ).toEqual({ kind: "oci", ref: "oci://hub.opensciencegrid.org/pelican_platform/pelican-cache", version: "0.1.0" });
  });

  test("config entry with a namespace only matches that namespace", () => {
    expect(resolveChartSource(hr("x"), [], cfgWith({ name: "x", namespace: "elsewhere", url: "https://x/" }))).toHaveProperty("error");
    expect(resolveChartSource(hr("x"), [], cfgWith({ name: "x", namespace: "ns", url: "https://x/" }))).toHaveProperty("kind", "http");
  });

  test("HelmRepository with type oci", () => {
    expect(resolveChartSource(hr("h"), [helmRepo("h", "ns", "oci://r.example/charts", "oci")], CFG)).toEqual({
      kind: "oci",
      ref: "oci://r.example/charts/pelican-cache",
      version: "0.1.0",
    });
  });

  test("chartRef → OCIRepository", () => {
    const rel: K8sObject = {
      apiVersion: "helm.toolkit.fluxcd.io/v2",
      kind: "HelmRelease",
      metadata: { name: "x", namespace: "ns" },
      spec: { chartRef: { kind: "OCIRepository", name: "x" } },
    };
    const oci: K8sObject = {
      apiVersion: "source.toolkit.fluxcd.io/v1beta2",
      kind: "OCIRepository",
      metadata: { name: "x", namespace: "ns" },
      spec: { url: "oci://r/x", ref: { tag: "1.2.3" } },
    };
    expect(resolveChartSource(rel, [oci], CFG)).toEqual({ kind: "oci", ref: "oci://r/x", version: "1.2.3" });
  });

  test("missing source → error", () => {
    expect(resolveChartSource(hr("nope"), [], CFG)).toEqual({ error: expect.stringMatching(/HelmRepository nope/) });
  });
});

describe("helmManifestText", () => {
  test("drops the OCI pull preamble helm v4 prints on stdout", () => {
    const out = [
      "Pulled: hub.opensciencegrid.org/pelican_platform/pelican-cache:0.3.1",
      "Digest: sha256:fe6dad6d",
      "hub.opensciencegrid.org/pelican_platform/pelican-cache:0.3.1 contains an underscore.",
      "",
      "OCI artifact references (e.g. tags) do not support the plus sign (+).",
      "---",
      "# Source: pelican-cache/templates/deployment.yaml",
      "apiVersion: v1",
      "kind: ConfigMap",
      "metadata: {name: a}",
      "",
    ].join("\n");
    expect(parseManifests(helmManifestText(out)).map((o) => o.metadata.name)).toEqual(["a"]);
  });

  test("leaves normal output alone", () => {
    const out = "---\n# Source: x/templates/a.yaml\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n";
    expect(helmManifestText(out)).toBe(out);
    expect(helmManifestText("")).toBe("");
  });
});

describe("collectValues", () => {
  test("valuesFrom ConfigMaps merged in order, inline values win, Secrets noted", () => {
    const rel = hr("charts", {
      valuesFrom: [
        { kind: "ConfigMap", name: "v1" },
        { kind: "Secret", name: "s" },
        { kind: "ConfigMap", name: "v2", valuesKey: "custom.yaml" },
      ],
      values: { a: { b: 2 } },
    });
    const r = collectValues(rel, [cm("v1", "values.yaml", "a: {b: 1, c: 3}\nlist: [1]"), cm("v2", "custom.yaml", "list: [2]\nd: 4")]);
    expect(r.values).toEqual({ a: { b: 2, c: 3 }, list: [2], d: 4 });
    expect(r.notes).toEqual(["valuesFrom Secret s skipped"]);
  });

  test("missing ConfigMap is noted", () => {
    const r = collectValues(hr("charts", { valuesFrom: [{ kind: "ConfigMap", name: "gone" }] }), []);
    expect(r.values).toEqual({});
    expect(r.notes).toEqual(["valuesFrom ConfigMap gone not found"]);
  });
});

function hasBinary(bin: string): boolean {
  try {
    execFileSync(bin, ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

describe.runIf(hasBinary("helm"))("helm template against a local chart repo", () => {
  let tmp: string;
  let server: http.Server;
  let url: string;

  beforeAll(async () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "helmrepo-"));
    const repoDir = path.join(tmp, "repo");
    fs.mkdirSync(repoDir);
    execFileSync("helm", ["package", path.resolve(__dirname, "../fixtures/charts/pelican-cache"), "-d", repoDir], { stdio: "ignore" });
    server = http.createServer((req, res) => {
      const f = path.join(repoDir, path.basename(req.url ?? ""));
      if (fs.existsSync(f)) {
        res.writeHead(200);
        res.end(fs.readFileSync(f));
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    execFileSync("helm", ["repo", "index", repoDir, "--url", url], { stdio: "ignore" });
  });

  afterAll(() => {
    server?.close();
  });

  test("renders with values, release name from targetNamespace, and notes postRenderers", async () => {
    const render = makeHelmRenderer({ cacheDir: path.join(tmp, "cache") });
    const rel = hr("charts", {
      targetNamespace: "svc",
      values: { hostNetwork: true },
      postRenderers: [{ kustomize: { patches: [] } }],
    });
    const { objects, notes } = await render(rel, {
      cluster: "edge",
      namespace: "svc",
      repoObjects: [helmRepo("charts", "ns", url)],
      config: CFG,
    });
    const d = objects.find((o) => o.kind === "Deployment")!;
    expect(d.metadata.name).toBe("svc-cache");
    expect(d.spec.template.spec.hostNetwork).toBe(true);
    expect(notes).toEqual(["postRenderers skipped"]);
  });

  test("unresolvable source throws", async () => {
    const render = makeHelmRenderer({ cacheDir: path.join(tmp, "cache") });
    await expect(
      render(hr("nope"), { cluster: "edge", namespace: "svc", repoObjects: [], config: CFG }),
    ).rejects.toThrow(/HelmRepository nope/);
  });
});
