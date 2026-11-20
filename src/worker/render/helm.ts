import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import type { InventoryConfig, K8sObject } from "@/lib/types";
import { run } from "../exec";
import { parseManifests } from "./kustomize";
import type { RenderDeps } from "./roots";

export type ChartSource =
  | { kind: "http"; repoUrl: string; chart: string; version?: string }
  | { kind: "oci"; ref: string; version?: string };

/** Kubernetes version passed to `helm template` so charts with kubeVersion constraints render. */
const KUBE_VERSION = "1.31.0";

function cleanVersion(v: unknown): string | undefined {
  if (typeof v !== "string" || v.trim() === "" || v.trim() === "*") return undefined;
  return v.trim();
}

export function resolveChartSource(
  hr: K8sObject,
  repoObjects: K8sObject[],
  cfg: InventoryConfig,
): ChartSource | { error: string } {
  const hrNs = hr.metadata.namespace;

  const chartRef = hr.spec?.chartRef;
  if (chartRef) {
    const ns = chartRef.namespace ?? hrNs;
    const oci = repoObjects.find(
      (o) =>
        o.kind === "OCIRepository" &&
        o.metadata.name === chartRef.name &&
        (o.metadata.namespace === undefined || o.metadata.namespace === ns),
    );
    if (!oci?.spec?.url) return { error: `OCIRepository ${chartRef.name} not found` };
    const version = cleanVersion(oci.spec.ref?.tag) ?? cleanVersion(oci.spec.ref?.semver);
    return version ? { kind: "oci", ref: oci.spec.url, version } : { kind: "oci", ref: oci.spec.url };
  }

  const cs = hr.spec?.chart?.spec;
  if (!cs?.chart) return { error: "HelmRelease has neither spec.chart.spec.chart nor spec.chartRef" };
  const ref = cs.sourceRef ?? {};
  if (ref.kind && ref.kind !== "HelmRepository") {
    return { error: `chart source kind ${ref.kind} is not supported` };
  }
  const ns = ref.namespace ?? hrNs;
  const version = cleanVersion(cs.version);

  let url: string | undefined;
  let isOci = false;
  const rendered = repoObjects.find(
    (o) =>
      o.kind === "HelmRepository" &&
      o.metadata.name === ref.name &&
      (o.metadata.namespace === undefined || o.metadata.namespace === ns),
  );
  if (rendered?.spec?.url) {
    url = rendered.spec.url;
    isOci = rendered.spec.type === "oci";
  } else {
    const fromCfg = cfg.helmRepositories.find((r) => r.name === ref.name && (!r.namespace || r.namespace === ns));
    url = fromCfg?.url;
  }
  if (!url) return { error: `HelmRepository ${ref.name} (namespace ${ns ?? "?"}) not found in render or config` };
  if (isOci || url.startsWith("oci://")) {
    const base = url.replace(/\/+$/, "");
    return version ? { kind: "oci", ref: `${base}/${cs.chart}`, version } : { kind: "oci", ref: `${base}/${cs.chart}` };
  }
  return version ? { kind: "http", repoUrl: url, chart: cs.chart, version } : { kind: "http", repoUrl: url, chart: cs.chart };
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function deepMerge(base: Record<string, unknown>, over: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(over)) {
    out[k] = isPlainObject(v) && isPlainObject(out[k]) ? deepMerge(out[k] as Record<string, unknown>, v) : v;
  }
  return out;
}

export function collectValues(hr: K8sObject, repoObjects: K8sObject[]): { values: Record<string, unknown>; notes: string[] } {
  const notes: string[] = [];
  let values: Record<string, unknown> = {};
  const ns = hr.metadata.namespace;
  for (const vf of (hr.spec?.valuesFrom ?? []) as { kind: string; name: string; valuesKey?: string; targetPath?: string }[]) {
    if (vf.kind === "Secret") {
      notes.push(`valuesFrom Secret ${vf.name} skipped`);
      continue;
    }
    if (vf.kind !== "ConfigMap") {
      notes.push(`valuesFrom ${vf.kind} ${vf.name} skipped`);
      continue;
    }
    const cmObj = repoObjects.find(
      (o) =>
        o.kind === "ConfigMap" &&
        o.metadata.name === vf.name &&
        (o.metadata.namespace === undefined || ns === undefined || o.metadata.namespace === ns),
    );
    const text = cmObj?.data?.[vf.valuesKey ?? "values.yaml"];
    if (text === undefined) {
      notes.push(`valuesFrom ConfigMap ${vf.name} not found`);
      continue;
    }
    if (vf.targetPath) {
      notes.push(`valuesFrom ConfigMap ${vf.name} targetPath skipped`);
      continue;
    }
    const parsed: unknown = YAML.parse(text);
    if (isPlainObject(parsed)) values = deepMerge(values, parsed);
  }
  if (isPlainObject(hr.spec?.values)) values = deepMerge(values, hr.spec.values);
  return { values, notes };
}

/** helm v4 prints OCI pull messages ("Pulled:", "Digest:", warnings) on stdout before the manifests. */
export function helmManifestText(stdout: string): string {
  const lines = stdout.split("\n");
  const start = lines.findIndex((l) => /^---\s*$/.test(l) || l.startsWith("# Source:") || l.startsWith("apiVersion:"));
  return start <= 0 ? stdout : lines.slice(start).join("\n");
}

export function makeHelmRenderer(opts: { cacheDir: string; helmBin?: string }): RenderDeps["renderHelmRelease"] {
  const helm = opts.helmBin ?? process.env.HELM_BIN ?? "helm";
  return async (hr, ctx) => {
    const src = resolveChartSource(hr, ctx.repoObjects, ctx.config);
    if ("error" in src) throw new Error(src.error);
    const { values, notes } = collectValues(hr, ctx.repoObjects);
    if (hr.spec?.postRenderers) notes.push("postRenderers skipped");

    const target: string | undefined = hr.spec?.targetNamespace;
    const release: string = hr.spec?.releaseName ?? (target ? `${target}-${hr.metadata.name}` : hr.metadata.name);

    fs.mkdirSync(opts.cacheDir, { recursive: true });
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "helmvals-"));
    try {
      const valuesFile = path.join(tmp, "values.yaml");
      fs.writeFileSync(valuesFile, YAML.stringify(values));
      const args = ["template", release];
      if (src.kind === "http") args.push(src.chart, "--repo", src.repoUrl);
      else args.push(src.ref);
      if (src.version) args.push("--version", src.version);
      args.push("--namespace", ctx.namespace, "--kube-version", KUBE_VERSION, "-f", valuesFile);
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HELM_CACHE_HOME: path.join(opts.cacheDir, "cache"),
        HELM_CONFIG_HOME: path.join(opts.cacheDir, "config"),
        HELM_DATA_HOME: path.join(opts.cacheDir, "data"),
      };
      const { stdout } = await run(helm, args, { env, timeoutMs: 5 * 60_000 });
      return { objects: parseManifests(helmManifestText(stdout)), notes };
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  };
}
