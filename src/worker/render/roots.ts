import fs from "node:fs";
import path from "node:path";
import type {
  InventoryConfig,
  K8sObject,
  Located,
  RenderError,
  RootOrigin,
  RootSummary,
} from "@/lib/types";

export interface HelmContext {
  cluster: string;
  namespace: string;
  repoObjects: K8sObject[];
  config: InventoryConfig;
}

export interface RenderDeps {
  kustomizeBuild(relPath: string): Promise<K8sObject[]>;
  renderHelmRelease(hr: K8sObject, ctx: HelmContext): Promise<{ objects: K8sObject[]; notes: string[] }>;
}

export interface RenderResult {
  roots: RootSummary[];
  objects: Located[];
  errors: RenderError[];
  rootNotes: Record<string, string[]>;
}

function normalizeRepoUrl(u: string): string {
  let s = u.trim().toLowerCase();
  s = s.replace(/^[a-z+]+:\/\//, ""); // scheme
  s = s.replace(/^[^@/]+@/, ""); // user@
  s = s.replace(/^([^/:]+):(?!\d)/, "$1/"); // scp-style host:path
  s = s.replace(/\/+$/, "").replace(/\.git$/, "");
  return s;
}

export function sameRepo(a: string, b: string): boolean {
  return normalizeRepoUrl(a) === normalizeRepoUrl(b);
}

export function isFluxKustomization(o: K8sObject): boolean {
  return o.kind === "Kustomization" && String(o.apiVersion).startsWith("kustomize.toolkit.fluxcd.io/");
}

export function isHelmRelease(o: K8sObject): boolean {
  return o.kind === "HelmRelease" && String(o.apiVersion).startsWith("helm.toolkit.fluxcd.io/");
}

function normalizeRepoPath(p: string): string {
  const n = path.posix.normalize(p.replace(/^\/+/, ""));
  return n === "." ? "" : n.replace(/\/+$/, "");
}

/** True when `rel` (after resolving symlinks) stays inside the repository checkout. */
function insideRepo(repoReal: string, abs: string): boolean {
  return abs === repoReal || abs.startsWith(repoReal + path.sep);
}

interface QueueItem {
  cluster: string;
  namespace: string;
  path: string;
  origin: RootOrigin;
  parent?: string;
  chain: string[];
  forceNamespace: boolean;
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export async function renderAll(repoPath: string, cfg: InventoryConfig, deps: RenderDeps): Promise<RenderResult> {
  const roots: RootSummary[] = [];
  const objects: Located[] = [];
  const errors: RenderError[] = [];
  const rootNotes: Record<string, string[]> = {};
  const seen = new Set<string>();

  const mapKubeconfig = (
    secretName: string,
    where: { cluster: string; namespace: string; path: string; object: string },
  ): string => {
    const mapped = cfg.kubeconfigs[secretName];
    if (mapped) return mapped;
    errors.push({
      ...where,
      stage: "hop",
      message: `kubeConfig secret ${secretName} is not mapped to a cluster in config kubeconfigs`,
    });
    return `unknown:${secretName}`;
  };

  // ---- Phase 1: kustomize roots, following Flux Kustomization hops (BFS) ----
  const queue: QueueItem[] = cfg.entrypoints
    .filter((e) => e.enabled)
    .map((e) => ({
      cluster: e.cluster,
      namespace: e.namespace,
      path: normalizeRepoPath(e.path),
      origin: "entrypoint" as const,
      chain: [normalizeRepoPath(e.path)],
      forceNamespace: false,
    }));

  const repoReal = fs.realpathSync(repoPath);
  while (queue.length > 0) {
    const item = queue.shift()!;
    let real: string;
    try {
      real = fs.realpathSync(path.join(repoPath, item.path));
    } catch {
      real = path.resolve(repoPath, item.path);
    }
    if (item.path.startsWith("..") || !insideRepo(repoReal, real)) {
      roots.push({ cluster: item.cluster, namespace: item.namespace, path: item.path, origin: item.origin, status: "failed", ...(item.parent ? { parent: item.parent } : {}) });
      errors.push({
        cluster: item.cluster,
        namespace: item.namespace,
        path: item.path,
        stage: item.origin === "entrypoint" ? "kustomize" : "hop",
        message: `refused: path ${item.path} is outside the repository`,
      });
      continue;
    }
    const key = `${item.cluster}|${item.namespace}|${real}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const summary: RootSummary = {
      cluster: item.cluster,
      namespace: item.namespace,
      path: item.path,
      origin: item.origin,
      status: "ok",
    };
    if (item.parent) summary.parent = item.parent;
    roots.push(summary);

    let rendered: K8sObject[];
    try {
      rendered = await deps.kustomizeBuild(item.path);
    } catch (e) {
      summary.status = "failed";
      errors.push({
        cluster: item.cluster,
        namespace: item.namespace,
        path: item.path,
        stage: "kustomize",
        message: errMsg(e),
      });
      continue;
    }

    const located: Located[] = rendered.map((obj) => ({
      obj,
      cluster: item.cluster,
      namespace: item.forceNamespace ? item.namespace : (obj.metadata?.namespace ?? item.namespace),
      rootPath: item.path,
      rootChain: item.chain,
    }));
    objects.push(...located);

    for (const loc of located) {
      const k = loc.obj;
      if (!isFluxKustomization(k)) continue;
      const where = {
        cluster: loc.cluster,
        namespace: loc.namespace,
        path: item.path,
        object: `Kustomization/${k.metadata.name}`,
      };
      const srcRef = k.spec?.sourceRef ?? {};
      if (srcRef.kind && srcRef.kind !== "GitRepository") {
        errors.push({ ...where, stage: "hop", message: `not followed: source kind ${srcRef.kind}` });
        continue;
      }
      const srcNs = srcRef.namespace ?? loc.namespace;
      const candidates = [...located, ...objects].filter(
        (o) => o.obj.kind === "GitRepository" && o.obj.metadata.name === srcRef.name,
      );
      const gitRepo = candidates.find((o) => o.namespace === srcNs) ?? candidates[0];
      const url: string | undefined = gitRepo?.obj.spec?.url;
      if (url && !sameRepo(url, cfg.repo.url)) {
        errors.push({ ...where, stage: "hop", message: `not followed: ${url}` });
        continue;
      }
      if (!k.spec?.path) {
        errors.push({ ...where, stage: "hop", message: "not followed: Kustomization has no spec.path" });
        continue;
      }
      const secretName: string | undefined = k.spec?.kubeConfig?.secretRef?.name;
      const cluster = secretName ? mapKubeconfig(secretName, where) : loc.cluster;
      const targetNs: string | undefined = k.spec?.targetNamespace;
      const hopPath = normalizeRepoPath(k.spec.path);
      queue.push({
        cluster,
        namespace: targetNs ?? loc.namespace,
        path: hopPath,
        origin: "flux-kustomization",
        parent: item.path,
        chain: [...item.chain, hopPath],
        forceNamespace: Boolean(targetNs),
      });
    }
  }

  // ---- Phase 2: HelmReleases ----
  const repoObjects = objects.map((o) => o.obj);
  const helmSeen = new Set<string>();
  const releases = objects.filter((o) => isHelmRelease(o.obj));
  for (const loc of releases) {
    const hr = loc.obj;
    const hrPath = `helmrelease:${loc.namespace}/${hr.metadata.name}`;
    const where = { cluster: loc.cluster, namespace: loc.namespace, path: hrPath, object: `HelmRelease/${hr.metadata.name}` };
    const secretName: string | undefined = hr.spec?.kubeConfig?.secretRef?.name;
    const cluster = secretName ? mapKubeconfig(secretName, where) : loc.cluster;
    const namespace: string = hr.spec?.targetNamespace ?? loc.namespace;
    const key = `${loc.cluster}|${hrPath}`;
    if (helmSeen.has(key)) continue;
    helmSeen.add(key);

    const summary: RootSummary = { cluster, namespace, path: hrPath, origin: "helmrelease", parent: loc.rootPath, status: "ok" };
    roots.push(summary);
    try {
      const res = await deps.renderHelmRelease(hr, { cluster, namespace, repoObjects, config: cfg });
      if (res.notes.length > 0) rootNotes[hrPath] = res.notes;
      for (const obj of res.objects) {
        objects.push({
          obj,
          cluster,
          namespace: obj.metadata?.namespace ?? namespace,
          rootPath: hrPath,
          rootChain: [...(loc.rootChain ?? [loc.rootPath]), hrPath],
        });
      }
    } catch (e) {
      summary.status = "failed";
      errors.push({ cluster, namespace, path: hrPath, stage: "helm", object: where.object, message: errMsg(e) });
    }
  }

  return { roots, objects, errors, rootNotes };
}
