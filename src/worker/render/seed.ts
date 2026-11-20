import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";
import type { EntryPoint, HelmRepoConfig } from "@/lib/types";

export const DEFAULT_CLUSTERS = [
  "tiger",
  "nautilus",
  "river",
  "tempest",
  "geddes",
  "anvil",
  "path-fiu",
  "path-sdsc",
  "path-syra",
  "path-tacc",
  "path-unl",
  "path-wisc",
];

/** HelmRepositories defined outside tiger-osg-config (in CHTC/tiger-cluster-config), as of 2026-11-19. */
export const DEFAULT_HELM_REPOSITORIES: HelmRepoConfig[] = [
  { name: "jupyterhub", url: "https://jupyterhub.github.io/helm-chart/" },
  { name: "binderhub-service", url: "https://2i2c.org/binderhub-service" },
  { name: "harbor", url: "https://helm.goharbor.io" },
  { name: "harbor-osg", url: "oci://hub.opensciencegrid.org/opensciencegrid" },
  { name: "harbor-osg-htc", url: "oci://hub.opensciencegrid.org/osg-htc" },
  { name: "harbor-pelican", url: "oci://hub.opensciencegrid.org/pelican_platform" },
  { name: "harbor-matyasosg", url: "oci://hub.osg-htc.org/matyasosg" },
  { name: "harbor-brianhlin", url: "oci://hub.osg-htc.org/brianhlin" },
  { name: "slate-stable", url: "https://slateci.io/slate-catalog-stable/" },
  { name: "slate-incubator", url: "https://slateci.io/slate-catalog-incubator/" },
  { name: "dex-k8s-authenticator", url: "https://charts.sagikazarmark.dev" },
];

export function mapKubeconfigName(secret: string): string {
  if (secret.endsWith("nautilus-kubeconfig")) return "nautilus";
  return secret.replace(/-kubeconfig$/, "");
}

interface Candidate extends EntryPoint {
  real: string;
  isLink: boolean;
  dirName: string;
}

export function seedEntrypoints(repoPath: string, clusters: string[] = DEFAULT_CLUSTERS): EntryPoint[] {
  const out: EntryPoint[] = [];
  for (const cluster of clusters) {
    const clusterDir = path.join(repoPath, "manifests", cluster);
    if (!fs.existsSync(clusterDir)) continue;
    const candidates: Candidate[] = [];
    for (const name of fs.readdirSync(clusterDir).sort()) {
      const dir = path.join(clusterDir, name);
      const kfile = path.join(dir, "kustomization.yaml");
      if (!fs.existsSync(kfile) || !fs.statSync(dir).isDirectory()) continue;
      const text = fs.readFileSync(kfile, "utf8");
      let namespace = name;
      let enabled = true;
      let note: string | undefined;
      if (text.trim() === "") {
        enabled = false;
        note = "empty kustomization";
      } else {
        try {
          const parsed = YAML.parse(text) as { namespace?: unknown } | null;
          if (parsed && typeof parsed.namespace === "string" && parsed.namespace) namespace = parsed.namespace;
        } catch {
          note = "kustomization.yaml does not parse";
        }
      }
      const c: Candidate = {
        cluster,
        namespace,
        path: `manifests/${cluster}/${name}`,
        enabled,
        real: fs.realpathSync(dir),
        isLink: fs.lstatSync(dir).isSymbolicLink(),
        dirName: name,
      };
      if (note) c.note = note;
      candidates.push(c);
    }
    const byReal = new Map<string, Candidate[]>();
    for (const c of candidates) byReal.set(c.real, [...(byReal.get(c.real) ?? []), c]);
    const chosen: EntryPoint[] = [];
    for (const group of byReal.values()) {
      const pick =
        group.find((c) => c.dirName === c.namespace) ?? group.find((c) => !c.isLink) ?? group[0];
      const ep: EntryPoint = { cluster: pick.cluster, namespace: pick.namespace, path: pick.path, enabled: pick.enabled };
      if (pick.note) ep.note = pick.note;
      chosen.push(ep);
    }
    chosen.sort((a, b) => a.path.localeCompare(b.path));
    out.push(...chosen);
  }
  return out;
}

function walkYaml(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith(".") || e.name === "ATTIC") continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walkYaml(p, out);
    else if (e.isFile() && /\.ya?ml$/.test(e.name)) out.push(p);
  }
  return out;
}

export function seedKubeconfigs(repoPath: string): Record<string, string> {
  const names = new Set<string>();
  for (const f of walkYaml(path.join(repoPath, "manifests"))) {
    let docs: unknown[];
    try {
      docs = YAML.parseAllDocuments(fs.readFileSync(f, "utf8")).map((d) => d.toJS());
    } catch {
      continue;
    }
    for (const d of docs) {
      const name = (d as { spec?: { kubeConfig?: { secretRef?: { name?: unknown } } } } | null)?.spec?.kubeConfig?.secretRef?.name;
      if (typeof name === "string" && name) names.add(name);
    }
  }
  const out: Record<string, string> = {};
  for (const n of [...names].sort()) out[n] = mapKubeconfigName(n);
  return out;
}

export function renderSeedConfig(repoPath: string, repoUrl: string, clusters: string[] = DEFAULT_CLUSTERS): string {
  const doc = {
    repo: { url: repoUrl, branch: "master" },
    entrypoints: seedEntrypoints(repoPath, clusters),
    kubeconfigs: seedKubeconfigs(repoPath),
    helmRepositories: DEFAULT_HELM_REPOSITORIES,
  };
  const header = [
    "# OSG Inventory entry points.",
    "# Generated by `npm run seed-config`; edit by hand afterwards.",
    "# Each entry point is a Flux root: what Flux applies, on which cluster, into which namespace.",
    "# Flux Kustomizations and HelmReleases found inside an entry point are followed automatically.",
    "",
  ].join("\n");
  return header + YAML.stringify(doc, { lineWidth: 0 });
}
