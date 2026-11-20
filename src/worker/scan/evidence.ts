import path from "node:path";
import type { ContainerInfo, EndpointRow } from "@/lib/types";
import type { ImageConfig, Package } from "./image";

export const MAX_EVIDENCE_CHARS = 60_000;
const MARK = "…[truncated]";
const OS_TYPES = new Set(["deb", "rpm", "apk", "alpm", "portage"]);
const OS_MATCH_CAP = 50;

export interface ImageFacts {
  ref: string;
  digest: string;
  config: ImageConfig;
  packages: Package[];
}

export interface SbomOverview {
  counts: Record<string, number>;
  appPackages: Package[];
  osMatches: Package[];
  truncated: boolean;
}

export interface Evidence {
  endpoint: Record<string, unknown>;
  workloads: Record<string, unknown>[];
  images: Record<string, { ref: string; digest: string; config: ImageConfig; sbom: SbomOverview }>;
}

function hintOf(token: string | undefined): string | undefined {
  if (!token) return undefined;
  const base = path.posix.basename(token.trim());
  const stripped = base.replace(/\.[a-z0-9]+$/i, "");
  return stripped || undefined;
}

export function binaryHints(c: ContainerInfo, cfg?: ImageConfig): string[] {
  const entry = c.command ?? cfg?.entrypoint ?? [];
  const args = c.args ?? (c.command ? [] : (cfg?.cmd ?? []));
  const hints = [hintOf(entry[0]), hintOf(args[0])].filter((h): h is string => Boolean(h));
  return [...new Set(hints)];
}

function matchesHint(name: string, hints: string[]): boolean {
  const n = name.toLowerCase();
  return hints.some((h) => {
    const x = h.toLowerCase();
    return x.length >= 3 && (n === x || n.startsWith(`${x}-`) || n.startsWith(`${x}_`) || n.startsWith(`${x}.`));
  });
}

export function sbomOverview(pkgs: Package[], hints: string[], cap = 200): SbomOverview {
  const counts: Record<string, number> = {};
  const app: Package[] = [];
  const os: Package[] = [];
  for (const p of pkgs) {
    counts[p.type] = (counts[p.type] ?? 0) + 1;
    if (OS_TYPES.has(p.type)) {
      if (matchesHint(p.name, hints)) os.push(p);
    } else {
      app.push(p);
    }
  }
  return {
    counts,
    appPackages: app.slice(0, cap),
    osMatches: os.slice(0, OS_MATCH_CAP),
    truncated: app.length > cap,
  };
}

export function buildEvidence(ep: EndpointRow, facts: Record<string, ImageFacts>): Evidence {
  const endpoint: Record<string, unknown> = {
    type: ep.type,
    address: ep.address,
    hosts: ep.detail.hosts,
    paths: ep.detail.paths,
    ports: ep.detail.ports,
    tls: ep.detail.tls,
    source: `${ep.sourceKind}/${ep.sourceName}`,
    cluster: ep.cluster,
    namespace: ep.namespace,
    services: ep.backend.services,
  };
  if (ep.addressSource) endpoint.addressSource = ep.addressSource;
  if (ep.notes.length > 0) endpoint.notes = ep.notes;

  const workloads = ep.backend.workloads.map((w) => {
    const out: Record<string, unknown> = {
      kind: w.kind,
      name: w.name,
      containers: w.containers.map((c) => {
        const o: Record<string, unknown> = { name: c.name, primary: c.primary, image: c.image, ports: c.ports, env: c.env, mounts: c.mounts };
        if (c.command) o.command = c.command;
        if (c.args) o.args = c.args;
        return o;
      }),
    };
    if (w.customResource) out.customResource = w.customResource;
    return out;
  });

  const images: Evidence["images"] = {};
  for (const w of ep.backend.workloads) {
    for (const c of w.containers) {
      const f = facts[c.name];
      if (!f) continue;
      images[c.name] = {
        ref: f.ref,
        digest: f.digest,
        config: f.config,
        sbom: sbomOverview(f.packages, binaryHints(c, f.config)),
      };
    }
  }
  return { endpoint, workloads, images };
}

function shrinkConfigMaps(e: Evidence, perFile: number): void {
  for (const w of e.workloads) {
    for (const c of (w.containers as { mounts?: { configMapData?: Record<string, string> }[] }[]) ?? []) {
      for (const m of c.mounts ?? []) {
        if (!m.configMapData) continue;
        for (const [k, v] of Object.entries(m.configMapData)) {
          if (v.length > perFile) m.configMapData[k] = v.slice(0, perFile) + MARK;
        }
      }
    }
  }
}

export function evidenceText(e: Evidence): string {
  let text = JSON.stringify(e);
  if (text.length <= MAX_EVIDENCE_CHARS) return text;
  const copy: Evidence = structuredClone(e);
  for (;;) {
    const sizes = Object.values(copy.images).map((i) => i.sbom.appPackages.length);
    if (sizes.every((n) => n <= 20)) break;
    for (const img of Object.values(copy.images)) {
      const n = img.sbom.appPackages.length;
      if (n > 20) {
        img.sbom.appPackages = img.sbom.appPackages.slice(0, Math.max(20, Math.floor(n / 2)));
        img.sbom.truncated = true;
      }
    }
    text = JSON.stringify(copy);
    if (text.length <= MAX_EVIDENCE_CHARS) return text;
  }
  shrinkConfigMaps(copy, 1024);
  text = JSON.stringify(copy);
  if (text.length <= MAX_EVIDENCE_CHARS) return text;
  return text.slice(0, MAX_EVIDENCE_CHARS - MARK.length) + MARK;
}
