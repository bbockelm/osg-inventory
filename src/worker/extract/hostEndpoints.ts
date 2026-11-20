/* eslint-disable @typescript-eslint/no-explicit-any */
import type { EndpointRecord, K8sObject, Located, PortInfo } from "@/lib/types";
import { containerInfos, mountedConfigMaps } from "./backends";
import { stableHash } from "./hash";

const FQDN = /^(?=.{4,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i;
const HOST_ENV = /(HOSTNAME|_HOST)$/;
const WORKLOAD_KINDS = new Set(["Deployment", "StatefulSet", "DaemonSet"]);

function mountedSecretNames(podSpec: any): Set<string> {
  const names = new Set<string>();
  for (const v of podSpec?.volumes ?? []) {
    if (v.secret?.secretName) names.add(v.secret.secretName);
    for (const s of v.projected?.sources ?? []) if (s.secret?.name) names.add(s.secret.name);
  }
  return names;
}

function matchingCertificate(podSpec: any, scope: K8sObject[]): K8sObject | undefined {
  const secrets = mountedSecretNames(podSpec);
  return scope.find(
    (o) =>
      o.kind === "Certificate" &&
      String(o.apiVersion).startsWith("cert-manager.io/") &&
      secrets.has(o.spec?.secretName) &&
      Array.isArray(o.spec?.dnsNames) &&
      o.spec.dnsNames.length > 0,
  );
}

function nodeHostname(podSpec: any): string | undefined {
  const sel = podSpec?.nodeSelector?.["kubernetes.io/hostname"];
  if (sel) return sel;
  const terms = podSpec?.affinity?.nodeAffinity?.requiredDuringSchedulingIgnoredDuringExecution?.nodeSelectorTerms ?? [];
  for (const t of terms) {
    for (const e of t.matchExpressions ?? []) {
      if (e.key === "kubernetes.io/hostname" && Array.isArray(e.values) && e.values.length > 0) return e.values[0];
    }
  }
  return undefined;
}

export function inferHostAddress(podSpec: any, scope: K8sObject[]): { address: string; hosts: string[]; source: string } {
  const cert = matchingCertificate(podSpec, scope);
  if (cert) {
    const hosts: string[] = cert.spec.dnsNames.map(String);
    return { address: hosts[0], hosts, source: `certificate:${cert.metadata.name}` };
  }
  for (const c of podSpec?.containers ?? []) {
    for (const e of c.env ?? []) {
      if (HOST_ENV.test(e.name) && typeof e.value === "string" && FQDN.test(e.value)) {
        return { address: e.value, hosts: [e.value], source: `env:${e.name}` };
      }
    }
  }
  const node = nodeHostname(podSpec);
  if (node && FQDN.test(node)) return { address: node, hosts: [node], source: "nodeSelector" };
  return { address: "(unknown host)", hosts: [], source: "none" };
}

function hostPorts(podSpec: any): { ports: PortInfo[]; primaryPort?: number } {
  const ports: PortInfo[] = [];
  let primaryPort: number | undefined;
  const seen = new Set<string>();
  for (const c of podSpec?.containers ?? []) {
    for (const p of c.ports ?? []) {
      const exposed = podSpec.hostNetwork ? Number(p.containerPort) : p.hostPort !== undefined ? Number(p.hostPort) : undefined;
      if (exposed === undefined || Number.isNaN(exposed)) continue;
      if (primaryPort === undefined) primaryPort = Number(p.containerPort);
      const protocol = p.protocol ?? "TCP";
      const k = `${exposed}/${protocol}`;
      if (seen.has(k)) continue;
      seen.add(k);
      const info: PortInfo = { port: exposed, protocol };
      if (p.name) info.name = p.name;
      ports.push(info);
    }
  }
  return { ports, primaryPort };
}

export function extractHostEndpoints(objects: Located[]): Omit<EndpointRecord, "notes">[] {
  const scopes = new Map<string, K8sObject[]>();
  for (const l of objects) {
    const k = `${l.cluster}|${l.namespace}`;
    const arr = scopes.get(k) ?? [];
    arr.push(l.obj);
    scopes.set(k, arr);
  }
  const out: Omit<EndpointRecord, "notes">[] = [];
  const seen = new Set<string>();
  for (const l of objects) {
    const w = l.obj;
    if (!WORKLOAD_KINDS.has(w.kind)) continue;
    const podSpec = w.spec?.template?.spec;
    if (!podSpec) continue;
    const usesHostPort = (podSpec.containers ?? []).some((c: any) => (c.ports ?? []).some((p: any) => p.hostPort !== undefined));
    if (!podSpec.hostNetwork && !usesHostPort) continue;

    const key = `${l.cluster}/${l.namespace}/${w.kind}/${w.metadata.name}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const scope = scopes.get(`${l.cluster}|${l.namespace}`) ?? [];
    const addr = inferHostAddress(podSpec, scope);
    const { ports, primaryPort } = hostPorts(podSpec);
    const containers = containerInfos(podSpec, scope, primaryPort);
    const primary = containers.find((c) => c.primary);
    const cert = matchingCertificate(podSpec, scope);
    const rec: Omit<EndpointRecord, "notes"> = {
      key,
      cluster: l.cluster,
      namespace: l.namespace,
      sourceKind: w.kind,
      sourceName: w.metadata.name,
      sourcePath: l.rootPath,
      type: "host",
      address: addr.address,
      addressSource: addr.source,
      detail: { hosts: addr.hosts, paths: [], ports, tls: false },
      backend: { services: [], workloads: [{ kind: w.kind, name: w.metadata.name, containers }] },
      contextHash: stableHash([w, cert ?? null, ...mountedConfigMaps(podSpec, scope)]),
      rootChain: l.rootChain ?? [l.rootPath],
    };
    if (primary?.image) rec.primaryImage = primary.image;
    out.push(rec);
  }
  return out;
}
