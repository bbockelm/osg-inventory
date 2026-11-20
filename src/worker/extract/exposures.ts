/* eslint-disable @typescript-eslint/no-explicit-any */
import type { EndpointDetail, EndpointType, K8sObject, Located, PortInfo } from "@/lib/types";

export interface Exposure {
  key: string;
  cluster: string;
  namespace: string;
  sourceKind: string;
  sourceName: string;
  sourcePath: string;
  type: EndpointType;
  address: string;
  detail: EndpointDetail;
  serviceRefs: { name: string; port: string | number }[];
  source: K8sObject;
  rootChain: string[];
}

const TRAEFIK_GROUPS = ["traefik.io/", "traefik.containo.us/"];

function isTraefik(o: K8sObject): boolean {
  return TRAEFIK_GROUPS.some((g) => String(o.apiVersion).startsWith(g));
}

function quotedArgs(argList: string): string[] {
  const out: string[] = [];
  const re = /[`"']([^`"']*)[`"']/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(argList)) !== null) out.push(m[1]);
  return out;
}

export function parseTraefikRule(rule: string): { hosts: string[]; sni: string[]; paths: string[] } {
  const grab = (fn: string) => {
    const re = new RegExp(`\\b${fn}\\(([^)]*)\\)`, "g");
    const out: string[] = [];
    let m: RegExpExecArray | null;
    while ((m = re.exec(rule)) !== null) out.push(...quotedArgs(m[1]));
    return out;
  };
  return { hosts: grab("Host"), sni: grab("HostSNI"), paths: [...grab("PathPrefix"), ...grab("Path")] };
}

function uniq<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}

function serviceRef(backend: any): { name: string; port: string | number } | undefined {
  const svc = backend?.service;
  if (!svc?.name) return undefined;
  const port = svc.port?.number ?? svc.port?.name ?? "*";
  return { name: svc.name, port };
}

function base(l: Located, sourceKind: string) {
  return {
    cluster: l.cluster,
    namespace: l.namespace,
    sourceKind,
    sourceName: l.obj.metadata.name,
    sourcePath: l.rootPath,
    source: l.obj,
    rootChain: l.rootChain ?? [l.rootPath],
  };
}

function fromIngress(l: Located): Exposure[] {
  const spec = l.obj.spec ?? {};
  const tlsHosts = new Set<string>((spec.tls ?? []).flatMap((t: any) => t.hosts ?? []));
  const byHost = new Map<string, { paths: string[]; refs: { name: string; port: string | number }[] }>();
  for (const rule of spec.rules ?? []) {
    const host: string = rule.host ?? "*";
    const entry = byHost.get(host) ?? { paths: [], refs: [] };
    for (const p of rule.http?.paths ?? []) {
      if (p.path) entry.paths.push(p.path);
      const ref = serviceRef(p.backend);
      if (ref) entry.refs.push(ref);
    }
    byHost.set(host, entry);
  }
  const def = serviceRef(spec.defaultBackend);
  if (byHost.size === 0 && def) byHost.set("*", { paths: [], refs: [] });
  const out: Exposure[] = [];
  for (const [host, e] of byHost) {
    const refs = def ? [...e.refs, def] : e.refs;
    const tls = tlsHosts.has(host);
    out.push({
      ...base(l, "Ingress"),
      key: `${l.cluster}/${l.namespace}/Ingress/${l.obj.metadata.name}/${host}`,
      type: "http",
      address: host === "*" ? "(any host)" : `${tls ? "https" : "http"}://${host}`,
      detail: { hosts: host === "*" ? [] : [host], paths: uniq(e.paths), ports: [], tls },
      serviceRefs: uniqRefs(refs),
    });
  }
  return out;
}

function uniqRefs(refs: { name: string; port: string | number }[]) {
  const seen = new Set<string>();
  return refs.filter((r) => {
    const k = `${r.name}|${r.port}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function fromTraefik(l: Located): Exposure[] {
  const kind = l.obj.kind;
  const tcp = kind === "IngressRouteTCP";
  const spec = l.obj.spec ?? {};
  const tls = Boolean(spec.tls);
  const byHost = new Map<string, { paths: string[]; refs: { name: string; port: string | number }[] }>();
  for (const route of spec.routes ?? []) {
    const parsed = parseTraefikRule(String(route.match ?? ""));
    const hosts = tcp ? parsed.sni : parsed.hosts;
    const refs = (route.services ?? [])
      .filter((s: any) => s?.name && (s.kind === undefined || s.kind === "Service"))
      .map((s: any) => ({ name: s.name, port: s.port ?? "*" }));
    for (const h of hosts.length > 0 ? hosts : ["*"]) {
      const entry = byHost.get(h) ?? { paths: [], refs: [] };
      entry.paths.push(...parsed.paths);
      entry.refs.push(...refs);
      byHost.set(h, entry);
    }
  }
  const out: Exposure[] = [];
  for (const [host, e] of byHost) {
    let address: string;
    if (host === "*") address = tcp ? "(any SNI)" : "(any host)";
    else address = tcp ? host : `${tls ? "https" : "http"}://${host}`;
    out.push({
      ...base(l, kind),
      key: `${l.cluster}/${l.namespace}/${kind}/${l.obj.metadata.name}/${host}`,
      type: tcp ? "tcp" : "http",
      address,
      detail: { hosts: host === "*" ? [] : [host], paths: uniq(e.paths), ports: [], tls },
      serviceRefs: uniqRefs(e.refs),
    });
  }
  return out;
}

function splitList(s: string | undefined): string[] {
  return (s ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

function fromLoadBalancer(l: Located): Exposure[] {
  const a = l.obj.metadata.annotations ?? {};
  const spec = l.obj.spec ?? {};
  let hosts = splitList(a["external-dns.alpha.kubernetes.io/hostname"]);
  if (hosts.length === 0) hosts = splitList(a["metallb.universe.tf/loadBalancerIPs"] ?? a["metallb.io/loadBalancerIPs"]);
  if (hosts.length === 0 && spec.loadBalancerIP) hosts = [String(spec.loadBalancerIP)];
  const ports: PortInfo[] = (spec.ports ?? []).map((p: any) => {
    const info: PortInfo = { port: Number(p.port), protocol: p.protocol ?? "TCP" };
    if (p.name) info.name = p.name;
    return info;
  });
  return [
    {
      ...base(l, "Service"),
      key: `${l.cluster}/${l.namespace}/Service/${l.obj.metadata.name}`,
      type: "loadbalancer",
      address: hosts[0] ?? "(dynamic IP)",
      detail: { hosts, paths: [], ports, tls: false },
      serviceRefs: [{ name: l.obj.metadata.name, port: "*" }],
    },
  ];
}

export function extractExposures(objects: Located[]): Exposure[] {
  const out: Exposure[] = [];
  const seen = new Set<string>();
  for (const l of objects) {
    const o = l.obj;
    let ex: Exposure[] = [];
    if (o.kind === "Ingress" && String(o.apiVersion).startsWith("networking.k8s.io/")) ex = fromIngress(l);
    else if ((o.kind === "IngressRoute" || o.kind === "IngressRouteTCP") && isTraefik(o)) ex = fromTraefik(l);
    else if (o.kind === "Service" && o.apiVersion === "v1" && o.spec?.type === "LoadBalancer") ex = fromLoadBalancer(l);
    for (const e of ex) {
      if (seen.has(e.key)) continue;
      seen.add(e.key);
      out.push(e);
    }
  }
  return out;
}
