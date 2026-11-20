/* eslint-disable @typescript-eslint/no-explicit-any */
import type { BackendWorkload, K8sObject } from "@/lib/types";

interface Candidate {
  containerName: string;
  image: string;
  version?: string;
}

function groupOf(o: K8sObject): string {
  return String(o.apiVersion).split("/")[0];
}

function str(v: unknown): string | undefined {
  return v === undefined || v === null || v === "" ? undefined : String(v);
}

function img(explicit: unknown, repo: string, version: string | undefined): string {
  return str(explicit) ?? (version ? `${repo}:${version}` : "");
}

/** For one custom resource, the generated Service names it owns and what runs behind each. */
function candidates(o: K8sObject): Map<string, Candidate> {
  const m = new Map<string, Candidate>();
  const s: any = o.spec ?? {};
  const name = o.metadata.name;
  const g = groupOf(o);
  if (o.kind === "OpenSearchCluster" && g === "opensearch.opster.io") {
    const svc = str(s.general?.serviceName) ?? name;
    const v = str(s.general?.version);
    m.set(svc, { containerName: "opensearch", image: img(s.general?.image, "docker.io/opensearchproject/opensearch", v), version: v });
    const dv = str(s.dashboards?.version) ?? v;
    m.set(`${svc}-dashboards`, {
      containerName: "opensearch-dashboards",
      image: img(s.dashboards?.image, "docker.io/opensearchproject/opensearch-dashboards", dv),
      version: dv,
    });
  } else if (o.kind === "Elasticsearch" && g === "elasticsearch.k8s.elastic.co") {
    const v = str(s.version);
    m.set(`${name}-es-http`, { containerName: "elasticsearch", image: img(s.image, "docker.elastic.co/elasticsearch/elasticsearch", v), version: v });
  } else if (o.kind === "Kibana" && g === "kibana.k8s.elastic.co") {
    const v = str(s.version);
    m.set(`${name}-kb-http`, { containerName: "kibana", image: img(s.image, "docker.elastic.co/kibana/kibana", v), version: v });
  } else if (o.kind === "PostgresCluster" && g === "postgres-operator.crunchydata.com") {
    const v = str(s.postgresVersion);
    const c: Candidate = { containerName: "postgres", image: str(s.image) ?? "", version: v };
    for (const suffix of ["primary", "replicas", "pgbouncer", "ha"]) m.set(`${name}-${suffix}`, c);
  }
  return m;
}

export function matchOperator(serviceName: string, scope: K8sObject[]): { workload: BackendWorkload; cr: K8sObject } | null {
  for (const o of scope) {
    const c = candidates(o).get(serviceName);
    if (!c) continue;
    const customResource: BackendWorkload["customResource"] = { kind: o.kind, name: o.metadata.name, spec: o.spec };
    if (c.version) customResource.version = c.version;
    return {
      cr: o,
      workload: {
        kind: o.kind,
        name: o.metadata.name,
        containers: [{ name: c.containerName, image: c.image, primary: true, ports: [], env: [], mounts: [] }],
        customResource,
      },
    };
  }
  return null;
}
