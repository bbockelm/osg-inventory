import path from "node:path";
import { beforeAll, describe, expect, test } from "vitest";
import type { K8sObject } from "@/lib/types";
import { containerInfos, resolveBackend } from "@/worker/extract/backends";
import { matchOperator } from "@/worker/extract/operators";
import { stableHash } from "@/worker/extract/hash";
import { kustomizeBuild } from "@/worker/render/kustomize";

const FIXTURE = path.resolve(__dirname, "../fixtures/repo");
let WEB_SCOPE: K8sObject[];

beforeAll(async () => {
  WEB_SCOPE = await kustomizeBuild(FIXTURE, "manifests/tiger/osg");
});

const MARK = "…[truncated]";

function deploy(name: string, labels: Record<string, string>, podSpec: Record<string, unknown>): K8sObject {
  return {
    apiVersion: "apps/v1",
    kind: "Deployment",
    metadata: { name },
    spec: { selector: { matchLabels: labels }, template: { metadata: { labels }, spec: podSpec } },
  };
}

function service(name: string, selector: Record<string, string> | undefined, ports: Record<string, unknown>[]): K8sObject {
  return { apiVersion: "v1", kind: "Service", metadata: { name }, spec: { selector, ports } };
}

describe("resolveBackend", () => {
  test("named service port → named targetPort picks the sidecar that owns it as primary", () => {
    const { backend, related } = resolveBackend([{ name: "web", port: "http" }], WEB_SCOPE);
    expect(backend.unresolved).toBeUndefined();
    expect(backend.services).toEqual([{ name: "web", port: "http" }]);
    expect(backend.workloads).toHaveLength(1);
    const w = backend.workloads[0];
    expect(w).toMatchObject({ kind: "Deployment", name: "web" });
    expect(w.containers.map((c) => [c.name, c.primary])).toEqual([
      ["web", false],
      ["oauth2-proxy", true],
    ]);
    expect(related.map((o) => `${o.kind}/${o.metadata.name}`).sort()).toEqual([
      "ConfigMap/web-conf",
      "Deployment/web",
      "Service/web",
    ]);
  });

  test("numeric service port + numeric targetPort", () => {
    const scope = [
      service("app", { app: "a" }, [{ port: 80, targetPort: 8080 }]),
      deploy("app", { app: "a", tier: "x" }, {
        containers: [
          { name: "side", image: "side:1", ports: [{ containerPort: 9000 }] },
          { name: "main", image: "main:1", ports: [{ containerPort: 8080 }] },
        ],
      }),
    ];
    const w = resolveBackend([{ name: "app", port: 80 }], scope).backend.workloads[0];
    expect(w.containers.find((c) => c.primary)!.name).toBe("main");
  });

  test("targetPort defaults to port; no match → first container primary", () => {
    const scope = [
      service("app", { app: "a" }, [{ port: 7777 }]),
      deploy("app", { app: "a" }, { containers: [{ name: "one", image: "one:1" }, { name: "two", image: "two:1" }] }),
    ];
    const w = resolveBackend([{ name: "app", port: 7777 }], scope).backend.workloads[0];
    expect(w.containers.map((c) => c.primary)).toEqual([true, false]);
  });

  test("per-pod Services selecting statefulset.kubernetes.io/pod-name resolve to the StatefulSet", () => {
    const sts: K8sObject = {
      ...deploy("central-collector", { app: "central-collector" }, { containers: [{ name: "condor", image: "htcondor/cm:24", ports: [{ containerPort: 9618 }] }] }),
      kind: "StatefulSet",
    };
    const svc = service("central-collector-0", { "statefulset.kubernetes.io/pod-name": "central-collector-0" }, [{ port: 9618 }]);
    const r = resolveBackend([{ name: "central-collector-0", port: "*" }], [svc, sts]);
    expect(r.backend.unresolved).toBeUndefined();
    expect(r.backend.workloads[0]).toMatchObject({ kind: "StatefulSet", name: "central-collector" });
    const other = service("x-0", { "statefulset.kubernetes.io/pod-name": "other-0" }, [{ port: 1 }]);
    expect(resolveBackend([{ name: "x-0", port: "*" }], [other, sts]).backend.unresolved).toMatch(/no workload/);
  });

  test("StatefulSet and DaemonSet match too", () => {
    const sts: K8sObject = { ...deploy("db", { app: "db" }, { containers: [{ name: "db", image: "pg:16" }] }), kind: "StatefulSet" };
    const scope = [service("db", { app: "db" }, [{ port: 5432 }]), sts];
    expect(resolveBackend([{ name: "db", port: 5432 }], scope).backend.workloads[0].kind).toBe("StatefulSet");
  });

  test("missing service, no selector, and selector mismatch → unresolved with reason", () => {
    expect(resolveBackend([{ name: "ghost", port: 80 }], []).backend.unresolved).toMatch(/service ghost not found/);
    expect(resolveBackend([{ name: "ext", port: 80 }], [service("ext", undefined, [{ port: 80 }])]).backend.unresolved).toMatch(
      /service ext has no selector/,
    );
    expect(
      resolveBackend([{ name: "app", port: 80 }], [service("app", { app: "zzz" }, [{ port: 80 }])]).backend.unresolved,
    ).toMatch(/no workload matches the selector of service app/);
  });

  test("operator-managed services resolve through the custom resource", () => {
    const es: K8sObject = {
      apiVersion: "elasticsearch.k8s.elastic.co/v1",
      kind: "Elasticsearch",
      metadata: { name: "elasticsearch" },
      spec: { version: "7.17.9" },
    };
    const { backend, related } = resolveBackend([{ name: "elasticsearch-es-http", port: 9200 }], [es]);
    expect(backend.unresolved).toBeUndefined();
    expect(backend.workloads[0]).toMatchObject({
      kind: "Elasticsearch",
      name: "elasticsearch",
      customResource: { kind: "Elasticsearch", version: "7.17.9" },
    });
    expect(related).toContain(es);
  });

  test("workloads from several services are merged without duplicates", () => {
    const scope = [
      service("a", { app: "x" }, [{ port: 80 }]),
      service("b", { app: "x" }, [{ port: 81 }]),
      deploy("x", { app: "x" }, { containers: [{ name: "c", image: "c:1" }] }),
    ];
    const r = resolveBackend(
      [
        { name: "a", port: 80 },
        { name: "b", port: 81 },
      ],
      scope,
    );
    expect(r.backend.workloads).toHaveLength(1);
  });
});

describe("containerInfos", () => {
  test("command, args, ports; env literal capped at 512; refs by name only", () => {
    const [c] = containerInfos(
      {
        containers: [
          {
            name: "app",
            image: "app:1",
            command: ["/bin/app"],
            args: ["--port", "80"],
            ports: [{ name: "http", containerPort: 80, protocol: "TCP" }],
            env: [
              { name: "BIG", value: "x".repeat(600) },
              { name: "PW", valueFrom: { secretKeyRef: { name: "s", key: "k" } } },
              { name: "CFG", valueFrom: { configMapKeyRef: { name: "c", key: "k2" } } },
              { name: "POD_IP", valueFrom: { fieldRef: { fieldPath: "status.podIP" } } },
            ],
          },
        ],
      },
      [],
    );
    expect(c).toMatchObject({ name: "app", image: "app:1", primary: true, command: ["/bin/app"], args: ["--port", "80"] });
    expect(c.ports).toEqual([{ name: "http", containerPort: 80, protocol: "TCP" }]);
    expect(c.env[0].value).toBe("x".repeat(512) + MARK);
    expect(c.env.slice(1)).toEqual([
      { name: "PW", from: "secret:s/k" },
      { name: "CFG", from: "configMap:c/k2" },
      { name: "POD_IP", from: "field:status.podIP" },
    ]);
  });

  test("mounted ConfigMap data captured with 4096 per-file and 16384 per-container caps; secrets by name", () => {
    const big = "y".repeat(8000);
    const cmObj: K8sObject = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "conf" }, data: { a: big, b: big, c: big, d: big, e: big } };
    const [c] = containerInfos(
      {
        containers: [
          {
            name: "app",
            image: "app:1",
            volumeMounts: [
              { name: "conf", mountPath: "/etc/conf" },
              { name: "certs", mountPath: "/certs" },
              { name: "scratch", mountPath: "/tmp" },
            ],
          },
        ],
        volumes: [
          { name: "conf", configMap: { name: "conf" } },
          { name: "certs", secret: { secretName: "tls" } },
          { name: "scratch", emptyDir: {} },
        ],
      },
      [cmObj],
    );
    expect(c.mounts.map((m) => [m.mountPath, m.configMap, m.secret])).toEqual([
      ["/etc/conf", "conf", undefined],
      ["/certs", undefined, "tls"],
    ]);
    const data = c.mounts[0].configMapData!;
    expect(data.a).toBe("y".repeat(4096) + MARK);
    const total = Object.values(data).reduce((n, v) => n + v.length, 0);
    expect(total).toBeLessThanOrEqual(16384 + Object.keys(data).length * MARK.length);
    expect(Object.keys(data).length).toBeLessThan(5);
  });

  test("primary chosen by targetPort name or number", () => {
    const spec = {
      containers: [
        { name: "a", image: "a", ports: [{ name: "metrics", containerPort: 9090 }] },
        { name: "b", image: "b", ports: [{ name: "web", containerPort: 8080 }] },
      ],
    };
    expect(containerInfos(spec, [], "web").find((c) => c.primary)!.name).toBe("b");
    expect(containerInfos(spec, [], 9090).find((c) => c.primary)!.name).toBe("a");
  });
});

function cr(apiVersion: string, kind: string, name: string, spec: Record<string, unknown>): K8sObject {
  return { apiVersion, kind, metadata: { name }, spec };
}

describe("matchOperator", () => {
  const es = cr("elasticsearch.k8s.elastic.co/v1", "Elasticsearch", "elastic", { version: "8.19.7" });
  const kb = cr("kibana.k8s.elastic.co/v1", "Kibana", "kibana", { version: "8.19.7" });
  const osc = cr("opensearch.opster.io/v1", "OpenSearchCluster", "prod1", {
    general: { version: "2.11.1", serviceName: "opensearch-prod1" },
    dashboards: { enable: true, version: "2.11.1" },
  });
  const oscNoSvc = cr("opensearch.opster.io/v1", "OpenSearchCluster", "test1", { general: { version: "2.11.1" } });
  const pg = cr("postgres-operator.crunchydata.com/v1beta1", "PostgresCluster", "db", {
    postgresVersion: 16,
    image: "registry.developers.crunchydata.com/crunchydata/crunchy-postgres:ubi8-16.2-0",
  });
  const pgNoImage = cr("postgres-operator.crunchydata.com/v1beta1", "PostgresCluster", "db2", { postgresVersion: 13 });

  test("ECK", () => {
    expect(matchOperator("elastic-es-http", [es])!.workload.containers[0].image).toBe(
      "docker.elastic.co/elasticsearch/elasticsearch:8.19.7",
    );
    const k = matchOperator("kibana-kb-http", [kb])!;
    expect(k.workload.customResource).toMatchObject({ kind: "Kibana", name: "kibana", version: "8.19.7" });
    expect(k.workload.containers[0].image).toBe("docker.elastic.co/kibana/kibana:8.19.7");
    expect(k.cr).toBe(kb);
  });

  test("OpenSearch uses general.serviceName, falling back to the cluster name", () => {
    expect(matchOperator("opensearch-prod1", [osc])!.workload.containers[0].image).toBe(
      "docker.io/opensearchproject/opensearch:2.11.1",
    );
    expect(matchOperator("opensearch-prod1-dashboards", [osc])!.workload.containers[0].image).toBe(
      "docker.io/opensearchproject/opensearch-dashboards:2.11.1",
    );
    expect(matchOperator("test1", [oscNoSvc])!.workload.customResource!.version).toBe("2.11.1");
    expect(matchOperator("prod1", [osc])).toBeNull();
  });

  test("spec.image overrides the default image", () => {
    const custom = cr("elasticsearch.k8s.elastic.co/v1", "Elasticsearch", "e", { version: "8", image: "my/es:8-custom" });
    expect(matchOperator("e-es-http", [custom])!.workload.containers[0].image).toBe("my/es:8-custom");
  });

  test("Crunchy Postgres", () => {
    for (const svc of ["db-primary", "db-replicas", "db-pgbouncer", "db-ha"]) {
      expect(matchOperator(svc, [pg])!.workload.customResource!.version).toBe("16");
    }
    expect(matchOperator("db-primary", [pg])!.workload.containers[0].image).toMatch(/crunchy-postgres/);
    expect(matchOperator("db2-primary", [pgNoImage])!.workload.containers[0].image).toBe("");
  });

  test("no match", () => {
    expect(matchOperator("unrelated", [es, kb, osc, pg])).toBeNull();
  });
});

describe("stableHash", () => {
  test("ignores helm checksum/* annotations that change on every render", () => {
    const a = { metadata: { annotations: { "checksum/secret": "aaa", keep: "1" } }, spec: { template: { metadata: { annotations: { "checksum/config": "x" } } } } };
    const b = { metadata: { annotations: { "checksum/secret": "bbb", keep: "1" } }, spec: { template: { metadata: { annotations: { "checksum/config": "y" } } } } };
    expect(stableHash([a])).toBe(stableHash([b]));
    expect(stableHash([a])).not.toBe(stableHash([{ ...a, metadata: { annotations: { keep: "2" } } }]));
  });

  test("ignores key order, sensitive to values", () => {
    expect(stableHash([{ a: 1, b: { c: 2, d: [1, 2] } }])).toBe(stableHash([{ b: { d: [1, 2], c: 2 }, a: 1 }]));
    expect(stableHash([{ a: 1 }])).not.toBe(stableHash([{ a: 2 }]));
    expect(stableHash([{ a: 1 }])).toMatch(/^[0-9a-f]{64}$/);
  });
});
