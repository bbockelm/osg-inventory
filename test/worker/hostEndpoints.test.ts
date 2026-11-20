import { describe, expect, test } from "vitest";
import type { K8sObject, Located } from "@/lib/types";
import { extractHostEndpoints, inferHostAddress } from "@/worker/extract/hostEndpoints";

const ORIGIN_POD = {
  hostNetwork: true,
  containers: [
    {
      name: "pelican",
      image: "hub.example.org/pelican/origin:v7.10.2",
      ports: [{ containerPort: 8443 }],
      env: [{ name: "PELICAN_SERVER_HOSTNAME", value: "origin.example.org" }],
      volumeMounts: [{ name: "tls", mountPath: "/certs" }],
    },
  ],
  volumes: [{ name: "tls", secret: { secretName: "origin-tls" } }],
};

const ORIGIN_CERT: K8sObject = {
  apiVersion: "cert-manager.io/v1",
  kind: "Certificate",
  metadata: { name: "origin-cert" },
  spec: { secretName: "origin-tls", dnsNames: ["origin-cert.example.org", "alt.example.org"] },
};

function podEnv(env: Record<string, string>, extra: Record<string, unknown> = {}) {
  return {
    hostNetwork: true,
    containers: [{ name: "c", image: "c:1", env: Object.entries(env).map(([name, value]) => ({ name, value })) }],
    ...extra,
  };
}

describe("inferHostAddress", () => {
  test("certificate dnsNames win when its secret is mounted", () => {
    expect(inferHostAddress(ORIGIN_POD, [ORIGIN_CERT])).toEqual({
      address: "origin-cert.example.org",
      hosts: ["origin-cert.example.org", "alt.example.org"],
      source: "certificate:origin-cert",
    });
  });

  test("a certificate whose secret is not mounted is ignored", () => {
    const other: K8sObject = { ...ORIGIN_CERT, metadata: { name: "x" }, spec: { secretName: "nope", dnsNames: ["x.example.org"] } };
    expect(inferHostAddress(ORIGIN_POD, [other]).source).toBe("env:PELICAN_SERVER_HOSTNAME");
  });

  test("then an FQDN-valued *HOSTNAME / *_HOST env var", () => {
    expect(inferHostAddress(ORIGIN_POD, [])).toEqual({
      address: "origin.example.org",
      hosts: ["origin.example.org"],
      source: "env:PELICAN_SERVER_HOSTNAME",
    });
    expect(inferHostAddress(podEnv({ XRD_HOST: "xrd.example.edu" }), []).source).toBe("env:XRD_HOST");
  });

  test("non-FQDN env values are ignored", () => {
    expect(inferHostAddress(podEnv({ XRD_HOST: "localhost", MY_HOSTNAME: "$(POD_IP)", OTHER: "a.example.org" }), [])).toEqual({
      address: "(unknown host)",
      hosts: [],
      source: "none",
    });
  });

  test("then a nodeSelector or required node affinity hostname", () => {
    expect(inferHostAddress(podEnv({}, { nodeSelector: { "kubernetes.io/hostname": "fiona.example.edu" } }), [])).toEqual({
      address: "fiona.example.edu",
      hosts: ["fiona.example.edu"],
      source: "nodeSelector",
    });
    const affinity = {
      nodeAffinity: {
        requiredDuringSchedulingIgnoredDuringExecution: {
          nodeSelectorTerms: [{ matchExpressions: [{ key: "kubernetes.io/hostname", operator: "In", values: ["node1.example.edu"] }] }],
        },
      },
    };
    expect(inferHostAddress(podEnv({}, { affinity }), []).address).toBe("node1.example.edu");
    expect(inferHostAddress(podEnv({}, { nodeSelector: { "kubernetes.io/hostname": "node7" } }), []).source).toBe("none");
  });
});

function workload(kind: string, name: string, podSpec: Record<string, unknown>): K8sObject {
  return { apiVersion: "apps/v1", kind, metadata: { name }, spec: { template: { metadata: { labels: { app: name } }, spec: podSpec } } };
}

function at(obj: K8sObject): Located {
  return { obj, cluster: "edge", namespace: "svc", rootPath: "manifests/edge/svc" };
}

describe("extractHostEndpoints", () => {
  test("hostNetwork → all container ports; hostPort-only → hostPorts; others skipped", () => {
    const hostPortDs = workload("DaemonSet", "xrootd", {
      containers: [
        { name: "sidecar", image: "side:1", ports: [{ containerPort: 9100 }] },
        { name: "xrootd", image: "xrootd:5.7", ports: [{ containerPort: 1094, hostPort: 1094, protocol: "TCP" }] },
      ],
    });
    const plain = workload("Deployment", "plain", { containers: [{ name: "p", image: "p:1", ports: [{ containerPort: 80 }] }] });
    const eps = extractHostEndpoints([at(workload("Deployment", "origin", ORIGIN_POD)), at(hostPortDs), at(plain), at(ORIGIN_CERT)]);
    expect(eps.map((e) => [e.key, e.type, e.detail.ports.map((p) => p.port)])).toEqual([
      ["edge/svc/Deployment/origin", "host", [8443]],
      ["edge/svc/DaemonSet/xrootd", "host", [1094]],
    ]);
    expect(eps[0]).toMatchObject({
      cluster: "edge",
      namespace: "svc",
      sourceKind: "Deployment",
      sourceName: "origin",
      sourcePath: "manifests/edge/svc",
      address: "origin-cert.example.org",
      addressSource: "certificate:origin-cert",
      primaryImage: "hub.example.org/pelican/origin:v7.10.2",
    });
    expect(eps[0].backend).toMatchObject({ services: [], workloads: [{ kind: "Deployment", name: "origin" }] });
    expect(eps[0].contextHash).toMatch(/^[0-9a-f]{64}$/);
    expect(eps[1].backend.workloads[0].containers.find((c) => c.primary)!.name).toBe("xrootd");
    expect(eps[1].primaryImage).toBe("xrootd:5.7");
    expect(eps[1].addressSource).toBe("none");
  });

  test("context hash changes when the certificate changes", () => {
    const w = at(workload("Deployment", "origin", ORIGIN_POD));
    const a = extractHostEndpoints([w, at(ORIGIN_CERT)])[0].contextHash;
    const b = extractHostEndpoints([w, at({ ...ORIGIN_CERT, spec: { ...ORIGIN_CERT.spec, dnsNames: ["new.example.org"] } })])[0]
      .contextHash;
    expect(a).not.toBe(b);
  });

  test("scopes by cluster and namespace", () => {
    const w = at(workload("Deployment", "origin", ORIGIN_POD));
    const certElsewhere: Located = { obj: ORIGIN_CERT, cluster: "tiger", namespace: "svc", rootPath: "x" };
    expect(extractHostEndpoints([w, certElsewhere])[0].addressSource).toBe("env:PELICAN_SERVER_HOSTNAME");
  });
});
