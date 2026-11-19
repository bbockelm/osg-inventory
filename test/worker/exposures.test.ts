import { describe, expect, test } from "vitest";
import YAML from "yaml";
import type { K8sObject, Located } from "@/lib/types";
import { extractExposures, parseTraefikRule } from "@/worker/extract/exposures";

function loc(yamlText: string, cluster = "tiger", namespace = "osg", rootPath = "manifests/production"): Located[] {
  return YAML.parseAllDocuments(yamlText).map((d) => ({ obj: d.toJS() as K8sObject, cluster, namespace, rootPath }));
}

const INGRESS_TWO_HOSTS_ONE_TLS = `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: web }
spec:
  tls:
    - hosts: [a.example.org]
      secretName: a-tls
  rules:
    - host: a.example.org
      http:
        paths:
          - path: /
            backend: { service: { name: web, port: { name: http } } }
          - path: /api
            backend: { service: { name: api, port: { number: 8080 } } }
    - host: b.example.org
      http:
        paths:
          - path: /
            backend: { service: { name: web, port: { number: 80 } } }
`;

describe("Ingress", () => {
  test("one endpoint per host, TLS → https, named and numbered ports", () => {
    const ex = extractExposures(loc(INGRESS_TWO_HOSTS_ONE_TLS));
    expect(ex.map((e) => [e.key, e.type, e.address])).toEqual([
      ["tiger/osg/Ingress/web/a.example.org", "http", "https://a.example.org"],
      ["tiger/osg/Ingress/web/b.example.org", "http", "http://b.example.org"],
    ]);
    expect(ex[0].serviceRefs).toEqual([
      { name: "web", port: "http" },
      { name: "api", port: 8080 },
    ]);
    expect(ex[0].detail).toEqual({ hosts: ["a.example.org"], paths: ["/", "/api"], ports: [], tls: true });
    expect(ex[0]).toMatchObject({ sourceKind: "Ingress", sourceName: "web", sourcePath: "manifests/production", cluster: "tiger", namespace: "osg" });
    expect(ex[1].serviceRefs).toEqual([{ name: "web", port: 80 }]);
  });

  test("rule without host → '*' / (any host); defaultBackend included", () => {
    const ex = extractExposures(
      loc(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: collector }
spec:
  defaultBackend: { service: { name: fallback, port: { number: 81 } } }
  rules:
    - http:
        paths:
          - path: /
            backend: { service: { name: gracc-collector-itb, port: { number: 80 } } }
`),
    );
    expect(ex).toHaveLength(1);
    expect(ex[0]).toMatchObject({ key: "tiger/osg/Ingress/collector/*", address: "(any host)" });
    expect(ex[0].serviceRefs).toEqual([
      { name: "gracc-collector-itb", port: 80 },
      { name: "fallback", port: 81 },
    ]);
  });
});

describe("parseTraefikRule", () => {
  test("hosts, paths and SNI", () => {
    expect(parseTraefikRule("Host(`a.org`) && PathPrefix(`/x`)")).toEqual({ hosts: ["a.org"], sni: [], paths: ["/x"] });
    expect(parseTraefikRule("Host(`a.org`, `b.org`) || Host(`c.org`)").hosts).toEqual(["a.org", "b.org", "c.org"]);
    expect(parseTraefikRule("HostSNI(`x.org`, `y.org`)")).toEqual({ hosts: [], sni: ["x.org", "y.org"], paths: [] });
    expect(parseTraefikRule("Host(`a.org`) && Path(`/exact`)").paths).toEqual(["/exact"]);
    expect(parseTraefikRule('Host("q.org")').hosts).toEqual(["q.org"]);
  });
});

describe("Traefik routes", () => {
  test("IngressRoute (both API groups) → http, per host, services from matching routes", () => {
    const ex = extractExposures(
      loc(`
apiVersion: traefik.containo.us/v1alpha1
kind: IngressRoute
metadata: { name: es }
spec:
  tls: { secretName: es-cert }
  routes:
    - kind: Rule
      match: Host(\`elastic.example.org\`) && PathPrefix(\`/q\`)
      services: [{ name: es-http, port: 9200 }]
    - kind: Rule
      match: Host(\`kibana.example.org\`)
      services: [{ name: kb-http, port: 5601 }]
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata: { name: plain }
spec:
  routes:
    - match: Host(\`plain.example.org\`)
      services: [{ name: plain, port: 80 }]
`),
    );
    expect(ex.map((e) => [e.key, e.type, e.address])).toEqual([
      ["tiger/osg/IngressRoute/es/elastic.example.org", "http", "https://elastic.example.org"],
      ["tiger/osg/IngressRoute/es/kibana.example.org", "http", "https://kibana.example.org"],
      ["tiger/osg/IngressRoute/plain/plain.example.org", "http", "http://plain.example.org"],
    ]);
    expect(ex[0].serviceRefs).toEqual([{ name: "es-http", port: 9200 }]);
    expect(ex[0].detail.paths).toEqual(["/q"]);
    expect(ex[1].serviceRefs).toEqual([{ name: "kb-http", port: 5601 }]);
  });

  test("IngressRouteTCP → tcp per SNI host; HostSNI(*) → (any SNI)", () => {
    const ex = extractExposures(
      loc(`
apiVersion: traefik.containo.us/v1alpha1
kind: IngressRouteTCP
metadata: { name: topo }
spec:
  tls: { passthrough: true }
  routes:
    - match: HostSNI(\`topology.example.org\`, \`my.example.org\`)
      services: [{ name: osg-topology-service, port: 8443 }]
---
apiVersion: traefik.io/v1alpha1
kind: IngressRouteTCP
metadata: { name: any }
spec:
  routes:
    - match: HostSNI(\`*\`)
      services: [{ name: x, port: 1 }]
`),
    );
    expect(ex.map((e) => [e.key, e.type, e.address])).toEqual([
      ["tiger/osg/IngressRouteTCP/topo/topology.example.org", "tcp", "topology.example.org"],
      ["tiger/osg/IngressRouteTCP/topo/my.example.org", "tcp", "my.example.org"],
      ["tiger/osg/IngressRouteTCP/any/*", "tcp", "(any SNI)"],
    ]);
    expect(ex[0].serviceRefs).toEqual([{ name: "osg-topology-service", port: 8443 }]);
  });

  test("non-traefik IngressRoute kinds are ignored", () => {
    expect(extractExposures(loc(`apiVersion: example.com/v1\nkind: IngressRoute\nmetadata: {name: x}\nspec: {}`))).toEqual([]);
  });
});

function lb(annotations: Record<string, string>, spec: Record<string, unknown> = {}): Located[] {
  return [
    {
      obj: {
        apiVersion: "v1",
        kind: "Service",
        metadata: { name: "svc", annotations },
        spec: { type: "LoadBalancer", selector: { app: "x" }, ports: [{ name: "condor", port: 9618, protocol: "TCP" }, { port: 53, protocol: "UDP" }], ...spec },
      },
      cluster: "tiger",
      namespace: "osg",
      rootPath: "manifests/production",
    },
  ];
}

describe("LoadBalancer Services", () => {
  test("address precedence", () => {
    const a = extractExposures(lb({ "external-dns.alpha.kubernetes.io/hostname": "a.org, b.org" }))[0];
    expect([a.address, a.detail.hosts]).toEqual(["a.org", ["a.org", "b.org"]]);
    const b = extractExposures(lb({ "metallb.universe.tf/loadBalancerIPs": "10.0.0.5" }))[0];
    expect([b.address, b.detail.hosts]).toEqual(["10.0.0.5", ["10.0.0.5"]]);
    const c = extractExposures(lb({ "metallb.io/loadBalancerIPs": "10.0.0.7,10.0.0.8" }))[0];
    expect([c.address, c.detail.hosts]).toEqual(["10.0.0.7", ["10.0.0.7", "10.0.0.8"]]);
    expect(extractExposures(lb({}, { loadBalancerIP: "10.0.0.6" }))[0].address).toBe("10.0.0.6");
    expect(extractExposures(lb({}))[0].address).toBe("(dynamic IP)");
  });

  test("ports listed, serviceRefs self with '*', key has no host", () => {
    const e = extractExposures(lb({ "external-dns.alpha.kubernetes.io/hostname": "a.org" }))[0];
    expect(e).toMatchObject({ key: "tiger/osg/Service/svc", type: "loadbalancer", sourceKind: "Service" });
    expect(e.detail.ports).toEqual([
      { port: 9618, protocol: "TCP", name: "condor" },
      { port: 53, protocol: "UDP" },
    ]);
    expect(e.serviceRefs).toEqual([{ name: "svc", port: "*" }]);
  });

  test("ClusterIP and NodePort services are ignored", () => {
    expect(extractExposures(lb({}, { type: "ClusterIP" }))).toEqual([]);
    expect(extractExposures(lb({}, { type: "NodePort" }))).toEqual([]);
  });
});

describe("dedupe", () => {
  test("first occurrence of a key wins", () => {
    const a = loc(INGRESS_TWO_HOSTS_ONE_TLS, "tiger", "osg", "manifests/production");
    const b = loc(INGRESS_TWO_HOSTS_ONE_TLS, "tiger", "osg", "manifests/other");
    const ex = extractExposures([...a, ...b]);
    expect(ex).toHaveLength(2);
    expect(ex.every((e) => e.sourcePath === "manifests/production")).toBe(true);
  });
});
