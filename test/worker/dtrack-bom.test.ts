import { describe, expect, test } from "vitest";
import { desiredProject, prepareBom, projectNames, serviceFor, type Endpoint, type Software } from "@/worker/dtrack/bom";

function ep(over: Partial<Endpoint> = {}): Endpoint {
  return {
    key: "tiger/osg/Ingress/web/web.example.org",
    address: "https://web.example.org",
    hosts: ["web.example.org"],
    ports: [{ port: 443, protocol: "TCP" }],
    type: "http",
    cluster: "tiger",
    namespace: "osg",
    summary: "A web site.",
    software: [],
    image: "docker.io/grafana/grafana:11.2.0",
    source: "https://github.com/example/repo/tree/abc/manifests/web",
    scannedAt: null,
    model: null,
    ...over,
  };
}

const sw = (over: Partial<Software>): Software => ({
  name: "grafana",
  version: "11.2.0",
  role: "server",
  confidence: "high",
  unverified: false,
  evidence: "binary",
  container: "grafana",
  ...over,
});

type Comp = { name: string; group?: string; version?: string; type: string; cpe?: string; purl?: string; "bom-ref"?: string; properties?: { name: string; value: string }[] };
const parse = (s: string) =>
  JSON.parse(s) as { components: Comp[]; services?: { name: string; endpoints: string[] }[]; dependencies: { ref: string; dependsOn?: string[] }[] };
const prop = (c: Comp, name: string) => c.properties?.find((p) => p.name === name)?.value;

describe("projectNames", () => {
  test("the address names an endpoint; a shared address adds the owning object; no fixed address uses cluster/namespace/name", () => {
    const names = projectNames([
      ep({ key: "tiger/osg/Ingress/a/a.org", address: "https://a.org" }),
      ep({ key: "tiger/osg/Ingress/b/shared.org", address: "https://shared.org" }),
      ep({ key: "tiger/osg/Ingress/c/shared.org", address: "https://shared.org" }),
      ep({ key: "tiger/osg/Service/lb", address: "(dynamic IP)" }),
    ]);
    expect([...names.values()]).toEqual([
      "https://a.org",
      "https://shared.org (tiger/osg/Ingress/b)",
      "https://shared.org (tiger/osg/Ingress/c)",
      "tiger/osg/lb",
    ]);
  });

  test("names do not depend on order", () => {
    const a = ep({ key: "tiger/osg/Ingress/b/x", address: "https://x" });
    const b = ep({ key: "tiger/osg/Ingress/c/x", address: "https://x" });
    expect(projectNames([a, b]).get(a.key)).toBe(projectNames([b, a]).get(a.key));
  });
});

describe("serviceFor", () => {
  test("a web endpoint answers on its scheme and hosts; others on protocol, host and port (IPv6 in brackets)", () => {
    expect(serviceFor(ep(), "n").endpoints).toEqual(["https://web.example.org"]);
    const tcp = ep({ type: "tcp", address: "2001:db8::1", hosts: ["2001:db8::1"], ports: [{ port: 1094, protocol: "TCP" }] });
    expect(serviceFor(tcp, "n").endpoints).toEqual(["tcp://[2001:db8::1]:1094"]);
  });
});

describe("prepareBom", () => {
  const SYFT = JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      { type: "library", name: "grafana", version: "", "bom-ref": "g", purl: "pkg:golang/github.com/grafana/grafana", cpe: "cpe:2.3:a:grafana:grafana:*" },
      { type: "library", name: "openssl", version: "3.0.1", "bom-ref": "o", purl: "pkg:apk/alpine/openssl@3.0.1" },
      { type: "file", name: "/etc/x", "bom-ref": "f" },
    ],
    dependencies: [{ ref: "o", dependsOn: ["f"] }],
  });

  test("keeps syft's packages without file entries; a package without a version keeps no advisory identifiers", () => {
    const bom = parse(prepareBom(SYFT, [], null));
    expect(bom.components.map((c) => c.name)).toEqual(["grafana", "openssl"]);
    expect(bom.dependencies).toEqual([{ ref: "o", dependsOn: [] }]);
    const g = bom.components[0];
    expect(g.cpe).toBeUndefined();
    expect(g.purl).toBeUndefined();
    expect(prop(g, "osg:note")).toMatch(/version unknown/);
  });

  test("a product the scan found becomes its own component in group osg-inventory, with CPE and package ID", () => {
    const bom = parse(prepareBom(null, [sw({ version: "11.2.0" })], null));
    const g = bom.components.find((c) => c.group === "osg-inventory")!;
    expect(g).toMatchObject({
      name: "grafana",
      version: "11.2.0",
      cpe: "cpe:2.3:a:grafana:grafana:11.2.0:*:*:*:*:*:*:*",
      purl: "pkg:golang/github.com/grafana/grafana@v11.2.0",
    });
    expect(prop(g, "osg:source")).toBe("OSG inventory AI scan");
  });

  test("without a version from the scan, a known product's image tag gives it", () => {
    const bom = parse(prepareBom(null, [sw({ version: null })], "grafana/grafana:11.2.0"));
    const g = bom.components.find((c) => c.group === "osg-inventory")!;
    expect(g.version).toBe("11.2.0");
    expect(g.properties).toContainEqual({ name: "osg:source", value: "image tag" });
  });

  test("the endpoint is a service that depends on its products", () => {
    const service = serviceFor(ep(), "https://web.example.org");
    const bom = parse(prepareBom(null, [sw({})], "grafana/grafana:11.2.0", service));
    expect(bom.services?.[0].endpoints).toEqual(["https://web.example.org"]);
    expect(bom.dependencies).toContainEqual({ ref: service["bom-ref"], dependsOn: ["osg-inventory:grafana:11.2.0"] });
  });
});

describe("desiredProject", () => {
  test("image tag as version; tags, properties and description from the endpoint", () => {
    const e = ep({
      summary: "x".repeat(400),
      software: [sw({}), sw({ name: "oauth2-proxy", role: "sidecar" })],
      scannedAt: "2026-11-20T00:00:00Z",
      model: "qwen3",
    });
    const p = desiredProject(e, "https://web.example.org", "sha256:abc", null);
    expect(p.version).toBe("11.2.0");
    expect(p.description.length).toBeLessThanOrEqual(255);
    expect(p.tags).toEqual(["sbom:none", "cluster:tiger", "namespace:osg", "type:http", "scanned", "sw:grafana"]);
    expect(p.properties).toMatchObject({ digest: "sha256:abc", endpoint: e.key, scan: "2026-11-20T00:00:00Z with qwen3" });
    expect(p.properties["important-software"]).toBe("grafana 11.2.0 (high)"); // sidecars left out
    expect(p.externalReferences).toEqual([{ type: "vcs", url: e.source }]);
  });

  test("an endpoint without an image is version 'no image'; with an SBOM it is tagged sbom:syft", () => {
    expect(desiredProject(ep({ image: null }), "n", null, null).version).toBe("no image");
    expect(desiredProject(ep(), "n", "sha256:abc", "{}").tags[0]).toBe("sbom:syft");
  });
});
