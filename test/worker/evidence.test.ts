import { describe, expect, test } from "vitest";
import type { Component, ContainerInfo, EndpointRow, ScanOutput } from "@/lib/types";
import type { ImageConfig, Package } from "@/worker/scan/image";
import {
  MAX_EVIDENCE_CHARS,
  binaryHints,
  buildEvidence,
  evidenceText,
  sbomOverview,
  type ImageFacts,
} from "@/worker/scan/evidence";
import { ScanValidationError, applyHallucinationCheck, validateScanOutput } from "@/worker/scan/validate";

function ctr(o: Partial<ContainerInfo> = {}): ContainerInfo {
  return { name: "app", image: "app:1", primary: true, ports: [], env: [], mounts: [], ...o };
}

function cfg(o: Partial<ImageConfig> = {}): ImageConfig {
  return { entrypoint: [], cmd: [], env: [], labels: {}, exposedPorts: [], workingDir: "", ...o };
}

function pkg(name: string, type: string, version = "1.0"): Package {
  return { name, version, type, locations: [`/x/${name}`] };
}
const osPkgs = (n: number) => Array.from({ length: n }, (_, i) => pkg(`lib${i}`, "apk"));
const javaPkgs = (n: number) => Array.from({ length: n }, (_, i) => pkg(`jar${i}`, "java-archive"));

function endpoint(o: Partial<EndpointRow> = {}): EndpointRow {
  return {
    id: 1,
    key: "tiger/osg/Ingress/web/web.example.org",
    cluster: "tiger",
    namespace: "osg",
    sourceKind: "Ingress",
    sourceName: "web",
    sourcePath: "manifests/production",
    type: "http",
    address: "https://web.example.org",
    detail: { hosts: ["web.example.org"], paths: ["/"], ports: [], tls: true },
    backend: {
      services: [{ name: "web", port: "http" }],
      workloads: [
        {
          kind: "Deployment",
          name: "web",
          containers: [
            ctr({
              name: "web",
              image: "nginx:1.27",
              primary: false,
              command: ["/usr/sbin/nginx", "-g", "daemon off;"],
              ports: [{ containerPort: 8080, name: "http" }],
              env: [{ name: "MODE", value: "prod" }, { name: "PW", from: "secret:s/k" }],
              mounts: [{ mountPath: "/etc/nginx/conf.d", configMap: "web-conf", configMapData: { "default.conf": "listen 8080;" } }],
            }),
            ctr({ name: "oauth2-proxy", image: "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", primary: true }),
          ],
        },
      ],
    },
    notes: [],
    contextHash: "h",
    currentScanId: null,
    firstSeen: "t",
    lastSeen: "t",
    removedAt: null,
    nextScanAt: null,
    needsRescan: false,
    lastScannedAt: null,
    scanFailures: 0,
    ...o,
  };
}

function facts(image: string, packages: Package[], config = cfg()): ImageFacts {
  return { ref: image, digest: "sha256:" + "a".repeat(64), config, packages };
}

describe("binaryHints", () => {
  test("command wins over the image entrypoint, and drops the image cmd", () => {
    expect(binaryHints(ctr({ command: ["/usr/sbin/nginx", "-g", "daemon off;"] }), cfg({ cmd: ["ignored"] }))).toEqual(["nginx"]);
  });
  test("image entrypoint and cmd, extension stripped", () => {
    expect(binaryHints(ctr({}), cfg({ entrypoint: ["catalina.sh"], cmd: ["run"] }))).toEqual(["catalina", "run"]);
  });
  test("args override the image cmd", () => {
    expect(binaryHints(ctr({ args: ["pelican", "origin", "serve"] }), cfg({ entrypoint: ["/bin/tini", "--"] }))).toEqual([
      "tini",
      "pelican",
    ]);
  });
});

describe("sbomOverview", () => {
  test("counts, non-OS capped, OS matched by hint", () => {
    const o = sbomOverview([...osPkgs(500), pkg("nginx", "apk"), pkg("nginx-module-njs", "apk"), ...javaPkgs(300)], ["nginx"], 200);
    expect(o.counts).toEqual({ apk: 502, "java-archive": 300 });
    expect(o.appPackages).toHaveLength(200);
    expect(o.truncated).toBe(true);
    expect(o.osMatches.map((p) => p.name)).toEqual(["nginx", "nginx-module-njs"]);
  });
  test("short hints are ignored", () => {
    expect(sbomOverview([pkg("sh", "apk"), pkg("bash", "apk")], ["sh"]).osMatches).toEqual([]);
  });
});

describe("buildEvidence", () => {
  test("includes command, args, ports, env, configmap data, image config and sbom", () => {
    const ev = buildEvidence(endpoint(), {
      web: facts("nginx:1.27", [pkg("nginx", "apk", "1.27.3-r1"), pkg("musl", "apk")], cfg({ env: ["NGINX_VERSION=1.27.3"] })),
    });
    expect(ev.endpoint).toMatchObject({ type: "http", address: "https://web.example.org", source: "Ingress/web", hosts: ["web.example.org"] });
    const c = (ev.workloads[0] as { containers: Record<string, unknown>[] }).containers[0];
    expect(c).toMatchObject({
      name: "web",
      command: ["/usr/sbin/nginx", "-g", "daemon off;"],
      ports: [{ containerPort: 8080, name: "http" }],
      env: [{ name: "MODE", value: "prod" }, { name: "PW", from: "secret:s/k" }],
      mounts: [{ mountPath: "/etc/nginx/conf.d", configMap: "web-conf", configMapData: { "default.conf": "listen 8080;" } }],
    });
    expect(ev.images.web.config.env).toContain("NGINX_VERSION=1.27.3");
    expect(ev.images.web.sbom.osMatches.map((p) => p.name)).toEqual(["nginx"]);
    expect(ev.images["oauth2-proxy"]).toBeUndefined();
  });

  test("operator custom resource spec is included", () => {
    const ep = endpoint({
      backend: {
        services: [{ name: "es-es-http", port: 9200 }],
        workloads: [
          {
            kind: "Elasticsearch",
            name: "es",
            containers: [ctr({ name: "elasticsearch", image: "docker.elastic.co/elasticsearch/elasticsearch:8.19.7" })],
            customResource: { kind: "Elasticsearch", name: "es", version: "8.19.7", spec: { version: "8.19.7", nodeSets: [] } },
          },
        ],
      },
    });
    expect(buildEvidence(ep, {}).workloads[0]).toMatchObject({ customResource: { kind: "Elasticsearch", version: "8.19.7" } });
  });

  test("evidenceText never exceeds the cap (10k packages, big configmaps, many containers)", () => {
    const bigData = { a: "z".repeat(4096), b: "z".repeat(4096), c: "z".repeat(4096), d: "z".repeat(4096) };
    const containers = Array.from({ length: 6 }, (_, i) =>
      ctr({ name: `c${i}`, image: `img${i}:1`, mounts: [{ mountPath: "/m", configMap: "cm", configMapData: bigData }] }),
    );
    const ep = endpoint({ backend: { services: [], workloads: [{ kind: "Deployment", name: "big", containers }] } });
    const f: Record<string, ImageFacts> = {};
    for (const c of containers) f[c.name] = facts(c.image, [...osPkgs(5000), ...javaPkgs(5000)]);
    const text = evidenceText(buildEvidence(ep, f));
    expect(text.length).toBeLessThanOrEqual(MAX_EVIDENCE_CHARS);
    expect(text).toContain('"address"');
  });

  test("small evidence is complete JSON", () => {
    const text = evidenceText(buildEvidence(endpoint(), {}));
    expect(() => JSON.parse(text)).not.toThrow();
  });
});

function comp(o: Partial<Component>): Component {
  return {
    container: "app",
    name: "x",
    displayName: "X",
    version: null,
    role: "server",
    evidence: "e",
    confidence: "high",
    unverified: false,
    ...o,
  };
}

describe("validateScanOutput", () => {
  test("normalizes names, display names, containers and versions", () => {
    const out = validateScanOutput(
      {
        summary: " S ",
        components: [
          {
            name: " Tomcat ",
            display_name: "Apache Tomcat",
            version: "9.0.85",
            role: "server",
            container: "nope",
            evidence: "jar",
            confidence: "high",
          },
          { name: "openjdk", version: "", role: "runtime", container: "app", evidence: "env", confidence: "medium" },
          { name: "python", version: 3.11, role: "runtime", container: "app", evidence: "x", confidence: "whatever" },
        ],
      },
      ["app"],
      "app",
    );
    expect(out.summary).toBe("S");
    expect(out.components[0]).toEqual({
      name: "tomcat",
      displayName: "Apache Tomcat",
      version: "9.0.85",
      role: "server",
      container: "app",
      evidence: "jar",
      confidence: "high",
      unverified: false,
    });
    expect(out.components[1]).toMatchObject({ name: "openjdk", displayName: "openjdk", version: null });
    expect(out.components[2]).toMatchObject({ version: "3.11", confidence: "low" });
  });

  test("rejects a missing summary or a nameless component; coerces an unknown role", () => {
    expect(() => validateScanOutput({ components: [] }, ["app"], "app")).toThrow(ScanValidationError);
    expect(validateScanOutput({ summary: "s", components: [{ name: "x", role: "database", confidence: "high" }] }, ["app"], "app").components[0]).toMatchObject({
      role: "application",
      confidence: "low",
    });
    expect(() => validateScanOutput({ summary: "s", components: [{ role: "server" }] }, ["app"], "app")).toThrow(/name/);
    expect(() => validateScanOutput("nope", ["app"], "app")).toThrow(ScanValidationError);
  });

  test("missing components list means none", () => {
    expect(validateScanOutput({ summary: "s" }, ["app"], "app").components).toEqual([]);
  });
});

describe("applyHallucinationCheck", () => {
  test("versions absent from the evidence are downgraded and flagged", () => {
    const out: ScanOutput = {
      summary: "s",
      components: [comp({ version: "9.0.85" }), comp({ version: "v7.10.2" }), comp({ version: "1.2.3" }), comp({ version: null })],
    };
    const checked = applyHallucinationCheck(out, "tomcat-catalina 9.0.85 ... pelican 7.10.2");
    expect(checked.components.map((c) => [c.confidence, c.unverified])).toEqual([
      ["high", false],
      ["high", false],
      ["low", true],
      ["high", false],
    ]);
  });
});
