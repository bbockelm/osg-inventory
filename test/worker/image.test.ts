import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";
import { compactCycloneDx, compactSyft, craneImageTools, cyclonedxFile, digestFromRef, parseImageConfig } from "@/worker/scan/image";

function fixture(name: string): unknown {
  return JSON.parse(fs.readFileSync(path.resolve(__dirname, "../fixtures", name), "utf8"));
}

describe("digestFromRef", () => {
  test("extracts a pinned digest", () => {
    expect(digestFromRef("nginx@sha256:abc")).toBe("sha256:abc");
    expect(digestFromRef("hub.example.org/x/y:1.0@sha256:def")).toBe("sha256:def");
    expect(digestFromRef("nginx:1")).toBeNull();
  });
});

describe("parseImageConfig", () => {
  test("reads .config of a docker/OCI image config", () => {
    const c = parseImageConfig(fixture("image-config.json"));
    expect(c).toMatchObject({
      entrypoint: ["/docker-entrypoint.sh"],
      cmd: ["nginx", "-g", "daemon off;"],
      exposedPorts: ["80/tcp"],
      workingDir: "/",
      labels: { maintainer: expect.stringContaining("NGINX") },
    });
    expect(c.env).toContain("NGINX_VERSION=1.27.5");
  });

  test("missing fields default to empty", () => {
    expect(parseImageConfig({})).toEqual({ entrypoint: [], cmd: [], env: [], labels: {}, exposedPorts: [], workingDir: "" });
  });
});

describe("compactSyft", () => {
  test("keeps name/version/type/locations and the syft version", () => {
    const s = compactSyft(fixture("syft.json"));
    expect(s.syftVersion).toBe("1.57.2");
    expect(s.packages).toContainEqual({ name: "nginx", version: "1.27.5-r1", type: "apk", locations: ["/lib/apk/db/installed"] });
    expect(s.packages).toHaveLength(3);
  });
});

const CDX = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:0b6c1f1e-0000-4000-8000-000000000000",
  metadata: { timestamp: "2026-11-20T00:00:00Z", component: { type: "container", name: "oci-dir" } },
  components: [
    { type: "library", name: "nginx", version: "1.27.5-r1", "bom-ref": "pkg:apk/alpine/nginx@1.27.5-r1", purl: "pkg:apk/alpine/nginx@1.27.5-r1" },
    { type: "file", name: "/etc/nginx/nginx.conf", "bom-ref": "file-1" },
    { type: "file", name: "/lib/apk/db/installed", "bom-ref": "file-2" },
  ],
  dependencies: [
    { ref: "pkg:apk/alpine/nginx@1.27.5-r1", dependsOn: ["file-1", "file-2"] },
    { ref: "file-1", dependsOn: [] },
  ],
};

describe("compactCycloneDx", () => {
  test("drops syft's file entries and every reference to them, and what differs on every run", () => {
    expect(compactCycloneDx(CDX)).toEqual({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      metadata: { component: { type: "container", name: "oci-dir" } },
      components: [CDX.components[0]],
      dependencies: [{ ref: "pkg:apk/alpine/nginx@1.27.5-r1", dependsOn: [] }],
    });
  });
});

describe("craneImageTools().sbom", () => {
  test("with a CycloneDX file named, the same syft run also writes it, compacted", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fake-syft-"));
    const bin = path.join(dir, "syft");
    // Prints syft-json on stdout and writes CycloneDX to the file in `-o cyclonedx-json=FILE`.
    fs.writeFileSync(
      bin,
      `#!/usr/bin/env node
const fs = require("node:fs");
const out = process.argv.find((a) => a.startsWith("cyclonedx-json="));
if (out) fs.writeFileSync(out.slice("cyclonedx-json=".length), ${JSON.stringify(JSON.stringify(CDX))});
process.stdout.write(${JSON.stringify(JSON.stringify(fixture("syft.json")))});
`,
      { mode: 0o755 },
    );
    const old = process.env.SYFT_BIN;
    process.env.SYFT_BIN = bin;
    try {
      const file = path.join(dir, "sboms", "abc.cdx.json");
      const s = await craneImageTools().sbom(path.join(dir, "oci"), { cyclonedxFile: file });
      expect(s.packages).toHaveLength(3);
      expect(JSON.parse(fs.readFileSync(file, "utf8"))).toEqual(compactCycloneDx(CDX));
      expect(fs.readdirSync(path.dirname(file))).toEqual(["abc.cdx.json"]); // no temp file left behind
    } finally {
      if (old === undefined) delete process.env.SYFT_BIN;
      else process.env.SYFT_BIN = old;
    }
  });

  test("a CycloneDX file that cannot be written does not fail the scan's SBOM", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fake-syft-"));
    const bin = path.join(dir, "syft");
    // syft-json only: the CycloneDX output never appears.
    fs.writeFileSync(bin, `#!/usr/bin/env node\nprocess.stdout.write(${JSON.stringify(JSON.stringify(fixture("syft.json")))});\n`, { mode: 0o755 });
    const old = process.env.SYFT_BIN;
    process.env.SYFT_BIN = bin;
    try {
      const file = path.join(dir, "sboms", "abc.cdx.json");
      const s = await craneImageTools().sbom(path.join(dir, "oci"), { cyclonedxFile: file });
      expect(s.packages).toHaveLength(3);
      expect(fs.readdirSync(path.dirname(file))).toEqual([]);
    } finally {
      if (old === undefined) delete process.env.SYFT_BIN;
      else process.env.SYFT_BIN = old;
    }
  });
});

describe("cyclonedxFile", () => {
  test("one file per digest", () => {
    expect(cyclonedxFile("/data/work/sboms", "sha256:abc")).toBe("/data/work/sboms/abc.cdx.json");
  });
});

describe.runIf(process.env.INTEGRATION === "1")("crane + syft integration", () => {
  test("digest, config, pull and sbom for nginx:1.27-alpine", async () => {
    const t = craneImageTools();
    const ref = "docker.io/library/nginx:1.27-alpine";
    expect(await t.digest(ref)).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(await t.digest(`${ref}@sha256:${"a".repeat(64)}`)).toBe(`sha256:${"a".repeat(64)}`);
    expect((await t.config(ref)).cmd).toContain("nginx");
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pull-"));
    await t.pull(ref, path.join(dir, "oci"));
    const sbom = await t.sbom(path.join(dir, "oci"));
    expect(sbom.packages.some((p) => p.name === "nginx")).toBe(true);
  });
});
