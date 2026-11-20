import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";
import { compactSyft, craneImageTools, digestFromRef, parseImageConfig } from "@/worker/scan/image";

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
