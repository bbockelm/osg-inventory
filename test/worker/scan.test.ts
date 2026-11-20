import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { openDb, type DB } from "@/lib/db/db";
import { getEndpoint, rowToEndpoint, upsertEndpoints } from "@/lib/db/endpoints";
import { currentDigests } from "@/lib/db/scans";
import type { ContainerInfo, EndpointRecord, EndpointRow } from "@/lib/types";
import type { ImageTools } from "@/worker/scan/image";
import { RateLimitedError, type ChatCreate } from "@/worker/scan/llm";
import { refreshDigests, runScan, type ScanDeps } from "@/worker/scan/scan";
import { makeOciLayout } from "../helpers/oci";

const DIGESTS: Record<string, string> = {
  "nginx:1.27": "sha256:aaa",
  "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0": "sha256:ppp",
};

function ctr(name: string, image: string, primary: boolean): ContainerInfo {
  return { name, image, primary, ports: [], env: [], mounts: [] };
}

function rec(key: string): EndpointRecord {
  return {
    key,
    cluster: "tiger",
    namespace: "osg",
    sourceKind: "Ingress",
    sourceName: key,
    sourcePath: "manifests/production",
    type: "http",
    address: `https://${key}.example.org`,
    detail: { hosts: [`${key}.example.org`], paths: ["/"], ports: [], tls: true },
    backend: {
      services: [{ name: "web", port: "http" }],
      workloads: [
        {
          kind: "Deployment",
          name: key,
          containers: [ctr("web", "nginx:1.27", false), ctr("oauth2-proxy", "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0", true)],
        },
      ],
    },
    primaryImage: "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0",
    notes: [],
    contextHash: "h1",
  };
}

function submitReply(args: unknown) {
  return {
    id: "x",
    object: "chat.completion",
    created: 0,
    model: "m",
    choices: [
      {
        index: 0,
        finish_reason: "tool_calls",
        logprobs: null,
        message: {
          role: "assistant",
          content: null,
          refusal: null,
          tool_calls: [{ id: "c1", type: "function", function: { name: "submit_result", arguments: JSON.stringify(args) } }],
        },
      },
    ],
  };
}

function readReply(container: string, file: string) {
  const r = submitReply({});
  r.choices[0].message.tool_calls[0].function = { name: "read_file", arguments: JSON.stringify({ container, path: file }) };
  return r;
}

const RESULT = {
  summary: "Static website behind oauth2-proxy.",
  components: [
    { name: "nginx", display_name: "nginx", version: "1.27.3", role: "server", container: "web", evidence: "syft", confidence: "high" },
    { name: "oauth2-proxy", version: "7.6.0", role: "proxy", container: "oauth2-proxy", evidence: "tag", confidence: "high" },
  ],
};

let db: DB;
let workDir: string;
let images: ImageTools & { [k in keyof ImageTools]: ReturnType<typeof vi.fn> };
let layoutDir: string;

beforeEach(async () => {
  db = openDb(":memory:");
  workDir = fs.mkdtempSync(path.join(os.tmpdir(), "scanwork-"));
  layoutDir = await makeOciLayout([{ "/etc/nginx/nginx.conf": "worker_processes auto; # nginx/1.27.3" }]);
  images = {
    digest: vi.fn(async (ref: string) => DIGESTS[ref] ?? "sha256:zzz"),
    config: vi.fn(async () => ({ entrypoint: [], cmd: ["nginx"], env: ["NGINX_VERSION=1.27.3"], labels: {}, exposedPorts: [], workingDir: "" })),
    pull: vi.fn(async (_ref: string, dir: string) => {
      fs.cpSync(layoutDir, dir, { recursive: true });
    }),
    sbom: vi.fn(async (_dir: string, o?: { cyclonedxFile?: string }) => {
      if (o?.cyclonedxFile) {
        fs.mkdirSync(path.dirname(o.cyclonedxFile), { recursive: true });
        fs.writeFileSync(o.cyclonedxFile, "{}");
      }
      return {
        syftVersion: "1.0",
        packages: [
          { name: "nginx", version: "1.27.3-r1", type: "apk", locations: [] },
          { name: "oauth2-proxy", version: "v7.6.0", type: "go-module", locations: [] },
        ],
      };
    }),
  } as never;
});

function deps(create: ChatCreate, now = "2026-11-19T00:00:00Z"): ScanDeps {
  return { images, create, model: "test-model", workDir, now: () => new Date(now), rescanAfterMs: 7 * 86_400_000 };
}

function insert(key: string): EndpointRow {
  upsertEndpoints(db, [rec(key)], "2026-11-18T00:00:00Z");
  return rowToEndpoint(db.prepare("SELECT * FROM endpoints WHERE key=?").get(key));
}

describe("runScan", () => {
  test("success stores components and digests; SBOM reused across endpoints with the same images", async () => {
    const a = insert("a");
    const b = insert("b");
    const create = vi.fn(async () => submitReply(RESULT)) as unknown as ChatCreate;
    expect(await runScan(db, a, deps(create))).toBe("ok");
    expect(await runScan(db, b, deps(create))).toBe("ok");
    expect(images.pull).toHaveBeenCalledTimes(2); // one per distinct image, first endpoint only
    expect(images.sbom).toHaveBeenCalledTimes(2);
    const ep = getEndpoint(db, a.id)!;
    expect(ep.currentScanId).not.toBeNull();
    expect(currentDigests(db, a.id)).toEqual({ web: "sha256:aaa", "oauth2-proxy": "sha256:ppp" });
    const comps = db.prepare("SELECT name, version, confidence, unverified FROM components WHERE scan_id=? ORDER BY name").all(ep.currentScanId);
    expect(comps).toEqual([
      { name: "nginx", version: "1.27.3", confidence: "high", unverified: 0 },
      { name: "oauth2-proxy", version: "7.6.0", confidence: "high", unverified: 0 },
    ]);
    expect(db.prepare("SELECT model, summary, status FROM scans WHERE id=?").get(ep.currentScanId)).toEqual({
      model: "test-model",
      summary: "Static website behind oauth2-proxy.",
      status: "ok",
    });
  });

  test("images are pulled and inspected by the resolved digest, not the moving tag", async () => {
    const a = insert("a");
    const create = vi.fn(async () => submitReply(RESULT)) as unknown as ChatCreate;
    await runScan(db, a, deps(create));
    expect(images.pull).toHaveBeenCalledWith("nginx:1.27@sha256:aaa", expect.any(String));
    expect(images.config).toHaveBeenCalledWith("quay.io/oauth2-proxy/oauth2-proxy:v7.6.0@sha256:ppp");
  });

  test("an invalid first result is corrected in the same conversation", async () => {
    const a = insert("a");
    const replies = [submitReply({ components: [] }), submitReply(RESULT)];
    const create = vi.fn(async () => replies.shift()) as unknown as ChatCreate;
    expect(await runScan(db, a, deps(create))).toBe("ok");
  });

  test("file tools read from the pulled image; temp dirs are removed afterwards", async () => {
    const a = insert("a");
    const replies = [readReply("web", "/etc/nginx/nginx.conf"), submitReply(RESULT)];
    const create = vi.fn(async () => replies.shift()) as unknown as ChatCreate;
    expect(await runScan(db, a, deps(create))).toBe("ok");
    const toolMsg = (create as unknown as ReturnType<typeof vi.fn>).mock.calls[1][0].messages.find(
      (m: { role: string }) => m.role === "tool",
    );
    expect(toolMsg.content).toContain("nginx/1.27.3");
    const tmp = path.join(workDir, "tmp");
    expect(fs.existsSync(tmp) ? fs.readdirSync(tmp) : []).toEqual([]);
  });

  test("an unverified version is downgraded", async () => {
    const a = insert("a");
    const create = vi.fn(async () =>
      submitReply({ ...RESULT, components: [{ ...RESULT.components[0], version: "9.9.9" }] }),
    ) as unknown as ChatCreate;
    await runScan(db, a, deps(create));
    const ep = getEndpoint(db, a.id)!;
    expect(db.prepare("SELECT confidence, unverified FROM components WHERE scan_id=?").get(ep.currentScanId)).toEqual({
      confidence: "low",
      unverified: 1,
    });
  });

  test("LLM failure → failed scan with backoff", async () => {
    const a = insert("a");
    const create = vi.fn(async () => {
      throw new Error("boom");
    }) as unknown as ChatCreate;
    expect(await runScan(db, a, deps(create))).toBe("failed");
    expect(getEndpoint(db, a.id)!.scanFailures).toBe(1);
    expect(db.prepare("SELECT status, error FROM scans").get()).toEqual({ status: "failed", error: "boom" });
  });

  test("image tool failure → failed scan", async () => {
    const a = insert("a");
    images.digest.mockRejectedValueOnce(new Error("registry down"));
    const create = vi.fn() as unknown as ChatCreate;
    expect(await runScan(db, a, deps(create))).toBe("failed");
    expect((db.prepare("SELECT error FROM scans").get() as { error: string }).error).toMatch(/registry down/);
  });

  test("RateLimitedError propagates and is not recorded as a failure", async () => {
    const a = insert("a");
    const create = vi.fn(async () => {
      throw new RateLimitedError(5000);
    }) as unknown as ChatCreate;
    await expect(runScan(db, a, deps(create))).rejects.toBeInstanceOf(RateLimitedError);
    expect(getEndpoint(db, a.id)!.scanFailures).toBe(0);
    expect(db.prepare("SELECT count(*) c FROM scans").get()).toEqual({ c: 0 });
  });

  test("cached digests younger than an hour are reused", async () => {
    const a = insert("a");
    const create = vi.fn(async () => submitReply(RESULT)) as unknown as ChatCreate;
    await runScan(db, a, deps(create, "2026-11-19T00:00:00Z"));
    await runScan(db, a, deps(create, "2026-11-19T00:30:00Z"));
    expect(images.digest).toHaveBeenCalledTimes(2); // two images, resolved once each
    await runScan(db, a, deps(create, "2026-11-19T02:00:00Z"));
    expect(images.digest).toHaveBeenCalledTimes(4);
  });
});

describe("CycloneDX SBOMs for Dependency-Track", () => {
  const ok = () => vi.fn(async () => submitReply(RESULT)) as unknown as ChatCreate;

  test("with sbomDir, the scan's syft run also writes one CycloneDX file per image digest", async () => {
    const sbomDir = path.join(workDir, "sboms");
    expect(await runScan(db, insert("a"), { ...deps(ok()), sbomDir })).toBe("ok");
    expect(images.sbom.mock.calls.map((c) => c[1])).toEqual([
      { cyclonedxFile: path.join(sbomDir, "aaa.cdx.json") },
      { cyclonedxFile: path.join(sbomDir, "ppp.cdx.json") },
    ]);
    expect(fs.readdirSync(sbomDir).sort()).toEqual(["aaa.cdx.json", "ppp.cdx.json"]);
  });

  test("an image whose SBOM predates CycloneDX files is catalogued again, once", async () => {
    const sbomDir = path.join(workDir, "sboms");
    await runScan(db, insert("a"), deps(ok())); // SBOMs in the database only
    expect(images.sbom).toHaveBeenCalledTimes(2);
    await runScan(db, insert("b"), { ...deps(ok()), sbomDir }); // fresh in the database, but no file yet
    expect(images.sbom).toHaveBeenCalledTimes(4);
    await runScan(db, insert("c"), { ...deps(ok()), sbomDir }); // both exist: reused
    expect(images.sbom).toHaveBeenCalledTimes(4);
  });
});

describe("refreshDigests", () => {
  test("marks needs_rescan when an image digest changes", async () => {
    const a = insert("a");
    const create = vi.fn(async () => submitReply(RESULT)) as unknown as ChatCreate;
    await runScan(db, a, deps(create));
    expect(await refreshDigests(db, images, 10, new Date("2026-11-19T03:00:00Z"))).toBe(0);
    DIGESTS["nginx:1.27"] = "sha256:bbb";
    try {
      expect(await refreshDigests(db, images, 10, new Date("2026-11-19T04:00:00Z"))).toBe(1);
      expect(getEndpoint(db, a.id)!.needsRescan).toBe(true);
    } finally {
      DIGESTS["nginx:1.27"] = "sha256:aaa";
    }
  });

  test("registry errors are skipped", async () => {
    const a = insert("a");
    const create = vi.fn(async () => submitReply(RESULT)) as unknown as ChatCreate;
    await runScan(db, a, deps(create));
    images.digest.mockRejectedValue(new Error("down"));
    expect(await refreshDigests(db, images, 10, new Date("2026-11-19T03:00:00Z"))).toBe(0);
  });
});
