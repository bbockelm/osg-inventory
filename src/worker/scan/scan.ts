import fs from "node:fs";
import path from "node:path";
import type { DB } from "@/lib/db/db";
import { rowToEndpoint } from "@/lib/db/endpoints";
import {
  currentDigests,
  getImage,
  getSbom,
  markNeedsRescan,
  putImage,
  putSbom,
  saveScanFailure,
  saveScanSuccess,
} from "@/lib/db/scans";
import type { ContainerInfo, EndpointRow } from "@/lib/types";
import { buildEvidence, evidenceText, type ImageFacts } from "./evidence";
import { cyclonedxFile, type ImageConfig, type ImageTools, type Package } from "./image";
import { RateLimitedError, runScanConversation, type ChatCreate } from "./llm";
import { OciImageFs } from "./ociFs";
import { applyHallucinationCheck, validateScanOutput } from "./validate";

export interface ScanDeps {
  images: ImageTools;
  create: ChatCreate;
  model: string;
  workDir: string;
  /** Where image layouts are pulled; defaults to WORK_DIR/tmp. */
  tmpDir?: string;
  /** When set, each image's syft run also writes a CycloneDX SBOM here (for Dependency-Track). */
  sbomDir?: string;
  now(): Date;
  rescanAfterMs: number;
}

const DIGEST_TTL_MS = 3_600_000;
const SEARCH_CAP = 50;
const READ_FILE_CAP = 16_384;

/** The image reference pinned to a resolved digest, so pull/config read exactly what was recorded. */
export function pinRef(ref: string, digest: string): string {
  const at = ref.indexOf("@");
  return `${at >= 0 ? ref.slice(0, at) : ref}@${digest}`;
}

function scannableContainers(ep: EndpointRow): ContainerInfo[] {
  return ep.backend.workloads.flatMap((w) => w.containers).filter((c) => c.image);
}

export async function runScan(db: DB, ep: EndpointRow, deps: ScanDeps): Promise<"ok" | "failed"> {
  const startedAt = deps.now().toISOString();
  const tmpRoot = deps.tmpDir ?? path.join(deps.workDir, "tmp");
  fs.mkdirSync(tmpRoot, { recursive: true });
  const pulled = new Map<string, string>();
  const opened = new Map<string, OciImageFs>();

  const digestOf = new Map<string, string>();
  const pullTo = async (ref: string): Promise<string> => {
    const existing = pulled.get(ref);
    if (existing) return existing;
    const dir = fs.mkdtempSync(path.join(tmpRoot, "img-"));
    pulled.set(ref, dir);
    const digest = digestOf.get(ref);
    await deps.images.pull(digest ? pinRef(ref, digest) : ref, path.join(dir, "oci"));
    return dir;
  };
  const openFs = async (ref: string): Promise<OciImageFs> => {
    const cached = opened.get(ref);
    if (cached) return cached;
    const dir = await pullTo(ref);
    const f = await OciImageFs.open(path.join(dir, "oci"));
    opened.set(ref, f);
    return f;
  };

  try {
    const containers = scannableContainers(ep);
    const now = deps.now();
    const factsByRef = new Map<string, ImageFacts>();
    for (const ref of new Set(containers.map((c) => c.image))) {
      const cachedImg = getImage(db, ref);
      let digest: string;
      if (cachedImg && now.getTime() - Date.parse(cachedImg.resolvedAt) < DIGEST_TTL_MS) {
        digest = cachedImg.digest;
      } else {
        digest = await deps.images.digest(ref);
        putImage(db, ref, digest, now.toISOString());
      }
      digestOf.set(ref, digest);
      let sbom = getSbom(db, digest);
      const cdx = deps.sbomDir ? cyclonedxFile(deps.sbomDir, digest) : undefined;
      if (!sbom || now.getTime() - Date.parse(sbom.generatedAt) >= deps.rescanAfterMs || (cdx && !fs.existsSync(cdx))) {
        const dir = await pullTo(ref);
        const s = await deps.images.sbom(path.join(dir, "oci"), cdx ? { cyclonedxFile: cdx } : undefined);
        const config = await deps.images.config(pinRef(ref, digest));
        putSbom(db, digest, { syftVersion: s.syftVersion, imageConfig: config, packages: s.packages }, now.toISOString());
        sbom = { generatedAt: now.toISOString(), syftVersion: s.syftVersion, imageConfig: config, packages: s.packages };
      }
      factsByRef.set(ref, {
        ref,
        digest,
        config: sbom.imageConfig as ImageConfig,
        packages: sbom.packages as Package[],
      });
    }

    const facts: Record<string, ImageFacts> = {};
    const digests: Record<string, string> = {};
    for (const c of containers) {
      const f = factsByRef.get(c.image)!;
      facts[c.name] = f;
      digests[c.name] = f.digest;
    }
    const refFor = (container: string): string => {
      const c = containers.find((x) => x.name === container);
      if (!c) throw new Error(`unknown container ${container}`);
      return c.image;
    };
    const allPackages = [...factsByRef.values()].flatMap((f) => f.packages);

    const primary = containers.find((c) => c.primary)?.name ?? containers[0]?.name ?? "";
    const evidence = buildEvidence(ep, facts);
    const { output, toolOutputs } = await runScanConversation({
      validate: (raw) => validateScanOutput(raw, containers.map((c) => c.name), primary),
      create: deps.create,
      model: deps.model,
      evidence,
      tools: {
        async searchPackages(pattern) {
          const p = pattern.toLowerCase();
          const lines = [
            ...new Set(allPackages.filter((x) => x.name.toLowerCase().includes(p)).map((x) => `${x.name} ${x.version} ${x.type}`)),
          ];
          if (lines.length === 0) return "no packages match";
          return lines.slice(0, SEARCH_CAP).join("\n") + (lines.length > SEARCH_CAP ? "\n…[truncated]" : "");
        },
        async listDir(container, p) {
          const entries = await (await openFs(refFor(container))).listDir(p);
          return entries.length ? entries.join("\n") : "(empty or missing directory)";
        },
        async readFile(container, p) {
          return (await (await openFs(refFor(container))).readFile(p, READ_FILE_CAP)) ?? "(file not found)";
        },
      },
    });

    const out = output!;
    const corpus = [
      evidenceText(evidence),
      ...toolOutputs,
      ...allPackages.map((x) => `${x.name} ${x.version}`),
      ...[...factsByRef.values()].flatMap((f) => [...f.config.env, ...Object.entries(f.config.labels).map(([k, v]) => `${k}=${v}`)]),
      ...containers.map((c) => c.image),
    ].join("\n");
    const checked = applyHallucinationCheck(out, corpus);
    saveScanSuccess(
      db,
      ep.id,
      { model: deps.model, contextHash: ep.contextHash, digests, output: checked, startedAt, finishedAt: deps.now().toISOString() },
      deps.rescanAfterMs,
    );
    return "ok";
  } catch (e) {
    if (e instanceof RateLimitedError) throw e;
    saveScanFailure(db, ep.id, {
      model: deps.model,
      error: e instanceof Error ? e.message : String(e),
      startedAt,
      finishedAt: deps.now().toISOString(),
    });
    return "failed";
  } finally {
    for (const dir of pulled.values()) fs.rmSync(dir, { recursive: true, force: true });
  }
}

export async function refreshDigests(db: DB, images: ImageTools, limit: number, now: Date): Promise<number> {
  const rows = db
    .prepare("SELECT * FROM endpoints WHERE removed_at IS NULL AND current_scan_id IS NOT NULL")
    .all()
    .map(rowToEndpoint);
  const resolvedAt = (ref: string) => getImage(db, ref)?.resolvedAt ?? "";
  const oldest = (ep: EndpointRow) =>
    scannableContainers(ep)
      .map((c) => resolvedAt(c.image))
      .sort()[0] ?? "";
  rows.sort((a, b) => (oldest(a) < oldest(b) ? -1 : oldest(a) > oldest(b) ? 1 : 0));

  const fresh = new Map<string, string | null>();
  let changed = 0;
  for (const ep of rows.slice(0, limit)) {
    const current = currentDigests(db, ep.id) ?? {};
    let differs = false;
    for (const c of scannableContainers(ep)) {
      if (!fresh.has(c.image)) {
        try {
          const d = await images.digest(c.image);
          putImage(db, c.image, d, now.toISOString());
          fresh.set(c.image, d);
        } catch {
          fresh.set(c.image, null);
        }
      }
      const d = fresh.get(c.image);
      if (d && current[c.name] && current[c.name] !== d) differs = true;
    }
    if (differs) {
      markNeedsRescan(db, ep.id);
      changed++;
    }
  }
  return changed;
}
