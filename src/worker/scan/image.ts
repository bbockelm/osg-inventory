/* eslint-disable @typescript-eslint/no-explicit-any */
import fs from "node:fs";
import path from "node:path";
import { run, toolEnv } from "../exec";

export interface ImageConfig {
  entrypoint: string[];
  cmd: string[];
  env: string[];
  labels: Record<string, string>;
  exposedPorts: string[];
  workingDir: string;
}

export interface Package {
  name: string;
  version: string;
  type: string;
  locations: string[];
}

export interface ImageTools {
  digest(ref: string): Promise<string>;
  config(ref: string): Promise<ImageConfig>;
  pull(ref: string, dir: string): Promise<void>;
  /** syft's package list; with `cyclonedxFile`, the same run also writes a compact CycloneDX SBOM there. */
  sbom(dir: string, o?: { cyclonedxFile?: string }): Promise<{ syftVersion: string; packages: Package[] }>;
}

/** Where the CycloneDX SBOM of an image digest is kept (for Dependency-Track). */
export function cyclonedxFile(dir: string, digest: string): string {
  return path.join(dir, `${digest.replace(/^sha256:/, "")}.cdx.json`);
}

/**
 * syft's CycloneDX output without its file entries: thousands per image, they bury the packages and
 * make up most of the size. Dependencies that pointed at them go too, and so do the serial number and
 * timestamp, which differ on every run: the same image gives the same file, so the push to
 * Dependency-Track sees no change.
 */
export function compactCycloneDx(json: unknown): unknown {
  const bom = { ...(json as any) };
  delete bom.serialNumber;
  if (bom.metadata && typeof bom.metadata === "object") {
    bom.metadata = { ...bom.metadata };
    delete bom.metadata.timestamp;
  }
  const files = new Set((bom.components ?? []).filter((c: any) => c.type === "file").map((c: any) => c["bom-ref"]));
  bom.components = (bom.components ?? []).filter((c: any) => c.type !== "file");
  if (Array.isArray(bom.dependencies)) {
    bom.dependencies = bom.dependencies
      .filter((d: any) => !files.has(d.ref))
      .map((d: any) => (Array.isArray(d.dependsOn) ? { ...d, dependsOn: d.dependsOn.filter((r: string) => !files.has(r)) } : d));
  }
  return bom;
}

export function digestFromRef(ref: string): string | null {
  const m = /@(sha256:[0-9a-f]+)$/i.exec(ref);
  return m ? m[1] : null;
}

export function parseImageConfig(json: unknown): ImageConfig {
  const j = (json ?? {}) as any;
  const c = j.config ?? j.Config ?? {};
  return {
    entrypoint: Array.isArray(c.Entrypoint) ? c.Entrypoint.map(String) : [],
    cmd: Array.isArray(c.Cmd) ? c.Cmd.map(String) : [],
    env: Array.isArray(c.Env) ? c.Env.map(String) : [],
    labels: c.Labels && typeof c.Labels === "object" ? { ...c.Labels } : {},
    exposedPorts: Object.keys(c.ExposedPorts ?? {}),
    workingDir: typeof c.WorkingDir === "string" ? c.WorkingDir : "",
  };
}

export function compactSyft(json: unknown): { syftVersion: string; packages: Package[] } {
  const j = (json ?? {}) as any;
  return {
    syftVersion: String(j.descriptor?.version ?? "unknown"),
    packages: (j.artifacts ?? []).map((a: any) => ({
      name: String(a.name),
      version: String(a.version ?? ""),
      type: String(a.type ?? "unknown"),
      locations: (a.locations ?? []).map((l: any) => String(l.path)),
    })),
  };
}

export function craneImageTools(o: { dockerConfigDir?: string; platform?: string } = {}): ImageTools {
  const crane = process.env.CRANE_BIN ?? "crane";
  const syft = process.env.SYFT_BIN ?? "syft";
  const platform = o.platform ?? "linux/amd64";
  const env = toolEnv(o.dockerConfigDir ? { DOCKER_CONFIG: o.dockerConfigDir } : {});
  return {
    async digest(ref) {
      const pinned = digestFromRef(ref);
      if (pinned) return pinned;
      return (await run(crane, ["digest", "--platform", platform, "--", ref], { env, timeoutMs: 120_000 })).stdout.trim();
    },
    async config(ref) {
      const { stdout } = await run(crane, ["config", "--platform", platform, "--", ref], { env, timeoutMs: 120_000 });
      return parseImageConfig(JSON.parse(stdout));
    },
    async pull(ref, dir) {
      await run(crane, ["pull", "--format=oci", "--platform", platform, "--", ref, dir], { env, timeoutMs: 30 * 60_000 });
    },
    async sbom(dir, o = {}) {
      let cdx = o.cyclonedxFile;
      if (cdx) {
        try {
          fs.mkdirSync(path.dirname(cdx), { recursive: true });
        } catch (e) {
          console.warn(JSON.stringify({ ts: new Date().toISOString(), event: "scan.cyclonedx_error", file: cdx, error: (e as Error).message }));
          cdx = undefined;
        }
      }
      const raw = cdx ? `${cdx}.syft.tmp` : undefined;
      try {
        const { stdout } = await run(
          syft,
          ["scan", "-o", "syft-json", ...(raw ? ["-o", `cyclonedx-json=${raw}`] : []), "-q", "--", `oci-dir:${dir}`],
          { env: { ...env, SYFT_CHECK_FOR_APP_UPDATE: "false" }, timeoutMs: 30 * 60_000 },
        );
        if (cdx && raw) {
          // Best effort: the scan needs only syft's package list, so a CycloneDX file that can't be
          // written is reported and the scan goes on (the next scan of this image tries again).
          try {
            // Written whole, then renamed: a reader never sees half a file.
            fs.writeFileSync(`${cdx}.tmp`, JSON.stringify(compactCycloneDx(JSON.parse(fs.readFileSync(raw, "utf8")))));
            fs.renameSync(`${cdx}.tmp`, cdx);
          } catch (e) {
            console.warn(JSON.stringify({ ts: new Date().toISOString(), event: "scan.cyclonedx_error", file: cdx, error: (e as Error).message }));
          }
        }
        return compactSyft(JSON.parse(stdout));
      } finally {
        if (raw) fs.rmSync(raw, { force: true });
        if (cdx) fs.rmSync(`${cdx}.tmp`, { force: true });
      }
    },
  };
}
