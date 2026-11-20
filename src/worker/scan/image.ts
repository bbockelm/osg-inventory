/* eslint-disable @typescript-eslint/no-explicit-any */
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
  sbom(dir: string): Promise<{ syftVersion: string; packages: Package[] }>;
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
    async sbom(dir) {
      const { stdout } = await run(syft, ["scan", "-o", "syft-json", "-q", "--", `oci-dir:${dir}`], {
        env: { ...env, SYFT_CHECK_FOR_APP_UPDATE: "false" },
        timeoutMs: 30 * 60_000,
      });
      return compactSyft(JSON.parse(stdout));
    },
  };
}
