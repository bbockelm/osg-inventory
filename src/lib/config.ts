import crypto from "node:crypto";
import fs from "node:fs";
import YAML from "yaml";
import type { EntryPoint, HelmRepoConfig, InventoryConfig, WorkerEnv } from "./types";

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function requireString(obj: Record<string, unknown>, key: string, where: string): string {
  const v = obj[key];
  if (typeof v !== "string" || v.trim() === "") {
    throw new ConfigError(`${where}.${key} is required`);
  }
  return v;
}

function optionalString(obj: Record<string, unknown>, key: string, where: string): string | undefined {
  const v = obj[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string") throw new ConfigError(`${where}.${key} must be a string`);
  return v;
}

export function parseConfig(text: string): InventoryConfig {
  const raw: unknown = YAML.parse(text) ?? {};
  if (!isObject(raw)) throw new ConfigError("config must be a mapping");

  const repoRaw = raw.repo;
  if (!isObject(repoRaw)) throw new ConfigError("repo.url is required");
  const repo = {
    url: requireString(repoRaw, "url", "repo"),
    branch: optionalString(repoRaw, "branch", "repo") ?? "master",
  };

  const epRaw = raw.entrypoints ?? [];
  if (!Array.isArray(epRaw)) throw new ConfigError("entrypoints must be a list");
  const entrypoints: EntryPoint[] = epRaw.map((e, i) => {
    const where = `entrypoints[${i}]`;
    if (!isObject(e)) throw new ConfigError(`${where} must be a mapping`);
    const ep: EntryPoint = {
      cluster: requireString(e, "cluster", where),
      namespace: requireString(e, "namespace", where),
      path: requireString(e, "path", where),
      enabled: e.enabled === undefined ? true : Boolean(e.enabled),
    };
    const note = optionalString(e, "note", where);
    if (note !== undefined) ep.note = note;
    return ep;
  });

  const kcRaw = raw.kubeconfigs ?? {};
  if (!isObject(kcRaw)) throw new ConfigError("kubeconfigs must be a mapping");
  const kubeconfigs: Record<string, string> = {};
  for (const [k, v] of Object.entries(kcRaw)) {
    if (typeof v !== "string") throw new ConfigError(`kubeconfigs.${k} must be a string`);
    kubeconfigs[k] = v;
  }

  const hrRaw = raw.helmRepositories ?? [];
  if (!Array.isArray(hrRaw)) throw new ConfigError("helmRepositories must be a list");
  const helmRepositories: HelmRepoConfig[] = hrRaw.map((h, i) => {
    const where = `helmRepositories[${i}]`;
    if (!isObject(h)) throw new ConfigError(`${where} must be a mapping`);
    const r: HelmRepoConfig = {
      name: requireString(h, "name", where),
      url: requireString(h, "url", where),
    };
    const ns = optionalString(h, "namespace", where);
    if (ns) r.namespace = ns;
    return r;
  });

  return { repo, entrypoints, kubeconfigs, helmRepositories };
}

export function loadConfig(path: string): { config: InventoryConfig; hash: string } {
  const text = fs.readFileSync(path, "utf8");
  const hash = crypto.createHash("sha256").update(text).digest("hex");
  return { config: parseConfig(text), hash };
}

const UNITS: Record<string, number> = { s: 1_000, m: 60_000, h: 3_600_000, d: 86_400_000 };

export function parseDuration(s: string): number {
  const m = /^\s*(\d+(?:\.\d+)?)\s*([smhd])\s*$/.exec(s);
  if (!m) throw new ConfigError(`invalid duration "${s}" (use e.g. 90s, 10m, 1h, 7d)`);
  return Math.round(Number(m[1]) * UNITS[m[2]]);
}

export function loadEnv(env: Record<string, string | undefined>): WorkerEnv {
  const inventoryConfig = env.INVENTORY_CONFIG;
  if (!inventoryConfig) throw new ConfigError("INVENTORY_CONFIG is required");
  const opt = (k: string) => (env[k] && env[k]!.trim() !== "" ? env[k] : undefined);
  const workDir = opt("WORK_DIR") ?? "work";
  const dtUrl = opt("DT_URL");
  const dtApiKey = opt("DT_API_KEY");
  return {
    inventoryConfig,
    gitSshKeyPath: opt("GIT_SSH_KEY_PATH"),
    repoPath: opt("REPO_PATH"),
    syncIntervalMs: parseDuration(opt("SYNC_INTERVAL") ?? "10m"),
    scanIntervalMs: parseDuration(opt("SCAN_INTERVAL") ?? "5m"),
    rescanAfterMs: parseDuration(opt("RESCAN_AFTER") ?? "7d"),
    nrpApiBase: opt("NRP_API_BASE") ?? "https://ellm.nrp-nautilus.io/v1",
    nrpApiKey: opt("NRP_API_KEY"),
    nrpModel: opt("NRP_MODEL"),
    dbPath: opt("DB_PATH") ?? "data/inventory.db",
    workDir,
    tmpDir: opt("TMP_DIR") ?? `${workDir}/tmp`,
    sbomDir: `${workDir}/sboms`,
    registryAuth: opt("REGISTRY_AUTH"),
    dependencyTrack:
      dtUrl && dtApiKey
        ? { url: dtUrl.replace(/\/+$/, ""), apiKey: dtApiKey.trim(), intervalMs: parseDuration(opt("DT_PUSH_INTERVAL") ?? "1h") }
        : undefined,
  };
}
