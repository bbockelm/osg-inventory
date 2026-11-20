/**
 * Load the inventory into Dependency-Track: what prototypes/dependency-track/push.ts does from a
 * laptop, run by the worker on a timer (DT_URL, DT_API_KEY, DT_PUSH_INTERVAL).
 *
 * - Endpoints come straight from the database, as the JSON export would give them.
 * - Project tree, versions, tags, properties and BOMs as in bom.ts.
 * - Only endpoints whose project or BOM changed since the last push are written: each upload makes
 *   DT re-analyse the BOM. A project removed or set inactive in DT counts as changed.
 * - SBOMs are the CycloneDX files the scans write (scan.ts, one per image digest); an image not
 *   scanned yet gets a BOM of its service and products only, tagged "sbom:none".
 * - Endpoints gone from the inventory keep their projects, set inactive.
 *
 * Authentication is an API key (X-Api-Key) of a DT team with VIEW_PORTFOLIO,
 * PORTFOLIO_MANAGEMENT_CREATE/READ/UPDATE and BOM_UPLOAD; with SYSTEM_CONFIGURATION_READ/UPDATE
 * new clusters are also attached to the digest notification rules configure.ts creates.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import type { DB } from "@/lib/db/db";
import { getInventory } from "@/lib/db/read";
import { getImage } from "@/lib/db/scans";
import { getState } from "@/lib/db/syncRuns";
import { jsonRow } from "@/lib/export";
import { cyclonedxFile } from "../scan/image";
import { desiredProject, projectNames, shortDigest, type DesiredProject, type Endpoint } from "./bom";

/** Bump when bom.ts changes what it writes, so every project is pushed again once. */
const FORMAT = 1;

/** Notification rules that must cover every cluster project (scheduled rules need explicit projects). */
const DIGEST_RULES = ["Worklist: weekday digest"];

/** Give up on a run after this many endpoints in a row failed: DT is probably down. */
const MAX_CONSECUTIVE_FAILURES = 5;

export interface DtApi {
  url: string;
  /** `p` is the path below /api, e.g. "/v1/project". */
  call(method: string, p: string, body?: unknown): Promise<Response>;
}

/** DT's REST API with an API key. `stop` cancels calls in flight (the worker shutting down). */
export function dtApi(url: string, apiKey: string, fetchImpl: typeof fetch = fetch, stop?: AbortSignal): DtApi {
  const base = url.replace(/\/+$/, "");
  return {
    url: base,
    call(method, p, body) {
      const headers: Record<string, string> = { "X-Api-Key": apiKey };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      const timeout = AbortSignal.timeout(120_000);
      return fetchImpl(`${base}/api${p}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: stop ? AbortSignal.any([stop, timeout]) : timeout,
      });
    },
  };
}

export interface PushDeps {
  dt: DtApi;
  /** Where the scans keep CycloneDX SBOMs (WORK_DIR/sboms). */
  sbomDir: string;
  now?: () => Date;
  signal?: AbortSignal;
  log?: (event: string, fields: Record<string, unknown>) => void;
}

export interface PushSummary {
  endpoints: number;
  pushed: number;
  unchanged: number;
  failed: number;
  retired: number;
  aborted: boolean;
}

interface ProjectRef {
  uuid: string;
  name: string;
  version?: string;
  active: boolean;
  classifier?: string;
  tags?: { name: string }[];
}

async function check(r: Response, what: string): Promise<Response> {
  if (!r.ok) throw new Error(`${what}: ${r.status} ${(await r.text()).slice(0, 300)}`);
  return r;
}

async function getJson<T>(dt: DtApi, p: string): Promise<T> {
  return (await (await check(await dt.call("GET", p), `GET ${p}`)).json()) as T;
}

/** Every active project, by "name\0version". */
async function activeProjects(dt: DtApi): Promise<Map<string, ProjectRef>> {
  const out = new Map<string, ProjectRef>();
  for (let page = 1; ; page++) {
    const list = await getJson<ProjectRef[]>(dt, `/v1/project?excludeInactive=true&pageSize=100&pageNumber=${page}`);
    for (const p of list) out.set(`${p.name}\0${p.version ?? ""}`, p);
    if (list.length < 100) return out;
  }
}

async function patchProject(dt: DtApi, uuid: string, changes: Record<string, unknown>): Promise<void> {
  await check(await dt.call("PATCH", `/v1/project/${uuid}`, changes), `patch project ${uuid}`);
}

/** Create the project, or update the one with this name and version. Returns its uuid. */
async function ensureProject(
  dt: DtApi,
  p: { name: string; version?: string; classifier: string; description?: string; parent?: string; tags: string[]; externalReferences?: unknown; collection?: boolean; latest?: boolean },
): Promise<string> {
  const qs = new URLSearchParams({ name: p.name });
  if (p.version) qs.set("version", p.version);
  const found = await dt.call("GET", `/v1/project/lookup?${qs}`);
  if (found.status !== 404) await check(found, `lookup ${p.name}`);
  const existing = found.ok ? ((await found.json()) as { uuid: string }).uuid : null;
  const body = {
    name: p.name,
    version: p.version,
    classifier: p.classifier,
    description: p.description,
    parent: p.parent ? { uuid: p.parent } : undefined,
    tags: p.tags.map((name) => ({ name })),
    externalReferences: p.externalReferences,
    // Cluster and namespace projects roll up their children's risk instead of holding a BOM.
    collectionLogic: p.collection ? "AGGREGATE_DIRECT_CHILDREN" : undefined,
    isLatest: p.latest,
    active: true,
  };
  if (existing) {
    await check(await dt.call("POST", "/v1/project", { ...body, uuid: existing }), `update ${p.name}`);
    return existing;
  }
  return ((await (await check(await dt.call("PUT", "/v1/project", body), `create ${p.name}`)).json()) as { uuid: string }).uuid;
}

/** Write the project's osg properties that differ from what DT has. */
async function syncProperties(dt: DtApi, uuid: string, props: Record<string, string>): Promise<void> {
  const current = new Map(
    (await getJson<{ groupName: string; propertyName: string; propertyValue: string }[]>(dt, `/v1/project/${uuid}/property`))
      .filter((p) => p.groupName === "osg")
      .map((p) => [p.propertyName, p.propertyValue]),
  );
  for (const [name, raw] of Object.entries(props)) {
    const value = raw.slice(0, 1000);
    if (!value || current.get(name) === value) continue;
    const body = { groupName: "osg", propertyName: name, propertyValue: value, propertyType: "STRING" };
    await check(await dt.call(current.has(name) ? "POST" : "PUT", `/v1/project/${uuid}/property`, body), `property ${name}`);
  }
}

/**
 * Before an endpoint's current image is written: set its other versions inactive, and if the current
 * tag now points at a different digest, move the old image aside as "<tag> (<old digest>)".
 */
async function retireOldImages(dt: DtApi, name: string, version: string, digest: string | null, log: PushDeps["log"]): Promise<void> {
  const versions = (await getJson<ProjectRef[]>(dt, `/v1/project?${new URLSearchParams({ name, pageSize: "100" })}`)).filter((p) => p.name === name);
  const taken = new Set(versions.map((p) => p.version ?? ""));
  for (const p of versions) {
    if (p.version === version) {
      if (!digest) continue;
      const props = await getJson<{ groupName: string; propertyName: string; propertyValue: string }[]>(dt, `/v1/project/${p.uuid}/property`);
      const old = props.find((x) => x.groupName === "osg" && x.propertyName === "digest")?.propertyValue;
      if (!old || old === digest) continue;
      // A tag that went back to an image it had before already has "<tag> (<digest>)": number the next one.
      let aside = `${version} (${shortDigest(old)})`;
      for (let n = 2; taken.has(aside); n++) aside = `${version} (${shortDigest(old)}) ${n}`;
      taken.add(aside);
      await patchProject(dt, p.uuid, { version: aside, active: false, isLatest: false });
      log?.("dt.image_moved", { project: name, version, from: shortDigest(old), to: shortDigest(digest) });
    } else if (p.active) {
      await patchProject(dt, p.uuid, { active: false, isLatest: false });
    }
  }
}

/** Attach cluster projects to the digest rules; skipped quietly without permission to read them. */
async function coverInDigests(dt: DtApi, clusters: string[]): Promise<void> {
  const r = await dt.call("GET", "/v1/notification/rule");
  if (!r.ok) return;
  for (const rule of (await r.json()) as { uuid: string; name: string; projects?: { uuid: string }[] }[]) {
    if (!DIGEST_RULES.includes(rule.name)) continue;
    for (const c of clusters) {
      if (rule.projects?.some((p) => p.uuid === c)) continue;
      await dt.call("POST", `/v1/notification/rule/${rule.uuid}/project/${c}`);
    }
  }
}

function hashOf(d: DesiredProject, parent: string): string {
  return crypto.createHash("sha256").update(JSON.stringify({ FORMAT, parent, d })).digest("hex");
}

/** Push the inventory to Dependency-Track. Null when there is nothing to push yet (no finished sync). */
export async function pushInventory(db: DB, deps: PushDeps): Promise<PushSummary | null> {
  const { dt, log } = deps;
  const now = deps.now ?? (() => new Date());
  const inv = getInventory(db, {});
  if (!inv.header.commitSha || inv.rows.length === 0) return null;
  const ctx = { repoUrl: getState(db, "repo_url") ?? undefined, commitSha: inv.header.commitSha };
  const eps: Endpoint[] = inv.rows.map((r) => jsonRow(r, ctx));
  const names = projectNames(eps);
  const summary: PushSummary = { endpoints: eps.length, pushed: 0, unchanged: 0, failed: 0, retired: 0, aborted: false };

  const active = await activeProjects(dt);
  const collection = async (name: string, p: Omit<Parameters<typeof ensureProject>[1], "name" | "classifier" | "collection">) =>
    active.get(`${name}\0`)?.uuid ?? (await ensureProject(dt, { name, classifier: "PLATFORM", collection: true, ...p }));
  const clusters = new Map<string, string>();
  const namespaces = new Map<string, string>();
  for (const e of eps) {
    if (!clusters.has(e.cluster)) {
      clusters.set(e.cluster, await collection(e.cluster, { description: `Kubernetes cluster ${e.cluster}`, tags: [`cluster:${e.cluster}`] }));
    }
    const ns = `${e.cluster}/${e.namespace}`;
    if (!namespaces.has(ns)) {
      namespaces.set(ns, await collection(ns, { parent: clusters.get(e.cluster), tags: [`cluster:${e.cluster}`, `namespace:${e.namespace}`] }));
    }
  }
  await coverInDigests(dt, [...clusters.values()]);

  const stored = db.prepare("SELECT version, uuid, hash FROM dt_projects WHERE name=?");
  const save = db.prepare(
    `INSERT INTO dt_projects (name, version, uuid, hash, pushed_at) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(name) DO UPDATE SET version=excluded.version, uuid=excluded.uuid, hash=excluded.hash, pushed_at=excluded.pushed_at`,
  );
  let failedInARow = 0;
  for (const e of eps) {
    if (deps.signal?.aborted) {
      summary.aborted = true;
      break;
    }
    const name = names.get(e.key)!;
    const digest = e.image ? (getImage(db, e.image)?.digest ?? null) : null;
    const file = digest ? cyclonedxFile(deps.sbomDir, digest) : null;
    const sbom = file && fs.existsSync(file) ? fs.readFileSync(file, "utf8") : null;
    const d = desiredProject(e, name, digest, sbom);
    const parent = namespaces.get(`${e.cluster}/${e.namespace}`)!;
    const hash = hashOf(d, parent);
    const last = stored.get(name) as { version: string; uuid: string; hash: string } | undefined;
    if (last?.hash === hash && active.get(`${name}\0${d.version}`)?.uuid === last.uuid) {
      summary.unchanged++;
      continue;
    }
    try {
      await retireOldImages(dt, name, d.version, digest, log);
      const uuid = await ensureProject(dt, {
        name,
        version: d.version,
        classifier: "CONTAINER",
        description: d.description,
        parent,
        tags: d.tags,
        externalReferences: d.externalReferences,
        latest: true,
      });
      await syncProperties(dt, uuid, d.properties);
      // DT accepts the BOM here and processes it later; a BOM it fails to process is not noticed,
      // so it is not sent again until the endpoint changes.
      const bom = Buffer.from(d.bom).toString("base64");
      await check(await dt.call("PUT", "/v1/bom", { project: uuid, bom }), `BOM for ${name}`);
      save.run(name, d.version, uuid, hash, now().toISOString());
      summary.pushed++;
      failedInARow = 0;
    } catch (err) {
      summary.failed++;
      log?.("dt.endpoint_error", { project: name, error: err instanceof Error ? err.message : String(err) });
      if (++failedInARow >= MAX_CONSECUTIVE_FAILURES) throw new Error(`${failedInARow} endpoints in a row failed; last: ${String(err)}`);
    }
  }
  if (summary.aborted) return summary;

  // Endpoints gone from the inventory keep their projects, inactive. Only clusters this inventory
  // covers are touched, so a partial or test inventory can't retire everything else.
  const covered = new Set(eps.map((e) => `cluster:${e.cluster}`));
  const current = new Set(names.values());
  for (const p of active.values()) {
    const ours = p.classifier === "CONTAINER" && (p.tags ?? []).some((t) => covered.has(t.name));
    if (!ours || current.has(p.name)) continue;
    await patchProject(dt, p.uuid, { active: false, isLatest: false });
    summary.retired++;
  }
  return summary;
}
