/**
 * Prototype glue: load the OSG inventory into Dependency-Track.
 *
 *   npx tsx prototypes/dependency-track/push.ts [--max-images 20] [--images img1,img2] [--inventory http://localhost:3000] [--dt http://localhost:8080] [--password-file FILE]
 *
 * Run configure.ts first on a new instance: it sets up the policies, feeds and alert rules this relies on.
 *
 * The worker does the same by itself when DT_URL and DT_API_KEY are set (src/worker/dtrack/push.ts),
 * using the SBOMs its scans write instead of running syft here. Both build projects and BOMs with
 * src/worker/dtrack/bom.ts. Use this script for a local instance; don't point both at the same one
 * (they resolve image digests differently, so each would see the other's images as moved tags).
 *
 * - Endpoints come from the inventory app's JSON export (the sync/render work stays in our worker).
 * - Project tree: cluster -> cluster/namespace -> one project per endpoint (address, image tag as version),
 *   tagged with cluster, namespace and type, with endpoint details as project properties and the
 *   AI summary as the description.
 * - Image history: each image an endpoint has run is a version of its project. The current image is the
 *   active, latest version; earlier images stay as inactive versions (out of metrics and default
 *   searches, still there to answer "what ran here last month"). A tag that moved to a new digest keeps
 *   its old image as "<tag> (<old digest>)". Endpoints gone from the inventory are set inactive.
 * - SBOMs: syft reads each image straight from its registry, pinned to the digest crane resolves
 *   (CycloneDX JSON, cached per digest); components the scan called important get osg:* properties.
 *   Only the most common images are catalogued (--max-images) to keep the prototype quick.
 */
import { execFile, execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { desiredProject, projectNames, repoOf, shortDigest as short, type Endpoint } from "../../src/worker/dtrack/bom";
import { arg, connect, LOCAL_DT, passwordFileFor, type Dt } from "./dt-client";

const INVENTORY = arg("inventory", "http://localhost:3000");
const DT = arg("dt", LOCAL_DT).replace(/\/$/, "");
const MAX_IMAGES = Number(arg("max-images", "20"));
const EXTRA_IMAGES = arg("images", "").split(",").filter(Boolean); // catalogued in addition to the top --max-images
const HERE = path.dirname(new URL(import.meta.url).pathname);
const CACHE = path.join(HERE, ".cache", "sboms");
const PASSWORD_FILE = arg("password-file", passwordFileFor(DT));

// ---------- Dependency-Track API ----------

let client: Dt;

/** Every call goes through the shared client (see dt-client.ts for how it logs in). */
function dt(method: string, p: string, body?: unknown, form?: URLSearchParams): Promise<Response> {
  return client.call(method, p, body, form);
}

interface ProjectRef { uuid: string; name: string; version?: string; active: boolean; classifier?: string; tags?: { name: string }[] }

/** Every version of a project, active or not. */
async function versionsOf(name: string): Promise<ProjectRef[]> {
  const r = await dt("GET", `/v1/project?${new URLSearchParams({ name, pageSize: "100" })}`);
  if (!r.ok) throw new Error(`versions of ${name}: ${r.status} ${await r.text()}`);
  return ((await r.json()) as ProjectRef[]).filter((p) => p.name === name);
}

async function getProperty(uuid: string, name: string): Promise<string | null> {
  const r = await dt("GET", `/v1/project/${uuid}/property`);
  if (!r.ok) return null;
  const props = (await r.json()) as { groupName: string; propertyName: string; propertyValue: string }[];
  return props.find((p) => p.groupName === "osg" && p.propertyName === name)?.propertyValue ?? null;
}

async function patchProject(uuid: string, changes: Record<string, unknown>): Promise<void> {
  const r = await dt("PATCH", `/v1/project/${uuid}`, changes);
  if (!r.ok) console.warn(`  patch ${uuid}: ${r.status} ${(await r.text()).slice(0, 200)}`);
}

/**
 * Before an endpoint's current image is written: set its other versions inactive, and if the current
 * tag now points at a different digest, move the old image aside as "<tag> (<old digest>)".
 */
async function retireOldImages(name: string, version: string, digest: string | null): Promise<void> {
  const versions = await versionsOf(name);
  const taken = new Set(versions.map((p) => p.version ?? ""));
  for (const p of versions) {
    if (p.version === version) {
      if (!digest) continue;
      const old = await getProperty(p.uuid, "digest");
      if (!old || old === digest) continue;
      // A tag that went back to an image it had before already has "<tag> (<digest>)": number the next one.
      let aside = `${version} (${short(old)})`;
      for (let n = 2; taken.has(aside); n++) aside = `${version} (${short(old)}) ${n}`;
      taken.add(aside);
      await patchProject(p.uuid, { version: aside, active: false, isLatest: false });
      console.log(`  ${name}: ${version} moved from ${short(old)} to ${short(digest)}; old image kept inactive`);
    } else if (p.active) {
      await patchProject(p.uuid, { active: false, isLatest: false });
      console.log(`  ${name}: image ${p.version} replaced by ${version}; old image kept inactive`);
    }
  }
}

async function lookupProject(name: string, version?: string): Promise<string | null> {
  const qs = new URLSearchParams({ name });
  if (version) qs.set("version", version);
  const r = await dt("GET", `/v1/project/lookup?${qs}`);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`lookup ${name}: ${r.status} ${await r.text()}`);
  return ((await r.json()) as { uuid: string }).uuid;
}

async function ensureProject(p: {
  name: string; version?: string; classifier: string; description?: string; parent?: string; tags?: string[];
  externalReferences?: { type: string; url: string }[]; collection?: boolean; latest?: boolean;
}): Promise<string> {
  const existing = await lookupProject(p.name, p.version);
  const body = {
    name: p.name,
    version: p.version,
    classifier: p.classifier,
    description: p.description,
    parent: p.parent ? { uuid: p.parent } : undefined,
    tags: (p.tags ?? []).map((name) => ({ name })),
    externalReferences: p.externalReferences,
    // Cluster and namespace projects roll up their children's risk instead of holding a BOM.
    collectionLogic: p.collection ? "AGGREGATE_DIRECT_CHILDREN" : undefined,
    isLatest: p.latest,
    active: true,
  };
  if (existing) {
    const r = await dt("POST", "/v1/project", { ...body, uuid: existing });
    if (!r.ok) console.warn(`  update ${p.name}: ${r.status} ${(await r.text()).slice(0, 200)}`);
    return existing;
  }
  const r = await dt("PUT", "/v1/project", body);
  if (!r.ok) throw new Error(`create ${p.name}: ${r.status} ${(await r.text()).slice(0, 300)}`);
  return ((await r.json()) as { uuid: string }).uuid;
}

async function setProperty(uuid: string, name: string, value: string): Promise<void> {
  if (!value) return;
  const body = { groupName: "osg", propertyName: name, propertyValue: value.slice(0, 1000), propertyType: "STRING" };
  let r = await dt("PUT", `/v1/project/${uuid}/property`, body);
  if (r.status === 409) r = await dt("POST", `/v1/project/${uuid}/property`, body);
  if (!r.ok) console.warn(`  property ${name}: ${r.status} ${(await r.text()).slice(0, 200)}`);
}

/** Notification rules that must cover every cluster project (scheduled rules need explicit projects). */
const DIGEST_RULES = ["Worklist: weekday digest"];

/** Attach a cluster project to the digest rules, so a cluster added to the inventory is covered too. */
async function coverInDigests(clusterUuid: string): Promise<void> {
  const r = await dt("GET", "/v1/notification/rule");
  if (!r.ok) return;
  for (const rule of (await r.json()) as { uuid: string; name: string; projects?: { uuid: string }[] }[]) {
    if (!DIGEST_RULES.includes(rule.name) || rule.projects?.some((p) => p.uuid === clusterUuid)) continue;
    const a = await dt("POST", `/v1/notification/rule/${rule.uuid}/project/${clusterUuid}`);
    console.log(`  digest "${rule.name}" now covers a new cluster (${a.status})`);
  }
}

async function uploadBom(uuid: string, bom: string): Promise<void> {
  const r = await dt("PUT", "/v1/bom", { project: uuid, bom: Buffer.from(bom).toString("base64") });
  if (!r.ok) throw new Error(`bom upload: ${r.status} ${(await r.text()).slice(0, 300)}`);
}

// ---------- SBOMs ----------

/** The image's current digest (the manifest list for multi-arch images), or null if the registry won't say. */
function resolveDigest(image: string): Promise<string | null> {
  return new Promise((resolve) =>
    execFile(process.env.CRANE_BIN ?? "crane", ["digest", "--", image], { timeout: 60_000 }, (err, out) =>
      resolve(err ? null : out.trim() || null),
    ),
  );
}

async function resolveDigests(images: string[], concurrency = 8): Promise<Map<string, string | null>> {
  const out = new Map<string, string | null>();
  const queue = [...images];
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      for (let img = queue.shift(); img !== undefined; img = queue.shift()) out.set(img, await resolveDigest(img));
    }),
  );
  return out;
}

/**
 * syft's SBOM for the image, pinned to its digest when known; cached per digest. A cached SBOM is always
 * used, so an endpoint never loses its packages because a later run picked different images; `generate`
 * only decides whether to run syft for an image that has none yet.
 */
function sbomFor(image: string, digest: string | null, generate: boolean): string | null {
  fs.mkdirSync(CACHE, { recursive: true });
  const key = digest ? digest.replace(/^sha256:/, "") : `tag-${crypto.createHash("sha1").update(image).digest("hex")}`;
  const file = path.join(CACHE, `${key}.json`);
  if (fs.existsSync(file)) return fs.readFileSync(file, "utf8");
  if (!generate) return null;
  try {
    const out = execFileSync(
      process.env.SYFT_BIN ?? "syft",
      ["scan", "--platform", "linux/amd64", "-o", "cyclonedx-json", "-q", "--", `registry:${digest ? `${repoOf(image)}@${digest}` : image}`],
      { encoding: "utf8", maxBuffer: 512 * 1024 * 1024, timeout: 15 * 60_000, env: { ...process.env, SYFT_CHECK_FOR_APP_UPDATE: "false" } },
    );
    fs.writeFileSync(file, out);
    return out;
  } catch (e) {
    console.warn(`  syft failed for ${image}: ${(e as Error).message.split("\n")[0]}`);
    return null;
  }
}

// ---------- main ----------

async function main() {
  const inv = (await (await fetch(`${INVENTORY}/export?format=json`)).json()) as { endpoints: Endpoint[]; commit: string | null };
  const eps = inv.endpoints;
  console.log(`inventory: ${eps.length} endpoints at commit ${inv.commit?.slice(0, 7) ?? "?"}`);
  client = await connect(DT, PASSWORD_FILE);
  console.log(`Dependency-Track at ${client.url} as ${client.auth}`);

  // Which images get an SBOM: those behind scanned endpoints first, then the most common ones.
  const count = new Map<string, number>();
  for (const e of eps) if (e.image) count.set(e.image, (count.get(e.image) ?? 0) + 1);
  const scannedImages = new Set(eps.filter((e) => e.scannedAt && e.image).map((e) => e.image!));
  const ranked = [...count.keys()].sort((a, b) => Number(scannedImages.has(b)) - Number(scannedImages.has(a)) || count.get(b)! - count.get(a)!);
  const chosen = new Set([...ranked.slice(0, MAX_IMAGES), ...EXTRA_IMAGES.filter((i) => count.has(i))]);
  console.log(`catalogue up to ${chosen.size} new images with syft (cached SBOMs are always used)`);
  const digests = await resolveDigests([...count.keys()]);
  console.log(`resolved ${[...digests.values()].filter(Boolean).length} of ${count.size} image digests`);

  // Project names, tags, properties and BOMs come from the worker's own module (src/worker/dtrack/bom.ts),
  // so this prototype and the worker's push write the same projects.
  const projectName = projectNames(eps);
  const names = new Set(projectName.values());

  const clusters = new Map<string, string>();
  const namespaces = new Map<string, string>();
  let n = 0;
  let boms = 0;
  for (const e of eps) {
    if (!clusters.has(e.cluster)) {
      clusters.set(e.cluster, await ensureProject({ name: e.cluster, classifier: "PLATFORM", description: `Kubernetes cluster ${e.cluster}`, tags: [`cluster:${e.cluster}`], collection: true }));
      await coverInDigests(clusters.get(e.cluster)!);
    }
    const nsKey = `${e.cluster}/${e.namespace}`;
    if (!namespaces.has(nsKey)) {
      namespaces.set(nsKey, await ensureProject({ name: nsKey, classifier: "PLATFORM", parent: clusters.get(e.cluster), tags: [`cluster:${e.cluster}`, `namespace:${e.namespace}`], collection: true }));
    }
    const name = projectName.get(e.key)!;
    const digest = e.image ? (digests.get(e.image) ?? null) : null;
    const sbom = e.image ? sbomFor(e.image, digest, chosen.has(e.image)) : null;
    const d = desiredProject(e, name, digest, sbom);
    await retireOldImages(name, d.version, digest);
    const uuid = await ensureProject({
      name,
      version: d.version,
      classifier: "CONTAINER",
      description: d.description,
      parent: namespaces.get(nsKey),
      tags: d.tags,
      externalReferences: d.externalReferences,
      latest: true,
    });
    for (const [k, v] of Object.entries(d.properties)) await setProperty(uuid, k, v);
    await uploadBom(uuid, d.bom);
    boms++;
    n++;
    if (n % 25 === 0) console.log(`${n}/${eps.length} endpoints pushed`);
  }
  // Endpoints gone from the inventory keep their projects, inactive. Only clusters this export
  // covers are touched, so a partial or test inventory can't retire everything else.
  const covered = new Set(eps.map((e) => `cluster:${e.cluster}`));
  const gone: ProjectRef[] = []; // collected first: deactivating while paging would shift the pages
  for (let page = 1; ; page++) {
    const r = await dt("GET", `/v1/project?excludeInactive=true&pageSize=100&pageNumber=${page}`);
    const list = (await r.json()) as ProjectRef[];
    for (const p of list) {
      const ours = p.classifier === "CONTAINER" && (p.tags ?? []).some((t) => covered.has(t.name));
      if (ours && !names.has(p.name)) gone.push(p);
    }
    if (list.length < 100) break;
  }
  for (const p of gone) await patchProject(p.uuid, { active: false, isLatest: false });
  const retired = gone.length;
  console.log(`BOMs uploaded for ${boms} endpoints`);
  console.log(`done: ${n} endpoint projects under ${clusters.size} clusters and ${namespaces.size} namespaces; ${retired} no longer in the inventory set inactive`);
  if (DT === LOCAL_DT) {
    console.log(`open http://localhost:8081 and log in as admin with the password in ${path.relative(process.cwd(), PASSWORD_FILE)}`);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
