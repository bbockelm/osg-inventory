/**
 * Prototype glue: load the OSG inventory into Dependency-Track.
 *
 *   npx tsx prototypes/dependency-track/push.ts [--max-images 20] [--images img1,img2] [--inventory http://localhost:3000] [--dt http://localhost:8080] [--password-file FILE]
 *
 * Run configure.ts first on a new instance: it sets up the policies, feeds and alert rules this relies on.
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
import { arg, connect, LOCAL_DT, passwordFileFor, type Dt } from "./dt-client";

const INVENTORY = arg("inventory", "http://localhost:3000");
const DT = arg("dt", LOCAL_DT).replace(/\/$/, "");
const MAX_IMAGES = Number(arg("max-images", "20"));
const EXTRA_IMAGES = arg("images", "").split(",").filter(Boolean); // catalogued in addition to the top --max-images
const HERE = path.dirname(new URL(import.meta.url).pathname);
const CACHE = path.join(HERE, ".cache", "sboms");
const PASSWORD_FILE = arg("password-file", passwordFileFor(DT));

interface Software { name: string; version: string | null; role: string; confidence: string; unverified: boolean; evidence: string; container: string }
interface Endpoint {
  key: string; address: string; hosts: string[]; ports: { port: number; protocol: string }[]; type: string;
  cluster: string; namespace: string; summary: string | null; software: Software[]; image: string | null;
  digests: Record<string, string>; source: string; scannedAt: string | null; model: string | null; notes: string[];
}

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

const short = (digest: string) => digest.replace(/^sha256:/, "").slice(0, 12);

/**
 * Before an endpoint's current image is written: set its other versions inactive, and if the current
 * tag now points at a different digest, move the old image aside as "<tag> (<old digest>)".
 */
async function retireOldImages(name: string, version: string, digest: string | null): Promise<void> {
  for (const p of await versionsOf(name)) {
    if (p.version === version) {
      if (!digest) continue;
      const old = await getProperty(p.uuid, "digest");
      if (!old || old === digest) continue;
      await patchProject(p.uuid, { version: `${version} (${short(old)})`, active: false, isLatest: false });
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

const repoOf = (image: string) => {
  const noDigest = image.split("@")[0];
  const i = noDigest.lastIndexOf(":");
  return i > noDigest.lastIndexOf("/") ? noDigest.slice(0, i) : noDigest;
};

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

type Property = { name: string; value: string };
type BomComponent = {
  type: string; name: string; group?: string; version?: string; "bom-ref"?: string; cpe?: string; purl?: string; properties?: Property[];
};
type BomService = {
  "bom-ref": string; group?: string; name: string; description?: string; endpoints?: string[]; "x-trust-boundary"?: boolean; properties?: Property[];
};
type Bom = { components?: BomComponent[]; services?: BomService[]; dependencies?: { ref: string; dependsOn?: string[] }[] };

/**
 * The endpoint itself as a CycloneDX service: the URLs it answers on, marked as crossing the trust
 * boundary (everything in the inventory is reachable from outside). Shown on the project's Services tab.
 */
function serviceFor(e: Endpoint, name: string): BomService {
  const scheme = /^(https?):\/\//.exec(e.address)?.[1];
  // "(any host)", "(unknown host)", "(dynamic IP)" are the inventory's placeholders, not hostnames.
  const named = e.hosts.filter((h) => !h.startsWith("("));
  const hosts = named.length > 0 ? named : e.address.startsWith("(") ? [] : [e.address.replace(/^[a-z]+:\/\//, "").split("/")[0]];
  const endpoints = scheme
    ? hosts.map((h) => `${scheme}://${h}`)
    : e.ports.length > 0
      ? hosts.flatMap((h) => e.ports.map((p) => `${p.protocol.toLowerCase()}://${h.includes(":") ? `[${h}]` : h}:${p.port}`)) // IPv6 in brackets
      : hosts.map((h) => `tcp://${h}`);
  const ports = e.ports.map((p) => `${p.port}/${p.protocol}`).join(" ");
  return {
    "bom-ref": `osg-service:${e.key}`,
    group: PRODUCT_GROUP,
    name,
    description: clip(e.summary ?? `${e.type} endpoint, not scanned yet`, 1000),
    endpoints,
    "x-trust-boundary": true,
    properties: [
      { name: "osg:type", value: e.type },
      { name: "osg:cluster", value: e.cluster },
      { name: "osg:namespace", value: e.namespace },
      ...(ports ? [{ name: "osg:ports", value: ports }] : []),
      ...(hosts.length === 0 ? [{ name: "osg:address", value: [e.address, ...e.hosts].find((h) => h.startsWith("(")) ?? e.address }] : []),
      { name: "osg:source", value: e.source },
    ],
  };
}

// ---------- products ----------

/** See products.json: CPE vendor:product, package ID template, image patterns and aliases per product. */
interface Product { cpe?: string; purl?: string; images?: string[]; packages?: string[]; aliases?: string[] }
const PRODUCTS: Record<string, Product> = Object.fromEntries(
  Object.entries(JSON.parse(fs.readFileSync(path.join(HERE, "products.json"), "utf8")) as Record<string, Product>).filter(([k]) => !k.startsWith("_")),
);
/** Group shared by every component the inventory adds, so the UI can filter to them: Group contains "osg-inventory". */
const PRODUCT_GROUP = "osg-inventory";

const productKey = (name: string) =>
  Object.entries(PRODUCTS).find(([k, p]) => k === name.toLowerCase() || p.aliases?.includes(name.toLowerCase()))?.[0] ?? name;

/** The product and version an image's tag gives, when its repository is a known product and the tag is a version. */
function productFromImage(image: string | null): { name: string; version: string } | null {
  if (!image) return null;
  const repo = repoOf(image);
  const name = Object.entries(PRODUCTS).find(([, p]) => p.images?.some((r) => new RegExp(r).test(repo)))?.[0];
  const m = /^v?(\d+(?:\.\d+)+(?:-rc\.?\d+)?)/.exec(versionOf(image));
  return name && m ? { name, version: m[1] } : null;
}

/** A product as a component: the version that matters, with the CPE and package ID vulnerability feeds use. */
function productComponent(name: string, version: string | null, props: Property[]): BomComponent {
  const key = productKey(name);
  const p = PRODUCTS[key];
  const v = version?.replace(/^v/, "");
  const cpeVersion = v?.split("+")[0].replace(/[^A-Za-z0-9._-]/g, (c) => `\\${c}`);
  return {
    type: "application",
    group: PRODUCT_GROUP,
    "bom-ref": `${PRODUCT_GROUP}:${key}:${v ?? "unknown"}`,
    name: key,
    ...(v ? { version: v } : {}),
    ...(p?.cpe && cpeVersion ? { cpe: `cpe:2.3:a:${p.cpe}:${cpeVersion}:*:*:*:*:*:*:*` } : {}),
    ...(p?.purl && v ? { purl: p.purl.replaceAll("{version}", v).replaceAll("{major}", v.split(".")[0]) } : {}),
    properties: props,
  };
}

const bare = (v: string | undefined) => (v ?? "").replace(/^v/, "");
const scanProps = (s: Software): Property[] => [
  { name: "osg:source", value: "OSG inventory AI scan" },
  { name: "osg:important", value: "true" },
  { name: "osg:role", value: s.role },
  { name: "osg:confidence", value: s.confidence + (s.unverified ? " (unverified)" : "") },
  { name: "osg:evidence", value: s.evidence.slice(0, 500) },
];
const sbomProps = (c: BomComponent): Property[] => [
  { name: "osg:source", value: "SBOM package" },
  { name: "osg:important", value: "true" },
  { name: "osg:confidence", value: "high (package installed in the image)" },
  { name: "osg:evidence", value: `${c.name} ${c.version ?? ""} ${c.purl ?? ""}`.trim() },
];
/** Upstream version of an OS package: no epoch, no distro release ("1:5.9.0-1.osg25.el9" -> "5.9.0"). */
const upstream = (c: BomComponent) =>
  /^pkg:(rpm|deb|apk)\//.test(c.purl ?? "") ? (c.version ?? "").replace(/^\d+:/, "").replace(/-[^-]+$/, "") : (c.version ?? "");
const tagProps = (image: string): Property[] => [
  { name: "osg:source", value: "image tag" },
  { name: "osg:important", value: "true" },
  { name: "osg:confidence", value: "medium (from the image tag, not checked inside the image)" },
  { name: "osg:evidence", value: image },
];

/**
 * Build the BOM for one endpoint from syft's SBOM (when there is one) plus the products we know it runs.
 * - syft's file entries go (thousands per image; they bury the packages in the component list);
 * - a syft package our scan called important is marked with osg:* properties;
 * - each product is added as its own component in group "osg-inventory", with the version that matters
 *   and a CPE / package ID so CVEs match and product searches find it. Syft often can't see that
 *   version (Grafana and Pelican binaries carry none), and endpoints without an SBOM get products too.
 *   The version comes from, in order: the AI scan; an OS package syft found with the product's name
 *   (upstream version); the image tag.
 */
function prepareBom(bomText: string | null, important: Software[], image: string | null, service?: BomService): string {
  const bom = (bomText ? JSON.parse(bomText) : { bomFormat: "CycloneDX", specVersion: "1.5", version: 1, components: [] }) as Bom;
  const files = new Set((bom.components ?? []).filter((c) => c.type === "file").map((c) => c["bom-ref"]));
  bom.components = (bom.components ?? []).filter((c) => c.type !== "file");
  bom.dependencies = (bom.dependencies ?? [])
    .filter((d) => !files.has(d.ref))
    .map((d) => ({ ...d, dependsOn: d.dependsOn?.filter((r) => !files.has(r)) }));
  const named = (c: BomComponent, s: Software) => {
    const n = c.name.toLowerCase();
    return n === s.name || n.endsWith(`/${s.name}`) || n === `${s.name}-server`;
  };
  // A package with no version matches every advisory ever published for it (syft's Grafana entry drew
  // 164 of them, two flagged as known-exploited). Keep it listed, but without the identifiers that match.
  for (const c of bom.components) {
    if (c.version && !/^(unknown|\(devel\))$/i.test(c.version)) continue;
    delete c.cpe;
    delete c.purl;
    c.properties = [...(c.properties ?? []), { name: "osg:note", value: "version unknown, so not matched against advisories" }];
  }
  const fromTag = productFromImage(image);
  const products = new Map<string, BomComponent>(); // by product key: one per product per endpoint
  for (const s of important) {
    for (const c of bom.components.filter((c) => named(c, s))) c.properties = [...(c.properties ?? []), ...scanProps(s)];
    const key = productKey(s.name);
    if (products.has(key)) continue;
    const useTag = !s.version && fromTag?.name === key;
    products.set(
      key,
      productComponent(s.name, useTag ? fromTag!.version : s.version, useTag ? [...scanProps(s), ...tagProps(image!)] : scanProps(s)),
    );
  }
  for (const c of bom.components) {
    const id = (c.purl ?? "").split(/[@?]/)[0];
    const key = Object.entries(PRODUCTS).find(([, p]) => p.packages?.some((r) => new RegExp(r).test(id)))?.[0];
    if (key && !products.has(key) && c.version) products.set(key, productComponent(key, upstream(c), sbomProps(c)));
  }
  if (fromTag && !products.has(fromTag.name)) products.set(fromTag.name, productComponent(fromTag.name, fromTag.version, tagProps(image!)));
  for (const p of products.values()) {
    // When syft already lists this product at the same version, let CVEs match on syft's package only,
    // so each finding shows up once; the product row stays for searching.
    const twin = bom.components.find((c) => c.group !== PRODUCT_GROUP && productKey(c.name) === p.name && bare(c.version) === bare(p.version));
    if (twin) {
      delete p.cpe;
      delete p.purl;
      p.properties = [...(p.properties ?? []), { name: "osg:same-as", value: `${twin.name} ${twin.version} (syft)` }];
    }
  }
  bom.components.push(...products.values());
  if (service) {
    bom.services = [...(bom.services ?? []), service];
    // The service is what runs the products: shows up in the dependency graph.
    bom.dependencies.push({ ref: service["bom-ref"], dependsOn: [...products.values()].map((c) => c["bom-ref"]!) });
  }
  return JSON.stringify(bom);
}

// ---------- main ----------

function clip(s: string, n: number): string {
  return s.length <= n ? s : s.slice(0, n - 1).replace(/\s+\S*$/, "") + "…";
}

function versionOf(image: string | null): string {
  if (!image) return "no image";
  const noDigest = image.split("@")[0];
  const i = noDigest.lastIndexOf(":");
  return i > noDigest.lastIndexOf("/") ? noDigest.slice(i + 1) : "latest";
}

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

  // A project's name is the endpoint's identity across image changes, so it must not depend on order:
  // an address shared by several endpoints gets the owning object appended to every one of them.
  const perAddress = new Map<string, number>();
  for (const e of eps) perAddress.set(e.address, (perAddress.get(e.address) ?? 0) + 1);
  const names = new Set<string>();
  const projectName = (e: Endpoint) => {
    const parts = e.key.split("/"); // cluster/namespace/Kind/name[/host]
    let name = e.address.startsWith("(")
      ? `${e.cluster}/${e.namespace}/${parts[3]}` // load balancer without a fixed IP
      : perAddress.get(e.address) === 1
        ? e.address
        : `${e.address} (${parts.slice(0, 4).join("/")})`;
    if (names.has(name)) name = `${e.address} (${e.key})`;
    names.add(name);
    return name;
  };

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
    const name = projectName(e);
    const version = versionOf(e.image);
    const digest = e.image ? (digests.get(e.image) ?? null) : null;
    await retireOldImages(name, version, digest);
    const important = e.software.filter((s) => s.role !== "sidecar");
    const sbom = e.image ? sbomFor(e.image, digest, chosen.has(e.image)) : null;
    const tags = [
      sbom ? "sbom:syft" : "sbom:none",
      `cluster:${e.cluster}`,
      `namespace:${e.namespace}`,
      `type:${e.type}`,
      e.scannedAt ? "scanned" : "not-scanned",
      ...important.map((s) => `sw:${productKey(s.name)}`),
      ...(productFromImage(e.image) ? [`sw:${productFromImage(e.image)!.name}`] : []),
    ];
    const uuid = await ensureProject({
      name,
      version,
      classifier: "CONTAINER",
      // Dependency-Track caps descriptions at 255 characters; the full summary goes in a property.
      description: clip(e.summary ?? "Not scanned by the OSG inventory yet.", 255),
      parent: namespaces.get(nsKey),
      tags,
      externalReferences: e.source.startsWith("http") ? [{ type: "vcs", url: e.source }] : undefined,
      latest: true,
    });
    await setProperty(uuid, "summary", e.summary ?? "");
    await setProperty(uuid, "endpoint", e.key);
    await setProperty(uuid, "address", e.address);
    await setProperty(uuid, "hosts", e.hosts.join(" "));
    await setProperty(uuid, "ports", e.ports.map((p) => `${p.port}/${p.protocol}`).join(" "));
    await setProperty(uuid, "image", e.image ?? "");
    await setProperty(uuid, "digest", digest ?? "");
    await setProperty(uuid, "important-software", important.map((s) => `${s.name} ${s.version ?? "?"} (${s.confidence}${s.unverified ? ", unverified" : ""})`).join("; "));
    await setProperty(uuid, "scan", e.scannedAt ? `${e.scannedAt} with ${e.model}` : "");
    // Every endpoint gets a BOM now (its service at least), so tag whether syft catalogued the image:
    // "sbom:none" is the only sign in DT that an empty search result means "never looked".
    await uploadBom(uuid, prepareBom(sbom, important, e.image, serviceFor(e, name)));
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
