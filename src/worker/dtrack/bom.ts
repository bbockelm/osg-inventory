/**
 * How an inventory endpoint looks in Dependency-Track: its project (name, version, tags, properties)
 * and its BOM. Pure functions, shared by the worker's push (push.ts here) and the laptop prototype
 * (prototypes/dependency-track/push.ts), so both produce the same projects.
 *
 * - Project tree: cluster -> cluster/namespace -> one project per endpoint (address, image tag as version).
 * - BOM: syft's SBOM of the image (when there is one) without its file entries, plus one component per
 *   product the endpoint runs (group "osg-inventory", with the version that matters and a CPE / package
 *   ID so CVEs match), plus the endpoint itself as a service.
 *
 * Only relative imports here: the prototype runs this file with tsx, outside the app's path aliases.
 */
import productsJson from "./products.json";

export interface Software {
  name: string;
  version: string | null;
  role: string;
  confidence: string;
  unverified: boolean;
  evidence: string;
  container: string;
}

/** One endpoint, as the inventory's JSON export gives it (only the fields used here). */
export interface Endpoint {
  key: string;
  address: string;
  hosts: string[];
  ports: { port: number; protocol: string }[];
  type: string;
  cluster: string;
  namespace: string;
  summary: string | null;
  software: Software[];
  image: string | null;
  source: string;
  scannedAt: string | null;
  model: string | null;
}

type Property = { name: string; value: string };
type BomComponent = {
  type: string;
  name: string;
  group?: string;
  version?: string;
  "bom-ref"?: string;
  cpe?: string;
  purl?: string;
  properties?: Property[];
};
export type BomService = {
  "bom-ref": string;
  group?: string;
  name: string;
  description?: string;
  endpoints?: string[];
  "x-trust-boundary"?: boolean;
  properties?: Property[];
};
type Bom = { components?: BomComponent[]; services?: BomService[]; dependencies?: { ref: string; dependsOn?: string[] }[] };

/** Group shared by every component the inventory adds, so the UI can filter to them: Group contains "osg-inventory". */
export const PRODUCT_GROUP = "osg-inventory";

// ---------- images ----------

export const repoOf = (image: string): string => {
  const noDigest = image.split("@")[0];
  const i = noDigest.lastIndexOf(":");
  return i > noDigest.lastIndexOf("/") ? noDigest.slice(0, i) : noDigest;
};

/** The project version: the image tag ("latest" when there is none). */
export function versionOf(image: string | null): string {
  if (!image) return "no image";
  const noDigest = image.split("@")[0];
  const i = noDigest.lastIndexOf(":");
  return i > noDigest.lastIndexOf("/") ? noDigest.slice(i + 1) : "latest";
}

export const shortDigest = (digest: string): string => digest.replace(/^sha256:/, "").slice(0, 12);

export function clip(s: string, n: number): string {
  return s.length <= n ? s : s.slice(0, n - 1).replace(/\s+\S*$/, "") + "…";
}

// ---------- products ----------

/** See products.json: CPE vendor:product, package ID template, image patterns and aliases per product. */
interface Product {
  cpe?: string;
  purl?: string;
  images?: string[];
  packages?: string[];
  aliases?: string[];
}
const PRODUCTS: Record<string, Product> = Object.fromEntries(
  Object.entries(productsJson as Record<string, unknown>).filter(([k]) => !k.startsWith("_")),
) as Record<string, Product>;

export const productKey = (name: string): string =>
  Object.entries(PRODUCTS).find(([k, p]) => k === name.toLowerCase() || p.aliases?.includes(name.toLowerCase()))?.[0] ?? name;

/** The product and version an image's tag gives, when its repository is a known product and the tag is a version. */
export function productFromImage(image: string | null): { name: string; version: string } | null {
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

// ---------- BOM ----------

/**
 * The endpoint itself as a CycloneDX service: the URLs it answers on, marked as crossing the trust
 * boundary (everything in the inventory is reachable from outside). Shown on the project's Services tab.
 */
export function serviceFor(e: Endpoint, name: string): BomService {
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
export function prepareBom(bomText: string | null, important: Software[], image: string | null, service?: BomService): string {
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

// ---------- projects ----------

/**
 * Project name per endpoint key. The name is the endpoint's identity across image changes, so it must
 * not depend on order: an address shared by several endpoints gets the owning object appended to
 * every one of them.
 */
export function projectNames(eps: Endpoint[]): Map<string, string> {
  const perAddress = new Map<string, number>();
  for (const e of eps) perAddress.set(e.address, (perAddress.get(e.address) ?? 0) + 1);
  const used = new Set<string>();
  const out = new Map<string, string>();
  for (const e of eps) {
    const parts = e.key.split("/"); // cluster/namespace/Kind/name[/host]
    let name = e.address.startsWith("(")
      ? `${e.cluster}/${e.namespace}/${parts[3]}` // load balancer without a fixed IP
      : perAddress.get(e.address) === 1
        ? e.address
        : `${e.address} (${parts.slice(0, 4).join("/")})`;
    if (used.has(name)) name = `${e.address} (${e.key})`;
    used.add(name);
    out.set(e.key, name);
  }
  return out;
}

/** Everything the push writes for one endpoint; its hash decides whether anything changed. */
export interface DesiredProject {
  name: string;
  version: string;
  description: string;
  tags: string[];
  externalReferences?: { type: string; url: string }[];
  /** Project properties in group "osg"; empty values are not written. */
  properties: Record<string, string>;
  bom: string;
}

/** The project and BOM for one endpoint. `digest` is the image's digest, `sbom` its CycloneDX SBOM if catalogued. */
export function desiredProject(e: Endpoint, name: string, digest: string | null, sbom: string | null): DesiredProject {
  const important = e.software.filter((s) => s.role !== "sidecar");
  const fromTag = productFromImage(e.image);
  const tags = [
    // Every endpoint gets a BOM (its service at least), so tag whether syft catalogued the image:
    // "sbom:none" is the only sign in DT that an empty search result means "never looked".
    sbom ? "sbom:syft" : "sbom:none",
    `cluster:${e.cluster}`,
    `namespace:${e.namespace}`,
    `type:${e.type}`,
    e.scannedAt ? "scanned" : "not-scanned",
    ...important.map((s) => `sw:${productKey(s.name)}`),
    ...(fromTag ? [`sw:${fromTag.name}`] : []),
  ];
  return {
    name,
    version: versionOf(e.image),
    // Dependency-Track caps descriptions at 255 characters; the full summary goes in a property.
    description: clip(e.summary ?? "Not scanned by the OSG inventory yet.", 255),
    tags: [...new Set(tags)],
    externalReferences: e.source.startsWith("http") ? [{ type: "vcs", url: e.source }] : undefined,
    properties: {
      summary: e.summary ?? "",
      endpoint: e.key,
      address: e.address,
      hosts: e.hosts.join(" "),
      ports: e.ports.map((p) => `${p.port}/${p.protocol}`).join(" "),
      image: e.image ?? "",
      digest: digest ?? "",
      "important-software": important.map((s) => `${s.name} ${s.version ?? "?"} (${s.confidence}${s.unverified ? ", unverified" : ""})`).join("; "),
      scan: e.scannedAt ? `${e.scannedAt} with ${e.model}` : "",
    },
    bom: prepareBom(sbom, important, e.image, serviceFor(e, name)),
  };
}
