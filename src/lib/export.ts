import type { EndpointView, InventoryResult } from "./db/read";
import { githubTreeUrl } from "./github";
import { satisfies } from "./versions";

export interface ExportContext {
  repoUrl?: string;
  commitSha?: string;
}

type Verdict = "confirmed" | "cant-tell" | "not-checked" | "listed";

function sourceUrl(ep: EndpointView, ctx: ExportContext): string {
  const p = ep.sourcePath.startsWith("helmrelease:") ? ep.rootParent : ep.sourcePath;
  const url = ctx.repoUrl && ctx.commitSha && p ? githubTreeUrl(ctx.repoUrl, ctx.commitSha, p) : null;
  return url ?? ep.sourcePath;
}

function buckets(inv: InventoryResult): [Verdict, EndpointView[]][] {
  if (inv.query.components.length === 0) return [["listed", inv.rows]];
  return [
    ["confirmed", inv.rows],
    ["cant-tell", inv.versionUnknown],
    ["not-checked", inv.notChecked],
  ];
}

function matched(ep: EndpointView, inv: InventoryResult) {
  if (inv.query.components.length === 0) return ep.components;
  return ep.components.filter((c) =>
    inv.query.components.some(
      (t) => c.name === t.name && (c.version === null || c.unverified || c.confidence === "low" || satisfies(c.version, t.op, t.version)),
    ),
  );
}

const label = (c: { name: string; version: string | null }) => `${c.name} ${c.version ?? "?"}`;

/** RFC 4180 quoting plus a leading apostrophe on cells a spreadsheet would run as a formula. */
function cell(v: string): string {
  let s = v;
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const COLUMNS = [
  "verdict",
  "address",
  "hosts",
  "ports",
  "type",
  "cluster",
  "namespace",
  "software",
  "matched",
  "confidence",
  "evidence",
  "image",
  "source",
  "scanned_at",
  "model",
  "notes",
];

export function toCsv(inv: InventoryResult, ctx: ExportContext): string {
  const lines = [COLUMNS.join(",")];
  for (const [verdict, rows] of buckets(inv)) {
    for (const ep of rows) {
      const m = matched(ep, inv);
      lines.push(
        [
          verdict,
          ep.address,
          ep.detail.hosts.join(" "),
          ep.detail.ports.map((p) => `${p.port}/${p.protocol}`).join(" "),
          ep.type,
          ep.cluster,
          ep.namespace,
          ep.components.map(label).join("; "),
          m.map(label).join("; "),
          m.map((c) => (c.unverified ? `${c.confidence} (unverified)` : c.confidence)).join("; "),
          m.map((c) => c.evidence).join(" | "),
          ep.primaryImage ?? "",
          sourceUrl(ep, ctx),
          ep.scannedAt ?? "",
          ep.model ?? "",
          ep.notes.join("; "),
        ]
          .map(cell)
          .join(","),
      );
    }
  }
  return lines.join("\r\n") + "\r\n";
}

/** One endpoint as the JSON export (and the Dependency-Track push) gives it. */
export function jsonRow(ep: EndpointView, ctx: ExportContext) {
  return {
    key: ep.key,
    address: ep.address,
    hosts: ep.detail.hosts,
    ports: ep.detail.ports,
    type: ep.type,
    cluster: ep.cluster,
    namespace: ep.namespace,
    summary: ep.summary,
    software: ep.components.map((c) => ({
      name: c.name,
      version: c.version,
      role: c.role,
      confidence: c.confidence,
      unverified: c.unverified,
      evidence: c.evidence,
      container: c.container,
    })),
    image: ep.primaryImage ?? null,
    digests: ep.digests,
    source: sourceUrl(ep, ctx),
    scannedAt: ep.scannedAt,
    model: ep.model,
    notes: ep.notes,
  };
}

export function toJson(inv: InventoryResult, ctx: ExportContext): string {
  const base = { query: inv.query, coverage: inv.header, commit: ctx.commitSha ?? null, missingSources: inv.missing };
  const body =
    inv.query.components.length === 0
      ? { ...base, endpoints: inv.rows.map((r) => jsonRow(r, ctx)) }
      : {
          ...base,
          confirmed: inv.rows.map((r) => jsonRow(r, ctx)),
          cantTell: inv.versionUnknown.map((r) => jsonRow(r, ctx)),
          notChecked: inv.notChecked.map((r) => jsonRow(r, ctx)),
        };
  return JSON.stringify(body, null, 2);
}
