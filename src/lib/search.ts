import { satisfies, type Op } from "./versions";

export interface ParsedQuery {
  text: string[];
  components: { name: string; op: Op; version: string }[];
}

export interface Searchable {
  address: string;
  cluster: string;
  namespace: string;
  primaryImage?: string;
  summary?: string | null;
  /** False when the endpoint has never been scanned (no software list to trust yet). */
  scanned?: boolean;
  key?: string;
  detail: { hosts: string[] };
  components: { name: string; version: string | null; confidence?: string; unverified?: boolean }[];
}

export interface SearchResult<T> {
  /** Scanned, and a confidently identified version satisfies every software term. */
  matches: T[];
  /** Runs the software, but the version is missing, low-confidence or unverified. */
  versionUnknown: T[];
  /** Never scanned, but its image or name mentions the software: nobody has looked yet. */
  notChecked: T[];
  /** Software terms that no scanned endpoint runs, searched as plain text instead. */
  interpretedAsText: string[];
}

// Software names are lowercase identifiers; anything with a dot or slash is a host, URL or image.
const COMPONENT_TERM = /^([a-z0-9][a-z0-9_+-]*?)(<=|>=|!=|=|<|>|:)(.+)$/i;

export function parseQuery(q: string): ParsedQuery {
  const out: ParsedQuery = { text: [], components: [] };
  for (const term of q.split(/\s+/).filter(Boolean)) {
    const m = term.includes("/") ? null : COMPONENT_TERM.exec(term);
    if (m && !m[1].includes(".")) out.components.push({ name: m[1].toLowerCase(), op: m[2] as Op, version: m[3] });
    else out.text.push(term);
  }
  return out;
}

function textMatches(row: Searchable, term: string): boolean {
  const t = term.toLowerCase();
  const fields = [
    row.address,
    row.cluster,
    row.namespace,
    row.key ?? "",
    row.primaryImage ?? "",
    row.summary ?? "",
    ...row.detail.hosts,
    ...row.components.map((c) => c.name),
  ];
  return fields.some((f) => f.toLowerCase().includes(t));
}

function isScanned(row: Searchable): boolean {
  return row.scanned ?? row.components.length > 0;
}

type TermResult = "match" | "unknown" | "unchecked" | "none";

function componentTerm(row: Searchable, term: ParsedQuery["components"][number]): TermResult {
  if (!isScanned(row)) {
    const hay = `${row.primaryImage ?? ""} ${row.key ?? ""} ${row.address}`.toLowerCase();
    return hay.includes(term.name) ? "unchecked" : "none";
  }
  const same = row.components.filter((c) => c.name.toLowerCase() === term.name);
  if (same.length === 0) return "none";
  const trusted = (c: (typeof same)[number]) => c.version !== null && c.confidence !== "low" && !c.unverified;
  if (same.some((c) => trusted(c) && satisfies(c.version!, term.op, term.version))) return "match";
  // Anything we can't vouch for stays visible: no version, or a low-confidence/unverified one.
  if (same.some((c) => !trusted(c))) return "unknown";
  return "none";
}

export function filterEndpoints<T extends Searchable>(rows: T[], q: ParsedQuery): SearchResult<T> {
  const known = new Set(rows.flatMap((r) => r.components.map((c) => c.name.toLowerCase())));
  const interpretedAsText: string[] = [];
  const text = [...q.text];
  const components = q.components.filter((c) => {
    if (known.has(c.name)) return true;
    const raw = `${c.name}${c.op}${c.version}`;
    interpretedAsText.push(raw);
    text.push(raw);
    return false;
  });

  const out: SearchResult<T> = { matches: [], versionUnknown: [], notChecked: [], interpretedAsText };
  for (const row of rows) {
    if (!text.every((t) => textMatches(row, t))) continue;
    const results = components.map((c) => componentTerm(row, c));
    if (results.includes("none")) continue;
    if (results.includes("unchecked")) out.notChecked.push(row);
    else if (results.includes("unknown")) out.versionUnknown.push(row);
    else out.matches.push(row);
  }
  return out;
}
