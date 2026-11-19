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
  detail: { hosts: string[] };
  components: { name: string; version: string | null }[];
}

const COMPONENT_TERM = /^([a-z0-9][a-z0-9._+-]*?)(<=|>=|!=|=|<|>|:)(.+)$/i;

export function parseQuery(q: string): ParsedQuery {
  const out: ParsedQuery = { text: [], components: [] };
  for (const term of q.split(/\s+/).filter(Boolean)) {
    const m = COMPONENT_TERM.exec(term);
    if (m) out.components.push({ name: m[1].toLowerCase(), op: m[2] as Op, version: m[3] });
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
    row.primaryImage ?? "",
    row.summary ?? "",
    ...row.detail.hosts,
    ...row.components.map((c) => c.name),
  ];
  return fields.some((f) => f.toLowerCase().includes(t));
}

type TermResult = "match" | "unknown" | "none";

function componentTerm(row: Searchable, term: ParsedQuery["components"][number]): TermResult {
  const same = row.components.filter((c) => c.name.toLowerCase() === term.name);
  if (same.some((c) => c.version !== null && satisfies(c.version, term.op, term.version))) return "match";
  if (same.some((c) => c.version === null)) return "unknown";
  return "none";
}

export function filterEndpoints<T extends Searchable>(rows: T[], q: ParsedQuery): { matches: T[]; versionUnknown: T[] } {
  const matches: T[] = [];
  const versionUnknown: T[] = [];
  for (const row of rows) {
    if (!q.text.every((t) => textMatches(row, t))) continue;
    const results = q.components.map((c) => componentTerm(row, c));
    if (results.includes("none")) continue;
    if (results.includes("unknown")) versionUnknown.push(row);
    else matches.push(row);
  }
  return { matches, versionUnknown };
}
