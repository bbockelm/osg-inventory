export type Op = "=" | "!=" | "<" | "<=" | ">" | ">=" | ":";

const PRERELEASE = /^(alpha|beta|rc|pre|dev|snapshot)/i;

type Segment = number | string;

function parseVersion(v: string): Segment[] {
  const parts = v
    .trim()
    .replace(/^v/i, "")
    .split(/[.\-+_]/)
    .filter((p) => p !== "");
  // Drop trailing purely-alphabetic segments that are not prerelease markers (e.g. "-alpine", "-bookworm").
  while (parts.length > 0) {
    const last = parts[parts.length - 1];
    if (/^[a-z]+$/i.test(last) && !PRERELEASE.test(last)) parts.pop();
    else break;
  }
  return parts.map((p) => (/^\d+$/.test(p) ? Number(p) : p.toLowerCase()));
}

function compareSegment(a: Segment, b: Segment): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  const sa = String(a);
  const sb = String(b);
  return sa < sb ? -1 : sa > sb ? 1 : 0;
}

function isPrerelease(s: Segment | undefined): boolean {
  return typeof s === "string" && PRERELEASE.test(s);
}

export function compareVersions(a: string, b: string): number {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    if (i >= pa.length) return isPrerelease(pb[i]) ? 1 : -1;
    if (i >= pb.length) return isPrerelease(pa[i]) ? -1 : 1;
    const c = compareSegment(pa[i], pb[i]);
    if (c !== 0) return c;
  }
  return 0;
}

export function versionHasPrefix(v: string, prefix: string): boolean {
  const pv = parseVersion(v);
  const pp = parseVersion(prefix);
  if (pp.length === 0 || pp.length > pv.length) return false;
  return pp.every((seg, i) => compareSegment(seg, pv[i]) === 0);
}

export function satisfies(v: string, op: Op, target: string): boolean {
  if (op === ":") return versionHasPrefix(v, target);
  const c = compareVersions(v, target);
  switch (op) {
    case "=":
      return c === 0;
    case "!=":
      return c !== 0;
    case "<":
      return c < 0;
    case "<=":
      return c <= 0;
    case ">":
      return c > 0;
    case ">=":
      return c >= 0;
  }
}
