import type { Component } from "./types";

const MAX = 200;

function clip(s: string): string {
  return s.length > MAX ? s.slice(0, MAX - 1).trimEnd() + "…" : s;
}

/**
 * Why an endpoint lands in "can't tell" or "not checked" for a software name, in one line, so an
 * analyst can judge a whole group without opening each row. Null when the version is trustworthy.
 */
export function doubtReason(ep: { scanned: boolean; components: Component[] }, name: string): string | null {
  if (!ep.scanned) return `Not scanned yet; its image or name mentions ${name}.`;
  const same = ep.components.filter((c) => c.name === name);
  if (same.length === 0) return `The scan didn't list ${name}, but the image or name mentions it.`;
  const c = same.find((x) => x.version === null) ?? same.find((x) => x.unverified) ?? same.find((x) => x.confidence === "low");
  if (!c) return null;
  if (c.version === null) return clip(`Version unknown: ${c.evidence}`);
  if (c.unverified) return clip(`Version ${c.version} isn't backed by the scan evidence: ${c.evidence}`);
  return clip(`Low confidence: ${c.evidence}`);
}
