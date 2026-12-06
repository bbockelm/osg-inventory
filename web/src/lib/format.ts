export function formatAgo(iso: string, now: string = new Date().toISOString()): string {
  const s = Math.max(0, (Date.parse(now) - Date.parse(iso)) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86_400);
  return `${d} ${d === 1 ? "day" : "days"} ago`;
}

export function shortDigest(digest: string | undefined): string {
  if (!digest) return "";
  return digest.replace(/^sha256:/, "").slice(0, 12);
}

/** Split an image reference into repository and tag (or "@digest" when only pinned by digest). */
export function splitImage(ref: string): { repository: string; tag: string } {
  const at = ref.indexOf("@");
  const digest = at >= 0 ? ref.slice(at) : "";
  const noDigest = at >= 0 ? ref.slice(0, at) : ref;
  const lastSlash = noDigest.lastIndexOf("/");
  const colon = noDigest.lastIndexOf(":");
  if (colon > lastSlash) return { repository: noDigest.slice(0, colon), tag: noDigest.slice(colon + 1) };
  return { repository: noDigest, tag: digest || "latest" };
}

/** Split a repository into its registry host and the path that tells images apart. */
export function imageParts(repository: string): { registry: string; path: string } {
  const first = repository.split("/")[0];
  const isRegistry = repository.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost");
  return isRegistry ? { registry: first, path: repository.slice(first.length + 1) } : { registry: "", path: repository };
}

/** "in 3 days", "5 h ago": for times that may be in the future (expiry dates, downtimes). */
export function formatRelative(iso: string, now: string = new Date().toISOString()): string {
  const diff = Date.parse(iso) - Date.parse(now);
  if (Number.isNaN(diff)) return iso;
  if (diff <= 0) return formatAgo(iso, now);
  const s = diff / 1000;
  if (s < 60) return "in under a minute";
  if (s < 3600) return `in ${Math.floor(s / 60)} min`;
  if (s < 86_400) return `in ${Math.floor(s / 3600)} h`;
  const d = Math.floor(s / 86_400);
  return `in ${d} ${d === 1 ? "day" : "days"}`;
}

/** Whole days from now until iso (negative when past). */
export function daysUntil(iso: string, now: string = new Date().toISOString()): number {
  return Math.floor((Date.parse(iso) - Date.parse(now)) / 86_400_000);
}

/** An RFC 3339 time as "2026-11-24 14:05 UTC". */
export function formatUTC(iso: string): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  return new Date(t).toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

/** The date part of an RFC 3339 time or a date ("2026-11-24"). */
export function formatDate(iso: string): string {
  return iso.slice(0, 10);
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

/** The host of an address that may be a URL or host:port. */
export function hostOf(address: string): string {
  const noScheme = address.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const host = noScheme.split(/[/?#]/)[0];
  if (host.startsWith("[")) return host.slice(0, host.indexOf("]") + 1);
  return host.replace(/:\d+$/, "");
}
