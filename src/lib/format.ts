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
