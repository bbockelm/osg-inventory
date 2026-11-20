import crypto from "node:crypto";

// Helm charts stamp random-secret checksums into annotations on every render; they say nothing
// about what runs, so they must not change the context hash (and trigger a rescan).
const VOLATILE_ANNOTATION = /^checksum\//;

function canonical(v: unknown, key?: string): unknown {
  if (Array.isArray(v)) return v.map((x) => canonical(x));
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as Record<string, unknown>).sort()) {
      if (key === "annotations" && VOLATILE_ANNOTATION.test(k)) continue;
      out[k] = canonical((v as Record<string, unknown>)[k], k);
    }
    return out;
  }
  return v;
}

export function stableHash(objs: unknown[]): string {
  return crypto.createHash("sha256").update(JSON.stringify(canonical(objs))).digest("hex");
}
