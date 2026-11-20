/* eslint-disable @typescript-eslint/no-explicit-any */
import type { Component, Confidence, Role, ScanOutput } from "@/lib/types";

export class ScanValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanValidationError";
  }
}

const ROLES = new Set<Role>(["server", "framework", "runtime", "application", "proxy", "sidecar"]);
const CONFIDENCES = new Set<Confidence>(["high", "medium", "low"]);

export function validateScanOutput(raw: unknown, containers: string[], primary: string): ScanOutput {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new ScanValidationError("result is not an object");
  }
  const r = raw as any;
  if (typeof r.summary !== "string" || r.summary.trim() === "") {
    throw new ScanValidationError("result.summary is missing");
  }
  const list = r.components ?? [];
  if (!Array.isArray(list)) throw new ScanValidationError("result.components is not a list");
  const known = new Set(containers);
  const components: Component[] = list.map((c: any, i: number) => {
    if (typeof c !== "object" || c === null) throw new ScanValidationError(`components[${i}] is not an object`);
    if (typeof c.name !== "string" || c.name.trim() === "") throw new ScanValidationError(`components[${i}].name is missing`);
    if (!ROLES.has(c.role)) throw new ScanValidationError(`components[${i}].role "${c.role}" is not a valid role`);
    const name = c.name.trim().toLowerCase();
    const displayRaw = c.display_name ?? c.displayName;
    const versionRaw = c.version;
    const version =
      versionRaw === null || versionRaw === undefined || String(versionRaw).trim() === "" ? null : String(versionRaw).trim();
    return {
      name,
      displayName: typeof displayRaw === "string" && displayRaw.trim() !== "" ? displayRaw.trim() : c.name.trim(),
      version,
      role: c.role,
      container: typeof c.container === "string" && known.has(c.container) ? c.container : primary,
      evidence: typeof c.evidence === "string" ? c.evidence.trim() : "",
      confidence: CONFIDENCES.has(c.confidence) ? c.confidence : "low",
      unverified: false,
    };
  });
  return { summary: r.summary.trim(), components };
}

export function applyHallucinationCheck(out: ScanOutput, corpus: string): ScanOutput {
  const lc = corpus.toLowerCase();
  return {
    summary: out.summary,
    components: out.components.map((c) => {
      if (c.version === null) return c;
      const v = c.version.toLowerCase();
      const found = [v, v.replace(/^v/, "")].some((x) => x !== "" && lc.includes(x));
      return found ? c : { ...c, confidence: "low", unverified: true };
    }),
  };
}
