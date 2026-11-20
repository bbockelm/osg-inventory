import type { Component } from "@/lib/types";

function title(c: Component): string {
  const parts = [`${c.displayName}${c.version ? ` ${c.version}` : ""}`, `role: ${c.role}`, `confidence: ${c.confidence}`];
  if (c.unverified) parts.push("version not found in the scan evidence");
  if (c.evidence) parts.push(`evidence: ${c.evidence}`);
  return parts.join("\n");
}

/** A software chip. Doubt is spelled out in text, not only in color or border. */
export function SoftwareChip({ c, hit = false }: { c: Component; hit?: boolean }) {
  const doubt = c.version === null ? null : c.unverified ? "unverified" : c.confidence === "low" ? "low confidence" : null;
  const cls = ["chip", hit ? "hit" : "", doubt ? "weak" : "", c.version === null ? "unknown" : ""].filter(Boolean).join(" ");
  return (
    <span className={cls} title={title(c)}>
      <span className="n">{c.name}</span>
      <span className="v">{c.version ?? "version unknown"}</span>
      {doubt && <span className="doubt">{doubt}</span>}
      {hit && <span className="sr-only"> (matches the search)</span>}
    </span>
  );
}

export function SoftwareChips({ components, hits = [] }: { components: Component[]; hits?: string[] }) {
  if (components.length === 0) return null;
  const sorted = [...components].sort((a, b) => Number(hits.includes(b.name)) - Number(hits.includes(a.name)));
  return (
    <span className="chips">
      {sorted.map((c, i) => (
        <SoftwareChip key={`${c.container}/${c.name}/${i}`} c={c} hit={hits.includes(c.name)} />
      ))}
    </span>
  );
}
