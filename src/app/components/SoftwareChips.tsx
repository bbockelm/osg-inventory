import type { Component } from "@/lib/types";

function title(c: Component): string {
  const parts = [`${c.displayName}${c.version ? ` ${c.version}` : ""}`, `role: ${c.role}`, `confidence: ${c.confidence}`];
  if (c.unverified) parts.push("version not found in the evidence");
  if (c.evidence) parts.push(`evidence: ${c.evidence}`);
  return parts.join("\n");
}

export function SoftwareChip({ c }: { c: Component }) {
  const weak = c.unverified || c.confidence === "low";
  const cls = ["chip", weak ? "weak" : "", c.version === null ? "unknown" : ""].filter(Boolean).join(" ");
  return (
    <span className={cls} title={title(c)}>
      <span>{c.name}</span>
      <span className="v">{c.version ?? "version ?"}</span>
    </span>
  );
}

export function SoftwareChips({ components }: { components: Component[] }) {
  if (components.length === 0) return null;
  return (
    <span className="chips">
      {components.map((c, i) => (
        <SoftwareChip key={`${c.container}/${c.name}/${i}`} c={c} />
      ))}
    </span>
  );
}
