import { eolStatusLabel, findingLabel } from "@/lib/labels";

/** An end-of-life status; the words carry the meaning, the color only repeats it. */
export function EOLBadge({ status }: { status: string }) {
  return <span className={`badge eol-${status}`}>{eolStatusLabel(status)}</span>;
}

export function FindingChip({ code }: { code: string }) {
  return (
    <span className="badge finding" title={code}>
      {findingLabel(code)}
    </span>
  );
}

export function FindingChips({ findings, none = "none" }: { findings: string[]; none?: string }) {
  if (findings.length === 0) return <span className="quiet">{none}</span>;
  return (
    <span className="badges">
      {findings.map((f) => (
        <FindingChip key={f} code={f} />
      ))}
    </span>
  );
}

export function OriginBadge() {
  return (
    <span className="badge origin" title="Observed outside the GitOps repository (OSG Topology or what the service advertises)">
      external
    </span>
  );
}
