import type { FieldChange } from "@/lib/types";

type Scalar = string | number | boolean | null;

function isScalar(v: unknown): v is Scalar {
  return v === null || (typeof v !== "object" && typeof v !== "undefined");
}

function scalarText(v: Scalar): string {
  if (v === "") return "(empty)";
  if (v === null) return "none";
  return String(v);
}

const INLINE_JSON = 120;

/** A field value: scalars and short lists inline, larger structures folded. */
export function Value({ v }: { v: unknown }) {
  if (isScalar(v)) return <code className="val">{scalarText(v)}</code>;
  if (Array.isArray(v) && v.every(isScalar)) {
    if (v.length === 0) return <span className="quiet">none</span>;
    return <code className="val">{v.map(scalarText).join(", ")}</code>;
  }
  // Lists of named things (scan components): their names and versions.
  if (Array.isArray(v) && v.length > 0 && v.every((x) => x && typeof x === "object" && typeof (x as { name?: unknown }).name === "string")) {
    const named = v as { name: string; version?: unknown }[];
    return (
      <code className="val">
        {named.map((x) => `${x.name} ${typeof x.version === "string" ? x.version : "(version unknown)"}`).join(", ")}
      </code>
    );
  }
  const json = JSON.stringify(v);
  if (json.length <= INLINE_JSON) return <code className="val">{json}</code>;
  return (
    <details className="val-json">
      <summary>
        <code className="val">{json.slice(0, INLINE_JSON - 20)}…</code>
      </summary>
      <pre>{JSON.stringify(v, null, 2)}</pre>
    </details>
  );
}

function Before({ c }: { c: FieldChange }) {
  const hasBefore = "before" in c && c.before !== undefined;
  const hasAfter = "after" in c && c.after !== undefined;
  if (!hasBefore && hasAfter)
    return (
      <>
        <span className="op">added</span> <Value v={c.after} />
      </>
    );
  if (hasBefore && !hasAfter)
    return (
      <>
        <span className="op">removed</span>, was <Value v={c.before} />
      </>
    );
  if (!hasBefore && !hasAfter) return <span className="quiet">changed</span>;
  return (
    <>
      <Value v={c.before} /> <span className="arrow" aria-label="became">→</span> <Value v={c.after} />
    </>
  );
}

/** One changed field: before → after, "added", "removed", or "changed (redacted)". */
export function FieldDiff({ c }: { c: FieldChange }) {
  const hasValues = c.before !== undefined || c.after !== undefined;
  return (
    <li className="diff">
      <span className="field">{c.field}</span>{" "}
      {c.redacted ? (
        <>
          <span className="op">changed (redacted)</span>
          {hasValues && (
            <details className="val-json">
              <summary>Show the parts that can be shown</summary>
              <div className="redacted-values">
                {c.before !== undefined && (
                  <>
                    <span className="op">before</span>
                    <pre>{JSON.stringify(c.before, null, 2)}</pre>
                  </>
                )}
                {c.after !== undefined && (
                  <>
                    <span className="op">after</span>
                    <pre>{JSON.stringify(c.after, null, 2)}</pre>
                  </>
                )}
              </div>
            </details>
          )}
        </>
      ) : (
        <Before c={c} />
      )}
    </li>
  );
}
