"use client";

import { useState } from "react";

/** Hand a result to someone else: copy the addresses, or download the rows. */
export function ResultActions({ addresses, exportQuery }: { addresses: string[]; exportQuery: string }) {
  const [copied, setCopied] = useState<string | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(addresses.join("\n") + "\n");
      setCopied(`Copied ${addresses.length} ${addresses.length === 1 ? "address" : "addresses"}`);
    } catch {
      setCopied("Copy failed: the browser blocked clipboard access");
    }
  };
  const sep = exportQuery ? "&" : "";
  return (
    <div className="actions">
      <button type="button" className="btn-quiet" onClick={copy} disabled={addresses.length === 0}>
        Copy {addresses.length} {addresses.length === 1 ? "address" : "addresses"}
      </button>
      <a className="btn-quiet" href={`/export?${exportQuery}${sep}format=csv`} download>
        Download CSV
      </a>
      <a className="btn-quiet" href={`/export?${exportQuery}${sep}format=json`} download>
        Download JSON
      </a>
      <span className="copied" role="status">
        {copied}
      </span>
    </div>
  );
}
