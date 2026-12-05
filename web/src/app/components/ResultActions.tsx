"use client";

import { useState } from "react";

/**
 * Hand a result to someone else: copy the addresses (duplicates merged), and optionally download
 * the rows. `copyLabel` names exactly what gets copied, so a mixed list is never mistaken for a
 * list of affected hosts.
 */
export function ResultActions({
  addresses,
  copyLabel,
  exportQuery,
}: {
  addresses: string[];
  copyLabel: string;
  exportQuery?: string;
}) {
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
      <span className="copied" role="status">
        {copied}
      </span>
      <button type="button" className="btn-quiet" onClick={copy} disabled={addresses.length === 0}>
        {copyLabel}
      </button>
      {exportQuery !== undefined && (
        <>
          <a className="btn-quiet" href={`/export?${exportQuery}${sep}format=csv`} download>
            Download CSV
          </a>
          <a className="btn-quiet" href={`/export?${exportQuery}${sep}format=json`} download>
            Download JSON
          </a>
        </>
      )}
    </div>
  );
}
