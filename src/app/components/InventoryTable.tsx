"use client";

import { Fragment, useState } from "react";
import type { EndpointView } from "@/lib/db/read";
import { shortDigest, splitImage } from "@/lib/format";
import { EndpointDetails } from "./EndpointDetails";
import { SoftwareChips } from "./SoftwareChips";

function ImageCell({ ep }: { ep: EndpointView }) {
  if (!ep.primaryImage) return <span className="pending">none</span>;
  const { repository, tag } = splitImage(ep.primaryImage);
  const primary = ep.backend.workloads[0]?.containers.find((c) => c.primary);
  const digest = primary ? ep.digests[primary.name] : undefined;
  return (
    <span className="image" title={ep.primaryImage + (digest ? `\n${digest}` : "")}>
      <span className="repo">{repository}</span>
      <span className="tag">
        {tag}
        {digest ? ` ${shortDigest(digest)}` : ""}
      </span>
    </span>
  );
}

export function InventoryTable({
  rows,
  repoUrl,
  commitSha,
  now,
  label,
}: {
  rows: EndpointView[];
  repoUrl?: string;
  commitSha?: string;
  now: string;
  label: string;
}) {
  const [open, setOpen] = useState<Set<string>>(new Set());
  const toggle = (key: string) =>
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });

  return (
    <div className="table-wrap">
      <table className="inv" aria-label={label}>
        <thead>
          <tr>
            <th scope="col">Type</th>
            <th scope="col">External address</th>
            <th scope="col">Cluster / namespace</th>
            <th scope="col" className="col-image">
              Image
            </th>
            <th scope="col" className="col-summary">
              Summary
            </th>
            <th scope="col">Important software</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((ep) => {
            const isOpen = open.has(ep.key);
            const detailId = `detail-${ep.id}`;
            const extra = ep.detail.hosts.length > 1 ? ep.detail.hosts.length - 1 : 0;
            return (
              <Fragment key={ep.key}>
                <tr className={`row${isOpen ? " open" : ""}`} onClick={() => toggle(ep.key)}>
                  <td>
                    <button
                      type="button"
                      className="toggle"
                      aria-expanded={isOpen}
                      aria-controls={detailId}
                      onClick={(e) => {
                        e.stopPropagation();
                        toggle(ep.key);
                      }}
                    >
                      <span className="caret" aria-hidden="true" />
                      <span className={`badge ${ep.type}`}>{ep.type}</span>
                    </button>
                  </td>
                  <td className="col-addr">
                    <span className="addr">{ep.address}</span>
                    {extra > 0 && <span className="more">+{extra} more</span>}
                    {ep.type === "host" && <span className="inferred">inferred</span>}
                    {ep.notes.some((n) => n.startsWith("stale: ")) && <span className="inferred">stale</span>}
                  </td>
                  <td className="where">
                    {ep.cluster} <span className="ns">/ {ep.namespace}</span>
                  </td>
                  <td className="col-image">
                    <ImageCell ep={ep} />
                  </td>
                  <td className="summary-cell col-summary">
                    {ep.summary ? (
                      <span className="clip">{ep.summary}</span>
                    ) : (
                      <span className="pending">{ep.primaryImage ? "pending scan" : "not scannable"}</span>
                    )}
                  </td>
                  <td>
                    <SoftwareChips components={ep.components} />
                  </td>
                </tr>
                {isOpen && (
                  <tr className="details" id={detailId}>
                    <td colSpan={6}>
                      <EndpointDetails ep={ep} repoUrl={repoUrl} commitSha={commitSha} now={now} />
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
