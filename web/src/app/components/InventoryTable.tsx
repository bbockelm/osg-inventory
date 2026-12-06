"use client";

import { Fragment, useEffect, useState, type MouseEvent } from "react";
import { isExternal } from "@/lib/endpoint";
import type { EndpointView, RepoState } from "@/lib/types";
import { OriginBadge } from "./Badges";
import { imageParts, shortDigest, splitImage } from "@/lib/format";
import { doubtReason } from "@/lib/triage";
import { EndpointDetails } from "./EndpointDetails";
import { Host } from "./Host";
import { SoftwareChips } from "./SoftwareChips";

function ImageCell({ ep }: { ep: EndpointView }) {
  if (isExternal(ep)) return <span className="quiet">{ep.sourceKind || "external service"}</span>;
  if (!ep.primaryImage) return <span className="quiet">none found</span>;
  const { repository, tag } = splitImage(ep.primaryImage);
  const { path } = imageParts(repository);
  const primary = ep.backend.workloads[0]?.containers.find((c) => c.primary);
  const digest = primary ? ep.digests[primary.name] : undefined;
  return (
    <span
      className="image"
      title={ep.primaryImage + (digest ? `\n${digest}` : "")}
    >
      <span className="repo">{path}</span>
      <span className="tag">
        {tag}
        {digest ? ` ${shortDigest(digest)}` : ""}
      </span>
    </span>
  );
}

function SoftwareCell({ ep, hits, reasonFor }: { ep: EndpointView; hits: string[]; reasonFor?: string }) {
  const reason = reasonFor ? doubtReason(ep, reasonFor) : null;
  if (ep.components.length > 0)
    return (
      <>
        <SoftwareChips components={ep.components} hits={hits} />
        {reason && <span className="reason">{reason}</span>}
      </>
    );
  if (reason && !ep.lastScanError) return <span className="reason">{reason}</span>;
  if (ep.lastScanError)
    return (
      <span className="state warn" title={ep.lastScanError}>
        scan failing
      </span>
    );
  if (isExternal(ep)) return <span className="state">no versions advertised</span>;
  if (!ep.primaryImage) return <span className="state">cannot be scanned</span>;
  if (!ep.scanned) return <span className="state">not scanned yet</span>;
  return <span className="state">nothing notable found</span>;
}

export function InventoryTable({
  rows,
  hits = [],
  repoUrl,
  commitSha,
  repos,
  now,
  label,
  reasonFor,
}: {
  rows: EndpointView[];
  hits?: string[];
  /** Software name whose doubt to explain under each row ("can't tell" and "not checked" groups). */
  reasonFor?: string;
  repoUrl?: string;
  commitSha?: string;
  /** The repositories of a multi-repository inventory. */
  repos?: RepoState[];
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

  // A permalink (#ep-123) opens that endpoint's details and brings it into view.
  useEffect(() => {
    const openFromHash = () => {
      const m = /^#ep-(\d+)$/.exec(window.location.hash);
      const ep = m ? rows.find((r) => r.id === Number(m[1])) : undefined;
      if (!ep) return;
      setOpen((prev) => new Set(prev).add(ep.key));
      requestAnimationFrame(() =>
        document
          .getElementById(`ep-${ep.id}`)
          ?.scrollIntoView({ block: "start" }),
      );
    };
    openFromHash();
    window.addEventListener("hashchange", openFromHash);
    return () => window.removeEventListener("hashchange", openFromHash);
  }, [rows]);

  const onRowClick = (e: MouseEvent, key: string) => {
    // Let people select and copy text, and use links, without toggling the row.
    if ((e.target as HTMLElement).closest("a, button")) return;
    if (window.getSelection()?.toString()) return;
    toggle(key);
  };

  return (
    <div className="table-wrap">
      <table className="inv" aria-label={label}>
        <thead>
          <tr>
            <th scope="col" className="col-endpoint">
              Endpoint
            </th>
            <th scope="col" className="col-software">
              Important software
            </th>
            <th scope="col" className="col-where">
              Cluster / namespace
            </th>
            <th scope="col" className="col-image">
              Image
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((ep) => {
            const isOpen = open.has(ep.key);
            const detailId = `detail-${ep.id}`;
            const extra =
              ep.detail.hosts.length > 1 ? ep.detail.hosts.length - 1 : 0;
            const ports = ep.detail.ports.map(
              (p) => `${p.port}/${p.protocol.toLowerCase()}`,
            );
            return (
              <Fragment key={ep.key}>
                <tr
                  id={`ep-${ep.id}`}
                  className={`row${isOpen ? " open" : ""}`}
                  onClick={(e) => onRowClick(e, ep.key)}
                >
                  <td className="col-endpoint">
                    <div className="ep-cell">
                      <button
                        type="button"
                        className="toggle"
                        aria-expanded={isOpen}
                        aria-controls={isOpen ? detailId : undefined}
                        aria-label={`${isOpen ? "Hide" : "Show"} details for ${ep.address}`}
                        onClick={() => toggle(ep.key)}
                      >
                        <span className="caret" aria-hidden="true" />
                      </button>
                      <span className="endpoint">
                        <span className="addr">
                          <Host value={ep.address} />
                        </span>
                        <span className="meta">
                          {isExternal(ep) && <OriginBadge />}
                          <span className="type">{ep.type}</span>
                          {ports.length > 0 && (
                            <span>{ports.slice(0, 3).join(" ")}</span>
                          )}
                          {extra > 0 && (
                            <span>
                              +{extra} more {extra === 1 ? "host" : "hosts"}
                            </span>
                          )}
                          {ep.type === "host" && !isExternal(ep) && (
                            <span
                              className="inferred"
                              title="Host-network server: the hostname is inferred from the manifests"
                            >
                              hostname inferred
                            </span>
                          )}
                          {ep.notes.some((n) => n.startsWith("stale: ")) && (
                            <span
                              className="warn"
                              title={ep.notes.find((n) =>
                                n.startsWith("stale: "),
                              )}
                            >
                              stale
                            </span>
                          )}
                          <span className="where-inline">
                            {ep.cluster} / {ep.namespace}
                          </span>
                        </span>
                      </span>
                    </div>
                  </td>
                  <td className="col-software">
                    <SoftwareCell ep={ep} hits={hits} reasonFor={reasonFor} />
                  </td>
                  <td className="col-where where">
                    {ep.cluster} <span className="ns">/ {ep.namespace}</span>
                    {ep.repo && <span className="repo">{ep.repo}</span>}
                  </td>
                  <td className="col-image">
                    <ImageCell ep={ep} />
                  </td>
                </tr>
                {isOpen && (
                  <tr className="details" id={detailId}>
                    <td colSpan={4}>
                      <EndpointDetails
                        ep={ep}
                        repoUrl={repoUrl}
                        commitSha={commitSha}
                        repos={repos}
                        now={now}
                      />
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
