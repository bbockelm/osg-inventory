"use client";

import Link from "next/link";
import { formatAgo, formatDate } from "@/lib/format";
import { CHECK_STATUSES, changeKindLabel } from "@/lib/labels";
import type { ChangesResult, EndpointView, EOLReport, LiveCheckReport, TopologyLinks } from "@/lib/types";
import { useJson } from "@/lib/useJson";
import { EOLBadge, FindingChips } from "./Badges";
import { InlineLoadState } from "./LoadState";

const RECENT = 8;

/** An endpoint's history, live checks, end-of-life status and Topology registration, loaded when its details open. */
export function EndpointActivity({ ep, now }: { ep: EndpointView; now: string }) {
  const key = encodeURIComponent(ep.key);
  const changes = useJson<ChangesResult>(`/api/changes?endpoint=${key}&limit=${RECENT}`);
  const checks = useJson<LiveCheckReport>(`/api/checks?endpoint=${key}`);
  const eol = useJson<EOLReport>(`/api/eol?endpoint=${key}`);
  const topo = useJson<TopologyLinks>(`/api/topology/links?endpoint=${key}`);

  return (
    <div className="activity">
      <section aria-label="Recent changes">
        <h3>Recent changes</h3>
        {changes?.result.kind === "ok" ? (
          changes.result.data.changes.length === 0 ? (
            <p className="quiet">None recorded.</p>
          ) : (
            <>
              <ol className="mini-list">
                {changes.result.data.changes.map((c) => (
                  <li key={c.id}>
                    <time dateTime={c.at} className="quiet">
                      {formatDate(c.at)}
                    </time>{" "}
                    <span className={`badge kind kind-${c.kind}`}>{changeKindLabel(c.kind)}</span> {c.summary}
                  </li>
                ))}
              </ol>
              <p className="more-link">
                <Link href={`/changes?endpoint=${key}`}>
                  {changes.result.data.truncated ? "All changes of this endpoint" : "Changes with field details"}
                </Link>
              </p>
            </>
          )
        ) : (
          <InlineLoadState loaded={changes} what="changes" />
        )}
      </section>

      <section aria-label="Live checks">
        <h3>Live checks</h3>
        {checks?.result.kind === "ok" ? (
          (() => {
            const rows = checks.result.data.checks.filter((c) => c.subject === ep.key);
            if (rows.length === 0)
              return (
                <p className="quiet">
                  {checks.result.data.lastRun === null && checks.result.data.total === 0
                    ? "Live checks are off."
                    : "Not checked: nothing to probe at this address."}
                </p>
              );
            return (
              <ul className="mini-list">
                {rows.map((c) => (
                  <li key={`${c.result.host}:${c.result.port}`}>
                    <span className="mono">
                      {c.result.host}:{c.result.port}
                    </span>{" "}
                    <span className="quiet">
                      {c.result.probe}, {CHECK_STATUSES[c.result.status] ?? c.result.status}, {formatAgo(c.checkedAt, checks.result.kind === "ok" ? checks.result.now : now)}
                    </span>
                    <div>
                      <FindingChips findings={c.findings} none="no findings" />
                    </div>
                  </li>
                ))}
              </ul>
            );
          })()
        ) : (
          <InlineLoadState loaded={checks} what="live checks" />
        )}
      </section>

      <section aria-label="End of life">
        <h3>End of life</h3>
        {eol?.result.kind === "ok" ? (
          eol.result.data.items.length === 0 ? (
            <p className="quiet">{eol.result.data.computedAt ? "Nothing evaluated for this endpoint." : "No evaluations yet."}</p>
          ) : (
            <ul className="mini-list">
              {eol.result.data.items.map((e, i) => (
                <li key={`${e.container}|${e.kind}|${e.name}|${i}`}>
                  <span className="mono">
                    {e.name} {e.version ?? ""}
                  </span>{" "}
                  <EOLBadge status={e.status} />
                  <div className="sub">{e.reason}</div>
                </li>
              ))}
            </ul>
          )
        ) : (
          <InlineLoadState loaded={eol} what="end-of-life status" />
        )}
      </section>

      <section aria-label="OSG Topology">
        <h3>OSG Topology</h3>
        {topo?.result.kind === "ok" ? (
          topo.result.data.links.length > 0 ? (
            <ul className="mini-list">
              {topo.result.data.links.map((l) => (
                <li key={`${l.host}|${l.resource}`}>
                  <Link href={`/topology?resource=${encodeURIComponent(l.resource)}`}>{l.resource}</Link>{" "}
                  <span className="quiet">
                    {l.site}, {l.facility}
                  </span>
                  <div className="sub">
                    {(l.serviceTypes ?? []).join(", ") || "no services"} on <span className="mono">{l.host}</span>
                    {!l.active || l.disabled ? <span className="warn"> ({l.disabled ? "disabled" : "inactive"})</span> : null}
                  </div>
                </li>
              ))}
            </ul>
          ) : topo.result.data.source.commit === null ? (
            <p className="quiet">Topology has not been fetched yet.</p>
          ) : topo.result.data.unmatched.length > 0 ? (
            <p className="quiet">No Topology resource registers its host names.</p>
          ) : (
            <p className="quiet">No host name to look up.</p>
          )
        ) : (
          <InlineLoadState loaded={topo} what="Topology links" />
        )}
      </section>
    </div>
  );
}
