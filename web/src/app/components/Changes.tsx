"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import type { ReactNode } from "react";
import { formatUTC, plural } from "@/lib/format";
import { githubCommitUrl } from "@/lib/github";
import { CHANGE_KINDS, changeKindLabel } from "@/lib/labels";
import type { ChangeEvent, ChangesResult } from "@/lib/types";
import { queryOf, useJson } from "@/lib/useJson";
import { FieldDiff } from "./FieldDiff";
import { Select, TextField } from "./Fields";
import { Host } from "./Host";
import { LoadState } from "./LoadState";

const SINCE = [
  { value: "24h", label: "last 24 hours" },
  { value: "7d", label: "last 7 days" },
  { value: "30d", label: "last 30 days" },
  { value: "90d", label: "last 90 days" },
];

const MAX_LIMIT = 1000;

function one(v: string | null): string | undefined {
  return v && v.trim() !== "" ? v.trim() : undefined;
}

/** The change history for the filters in the URL (?since=&kind=&endpoint=&limit=), newest first. */
export function Changes() {
  const sp = useSearchParams();
  const since = one(sp.get("since"));
  const kind = one(sp.get("kind"));
  const endpoint = one(sp.get("endpoint"));
  const limit = one(sp.get("limit"));
  const loaded = useJson<ChangesResult>(`/api/changes${queryOf({ since, kind, endpoint, limit })}`);
  const filtering = Boolean(since || kind || endpoint);

  return (
    <>
      <p className="lede">
        What changed for each endpoint, newest first: what a GitOps sync added, removed or rewrote, what scans found, and what
        live checks and end-of-life evaluations noticed.
      </p>
      <form className="filter-form" method="get" action="/changes" role="search" aria-label="Filter changes">
        <div className="filters">
          <Select name="since" label="When" value={since} options={SINCE} allLabel="any time" />
          <Select
            name="kind"
            label="Kind"
            value={kind}
            options={Object.entries(CHANGE_KINDS).map(([value, label]) => ({ value, label }))}
          />
          <TextField name="endpoint" label="Endpoint key" value={endpoint} placeholder="cluster/namespace/Kind/name/host" size={34} />
          <button className="btn-quiet" type="submit">
            Show
          </button>
          {filtering && (
            <Link href="/changes" className="clear">
              Clear filters
            </Link>
          )}
        </div>
      </form>
      <LoadState loaded={loaded} what="the change history" />
      {loaded?.result.kind === "ok" && (
        <Timeline
          res={loaded.result.data}
          filtering={filtering}
          oneEndpoint={Boolean(endpoint)}
          moreHref={
            loaded.result.data.truncated && Number(limit ?? 100) < MAX_LIMIT
              ? `/changes${queryOf({ since, kind, endpoint, limit: String(MAX_LIMIT) })}`
              : undefined
          }
        />
      )}
    </>
  );
}

function Timeline({
  res,
  filtering,
  oneEndpoint,
  moreHref,
}: {
  res: ChangesResult;
  filtering: boolean;
  oneEndpoint: boolean;
  moreHref?: string;
}) {
  if (res.changes.length === 0) {
    return (
      <div className="empty">
        <p>
          {filtering
            ? "No changes match these filters."
            : "No changes recorded yet. The first sync lists every endpoint as added; later syncs, scans and checks record what differs."}
        </p>
      </div>
    );
  }
  const days: { day: string; events: ChangeEvent[] }[] = [];
  for (const ev of res.changes) {
    const day = ev.at.slice(0, 10);
    if (days.length === 0 || days[days.length - 1].day !== day) days.push({ day, events: [] });
    days[days.length - 1].events.push(ev);
  }
  return (
    <>
      <p className="result-count">
        {res.truncated ? `The newest ${res.changes.length} changes` : plural(res.changes.length, "change")}
        {res.truncated && (
          <>
            {" "}
            ({moreHref ? <Link href={moreHref}>show up to {MAX_LIMIT}</Link> : "narrow the filters to see older ones"})
          </>
        )}
      </p>
      {days.map((d) => (
        <section key={d.day} className="day" aria-labelledby={`day-${d.day}`}>
          <h2 id={`day-${d.day}`}>{dayTitle(d.day)}</h2>
          <ol className="timeline">
            {d.events.map((ev) => (
              <Event key={ev.id} ev={ev} oneEndpoint={oneEndpoint} />
            ))}
          </ol>
        </section>
      ))}
    </>
  );
}

function dayTitle(day: string): string {
  const t = Date.parse(`${day}T00:00:00Z`);
  if (Number.isNaN(t)) return day;
  return new Date(t).toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}

function Cause({ ev }: { ev: ChangeEvent }) {
  const parts: ReactNode[] = [];
  const commitLink = ev.commit && ev.repoUrl ? githubCommitUrl(ev.repoUrl, ev.commit) : null;
  if (ev.commit)
    parts.push(
      <span key="c">
        sync of {ev.repo ? `${ev.repo} ` : ""}commit{" "}
        {commitLink ? (
          <a className="mono" href={commitLink}>
            {ev.commit.slice(0, 7)}
          </a>
        ) : (
          <span className="mono">{ev.commit.slice(0, 7)}</span>
        )}
      </span>,
    );
  else if (ev.repo && ev.syncRunId) parts.push(<span key="s">sync #{ev.syncRunId} ({ev.repo} not synced)</span>);
  else if (ev.syncRunId) parts.push(<span key="s">sync #{ev.syncRunId}</span>);
  if (ev.scanId) parts.push(<span key="scan">scan #{ev.scanId}</span>);
  if (ev.sourceRef) parts.push(<span key="r" className="mono">{ev.sourceRef}</span>);
  if (parts.length === 0) parts.push(<span key="src">{ev.source}</span>);
  return <span className="cause">from {parts.reduce<ReactNode[]>((acc, p, i) => (i ? [...acc, ", ", p] : [p]), [])}</span>;
}

function Event({ ev, oneEndpoint }: { ev: ChangeEvent; oneEndpoint: boolean }) {
  const label = ev.address || ev.endpointKey;
  return (
    <li className="event">
      <div className="event-head">
        <time dateTime={ev.at} title={formatUTC(ev.at)}>
          {ev.at.slice(11, 16)}
        </time>
        <span className={`badge kind kind-${ev.kind}`}>{changeKindLabel(ev.kind)}</span>
        <span className="event-ep">
          {ev.endpointId !== null ? (
            <a className="mono" href={`/#ep-${ev.endpointId}`} title={ev.endpointKey}>
              <Host value={label} />
            </a>
          ) : (
            <span className="mono">
              <Host value={label} />
            </span>
          )}
          {ev.cluster && (
            <span className="quiet">
              {" "}
              {ev.cluster} / {ev.namespace}
            </span>
          )}
        </span>
      </div>
      <p className="event-summary">
        {ev.summary} <Cause ev={ev} />
        {!oneEndpoint && (
          <>
            {" · "}
            <Link href={`/changes?endpoint=${encodeURIComponent(ev.endpointKey)}`} className="quiet-link">
              this endpoint only
            </Link>
          </>
        )}
      </p>
      {ev.changes.length > 0 && (
        <ul className="diffs">
          {ev.changes.map((c, i) => (
            <FieldDiff key={`${c.field}-${i}`} c={c} />
          ))}
          {(ev.changesOmitted ?? 0) > 0 && <li className="quiet">and {plural(ev.changesOmitted ?? 0, "more field")}</li>}
        </ul>
      )}
    </li>
  );
}
