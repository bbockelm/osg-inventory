"use client";

import Link from "next/link";
import { formatAgo, plural } from "@/lib/format";
import { observeSourceLabel } from "@/lib/labels";
import type { EOLReport, LiveCheckReport, ObservationsResult, TopologyStatus } from "@/lib/types";
import { useJson } from "@/lib/useJson";
import { InlineLoadState } from "./LoadState";

/** The health of the worker's other loops: Topology, observation polls, the EOL catalogue, live checks. */
export function SourceHealth({ now }: { now: string }) {
  const topo = useJson<TopologyStatus>("/api/topology/status");
  const obs = useJson<ObservationsResult>("/api/observations?census=0");
  const eol = useJson<EOLReport>("/api/eol?limit=1");
  const checks = useJson<LiveCheckReport>("/api/checks?finding=any");

  return (
    <>
      <h2>OSG Topology</h2>
      {topo?.result.kind === "ok" ? (
        <TopologyHealth st={topo.result.data} now={now} />
      ) : (
        <InlineLoadState loaded={topo} what="Topology status" />
      )}

      <h2>External service polls</h2>
      {obs?.result.kind === "ok" ? <PollHealth res={obs.result.data} now={now} /> : <InlineLoadState loaded={obs} what="poll status" />}

      <h2>End-of-life catalogue</h2>
      {eol?.result.kind === "ok" ? <EOLHealth rep={eol.result.data} now={now} /> : <InlineLoadState loaded={eol} what="catalogue status" />}

      <h2>Live checks</h2>
      {checks?.result.kind === "ok" ? (
        <CheckHealth rep={checks.result.data} now={now} />
      ) : (
        <InlineLoadState loaded={checks} what="live check status" />
      )}
    </>
  );
}

function TopologyHealth({ st, now }: { st: TopologyStatus; now: string }) {
  const warnings = st.warnings ?? [];
  return (
    <>
      {st.lastError && <p className="banner">The last Topology fetch failed: {st.lastError}</p>}
      <p className="lede">
        {st.commit ? (
          <>
            Commit <span className="mono">{st.commit.slice(0, 12)}</span>
            {st.ingestedAt && <>, stored {formatAgo(st.ingestedAt, now)}</>}
            {st.checkedAt && <>; last checked {formatAgo(st.checkedAt, now)}</>}. {plural(st.counts.resources, "resource")},{" "}
            {plural(st.counts.services, "service")}. {warnings.length > 0 && <span className="warn">{plural(warnings.length, "entry", "entries")} skipped. </span>}
            <Link href="/topology">Open Topology</Link>
          </>
        ) : (
          "Not fetched yet. The worker keeps a copy unless TOPOLOGY_ENABLED=false."
        )}
      </p>
    </>
  );
}

function PollHealth({ res, now }: { res: ObservationsResult; now: string }) {
  const sources = res.sources ?? [];
  if (sources.length === 0) return <p className="quiet">No polls yet. The worker polls unless OBSERVE_SOURCES=none.</p>;
  return (
    <ul className="missing">
      {sources.map((s) => (
        <li key={s.source}>
          <strong>{observeSourceLabel(s.source)}</strong>{" "}
          <span className={s.latest.status === "ok" ? undefined : "warn"}>
            {s.latest.status} {formatAgo(s.latest.finishedAt, now)}
          </span>
          , {plural(s.latest.observed, "service")} seen
          {s.latest.status !== "ok" && (
            <span className="quiet"> (last good poll {s.lastOk ? formatAgo(s.lastOk.finishedAt, now) : "never"})</span>
          )}
          {s.latest.error && <div className="sub warn msg">{s.latest.error}</div>}
        </li>
      ))}
    </ul>
  );
}

function EOLHealth({ rep, now }: { rep: EOLReport; now: string }) {
  const c = rep.catalog;
  return (
    <>
      {c.lastError && <p className="banner">The last catalogue refresh failed: {c.lastError}</p>}
      <p className="lede">
        {c.fetchedAt ? (
          <>
            Fetched from endoflife.date {formatAgo(c.fetchedAt, now)} ({plural(c.products, "product")}).{" "}
          </>
        ) : (
          "Not fetched yet; the worker fetches it unless EOL_ENABLED=false. "
        )}
        {rep.computedAt ? `Evaluations computed ${formatAgo(rep.computedAt, now)}. ` : "No evaluations yet. "}
        <Link href="/eol">Open end of life</Link>
      </p>
    </>
  );
}

function CheckHealth({ rep, now }: { rep: LiveCheckReport; now: string }) {
  const run = rep.lastRun;
  if (!run && rep.total === 0) return <p className="quiet">Off. Set LIVECHECK_ENABLED=true on the worker to probe the listed endpoints.</p>;
  return (
    <p className="lede">
      {run ? (
        <>
          Last run finished {formatAgo(run.finishedAt, now)}: {plural(run.endpoints, "endpoint")}, {plural(run.targets, "target")},{" "}
          {plural(run.changed, "result")} changed.{" "}
        </>
      ) : (
        "No finished run recorded. "
      )}
      {plural(rep.matched, "check")} of {rep.total} with findings. <Link href="/exposure">Open exposure</Link>
    </p>
  );
}
