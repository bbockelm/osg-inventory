"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { formatAgo, plural } from "@/lib/format";
import { OBSERVE_SOURCES, observeSourceLabel } from "@/lib/labels";
import type { CensusCount, CensusView, ObservationsResult, ObservePoll, ServiceObservation } from "@/lib/types";
import { queryOf, useJson } from "@/lib/useJson";
import { DataTable } from "./DataTable";
import { Select, TextField } from "./Fields";
import { Host } from "./Host";
import { LoadState } from "./LoadState";

function one(v: string | null): string | undefined {
  return v && v.trim() !== "" ? v.trim() : undefined;
}

const SERVICES = ["htcondor-ce", "schedd", "origin", "cache", "director"];

/** What services outside the GitOps repository advertise (?source=&service=&software=&q=&stale=1). */
export function External() {
  const sp = useSearchParams();
  const source = one(sp.get("source"));
  const service = one(sp.get("service"));
  const software = one(sp.get("software"));
  const q = one(sp.get("q"));
  const stale = sp.get("stale") === "1" ? "1" : undefined;
  const loaded = useJson<ObservationsResult>(`/api/observations${queryOf({ source, service, software, q, stale })}`);
  const filtering = Boolean(source || service || software || q || stale);

  const state = <LoadState loaded={loaded} what="the external services" />;
  if (!loaded || loaded.result.kind !== "ok") return state;
  const res = loaded.result.data;
  const now = loaded.result.now;
  const sources = res.sources ?? [];
  const observations = res.observations ?? [];

  if (sources.length === 0 && observations.length === 0) {
    return (
      <div className="empty">
        <h2>No external services observed yet</h2>
        <p>
          The worker polls the HTCondor-CE collector, the OSPool central manager and the Pelican director every{" "}
          <code>OBSERVE_INTERVAL</code> unless <code>OBSERVE_SOURCES=none</code>. Nothing has been recorded yet.
        </p>
      </div>
    );
  }

  const bySource = new Map<string, ServiceObservation[]>();
  for (const o of observations) bySource.set(o.source, [...(bySource.get(o.source) ?? []), o]);

  return (
    <>
      <p className="lede">
        What OSG services that run outside the GitOps repository advertise about themselves: their versions, operating system and
        where they run. Read from the collectors and the Pelican director; nothing here is probed.
      </p>
      <section className="block" aria-labelledby="polls-h">
        <h2 id="polls-h">Poll health</h2>
        <PollTable sources={sources} now={now} />
      </section>

      <form className="filter-form" method="get" action="/external" role="search" aria-label="Filter external services">
        <div className="filters">
          <Select
            name="source"
            label="Source"
            value={source}
            options={Object.entries(OBSERVE_SOURCES).map(([value, label]) => ({ value, label }))}
          />
          <Select name="service" label="Service" value={service} options={SERVICES} />
          <TextField name="software" label="Software" value={software} placeholder="htcondor-ce" size={14} />
          <TextField name="q" label="Host or name" value={q} size={20} />
          <label>
            <input type="checkbox" name="stale" value="1" defaultChecked={Boolean(stale)} /> include services no longer seen
          </label>
          <button className="btn-quiet" type="submit">
            Show
          </button>
          {filtering && (
            <Link href="/external" className="clear">
              Clear filters
            </Link>
          )}
        </div>
      </form>

      {observations.length === 0 ? (
        <div className="empty spaced">
          <p>{filtering ? "No observed service matches these filters." : "The polls have not recorded any service yet."}</p>
        </div>
      ) : (
        [...bySource.entries()].map(([src, obs]) => (
          <section key={src} className="block" aria-labelledby={`src-${src}`}>
            <h2 id={`src-${src}`}>
              {observeSourceLabel(src)} <span className="count">({obs.length})</span>
            </h2>
            <ObservationTable obs={obs} now={now} />
          </section>
        ))
      )}

      {res.census && <Census census={res.census} now={now} />}
    </>
  );
}

function PollStatus({ p }: { p: ObservePoll }) {
  return <span className={p.status === "ok" ? undefined : "warn"}>{p.status}</span>;
}

function PollTable({ sources, now }: { sources: ObservationsResult["sources"]; now: string }) {
  return (
    <DataTable
      label="Latest poll of each source"
      rows={sources}
      rowKey={(s) => s.source}
      columns={[
        {
          label: "Source",
          cell: (s) => (
            <>
              {observeSourceLabel(s.source)}
              <div className="sub mono">
                <Host value={s.latest.target.split(",").join(", ")} />
              </div>
            </>
          ),
        },
        {
          label: "Latest poll",
          cell: (s) => (
            <>
              <PollStatus p={s.latest} /> {formatAgo(s.latest.finishedAt, now)}
              {s.latest.error && <div className="sub warn msg">{s.latest.error}</div>}
            </>
          ),
        },
        { label: "Services seen", className: "num", cell: (s) => s.latest.observed },
        {
          label: "Last good poll",
          cell: (s) =>
            s.lastOk ? (
              s.lastOk.finishedAt === s.latest.finishedAt ? (
                <span className="quiet">the latest</span>
              ) : (
                <>
                  {formatAgo(s.lastOk.finishedAt, now)} <span className="quiet">({plural(s.lastOk.observed, "service")})</span>
                </>
              )
            ) : (
              <span className="warn">never</span>
            ),
        },
      ]}
    />
  );
}

const OBSERVATIONS_SHOWN = 15;

function ObservationTable({ obs, now }: { obs: ServiceObservation[]; now: string }) {
  const [all, setAll] = useState(false);
  const shown = all ? obs : obs.slice(0, OBSERVATIONS_SHOWN);
  return (
    <>
      <DataTable
        label="Observed services"
        rows={shown}
        rowKey={(o) => `${o.source}|${o.fqdn}|${o.port}|${o.service}|${o.name}`}
        columns={[
          {
            label: "Service",
            className: "col-wide",
            cell: (o) => (
              <>
                <span className="mono">
                  <Host value={o.port ? `${o.fqdn}:${o.port}` : o.fqdn} />
                </span>
                <div className="sub">
                  {o.service}
                  {o.name && o.name !== o.fqdn ? <> · {o.name}</> : null}
                  {o.attrs?.resource ? (
                    <>
                      {" · "}
                      <Link href={`/topology?resource=${encodeURIComponent(o.attrs.resource)}`}>{o.attrs.resource}</Link>
                    </>
                  ) : null}
                </div>
              </>
            ),
          },
          {
            label: "Software",
            className: "col-wide",
            cell: (o) =>
              o.software && o.software.length > 0 ? (
                <span className="chips">
                  {o.software.map((s) => (
                    <span key={s.name} className="chip">
                      <span className="n">{s.name}</span>
                      <span className="v">{s.version}</span>
                    </span>
                  ))}
                </span>
              ) : (
                <span className="quiet">none advertised</span>
              ),
          },
          {
            label: "OS",
            cell: (o) => (o.os || o.arch ? <span className="mono small">{[o.os, o.arch].filter(Boolean).join(" ")}</span> : <span className="quiet">not reported</span>),
          },
          {
            label: "Seen",
            cell: (o) => (
              <>
                {o.current ? formatAgo(o.lastSeen, now) : <span className="warn">last {formatAgo(o.lastSeen, now)}</span>}
                {o.changedAt !== o.firstSeen && <div className="sub">changed {formatAgo(o.changedAt, now)}</div>}
              </>
            ),
          },
          {
            label: "Inventory",
            cell: (o) => <Link href={`/?q=${encodeURIComponent(o.fqdn)}`}>search</Link>,
          },
        ]}
      />
      {obs.length > OBSERVATIONS_SHOWN && (
        <button type="button" className="btn-quiet more" onClick={() => setAll(!all)}>
          {all ? `Show the first ${OBSERVATIONS_SHOWN}` : `Show all ${obs.length}`}
        </button>
      )}
    </>
  );
}

const ROLLUP_SHOWN = 8;

function share(n: number, total: number): string {
  if (total <= 0) return "";
  const pct = (100 * n) / total;
  return `${pct < 1 ? pct.toFixed(1) : pct.toFixed(0)}%`;
}

function Rollup({ title, rows, total }: { title: string; rows: CensusCount[] | null; total: number }) {
  const [all, setAll] = useState(false);
  const list = rows ?? [];
  const shown = all ? list : list.slice(0, ROLLUP_SHOWN);
  return (
    <div className="rollup">
      <h3>{title}</h3>
      {list.length === 0 ? (
        <p className="quiet">None.</p>
      ) : (
        <>
          <DataTable
            label={title}
            rows={shown}
            rowKey={(r) => r.value}
            columns={[
              { label: "Value", className: "col-wide", cell: (r) => <span className="mono">{r.value || "(not reported)"}</span> },
              { label: "Startds", className: "num", cell: (r) => r.startds.toLocaleString("en-US") },
              { label: "CPUs", className: "num", cell: (r) => r.cpus.toLocaleString("en-US") },
              { label: "Share", className: "num", cell: (r) => share(r.cpus, total) },
            ]}
          />
          {list.length > ROLLUP_SHOWN && (
            <button type="button" className="btn-quiet more" onClick={() => setAll(!all)}>
              {all ? `Show the top ${ROLLUP_SHOWN}` : `Show all ${list.length}`}
            </button>
          )}
        </>
      )}
    </div>
  );
}

function Census({ census, now }: { census: CensusView; now: string }) {
  const t = census.totals;
  return (
    <section className="block" aria-labelledby="census-h">
      <h2 id="census-h">OSPool execute points</h2>
      <ul className="status-strip" aria-label="Census totals">
        <li>
          <strong>{t.startds.toLocaleString("en-US")}</strong> startds
        </li>
        <li>
          <strong>{t.slots.toLocaleString("en-US")}</strong> slots
        </li>
        <li>
          <strong>{t.cpus.toLocaleString("en-US")}</strong> CPUs
        </li>
        <li>
          counted {formatAgo(census.polledAt, now)} from <span className="mono">{census.target}</span>
        </li>
      </ul>
      <p className="lede spaced-top">
        The OS is what jobs see (the pilot container&rsquo;s when there is one); the kernel is the host&rsquo;s. Shares are of CPUs.
      </p>
      <div className="rollups">
        <Rollup title="By operating system" rows={census.byOs} total={t.cpus} />
        <Rollup title="By HTCondor version" rows={census.byCondorVersion} total={t.cpus} />
        <Rollup title="By kernel" rows={census.byKernel} total={t.cpus} />
        <Rollup title="By site" rows={census.bySite} total={t.cpus} />
      </div>
    </section>
  );
}
