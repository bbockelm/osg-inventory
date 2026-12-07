"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { daysUntil, formatAgo, formatDate, formatRelative, plural } from "@/lib/format";
import { CHECK_STATUSES, FINDINGS, findingLabel } from "@/lib/labels";
import type { LiveCheck, LiveCheckReport } from "@/lib/types";
import { queryOf, useJson } from "@/lib/useJson";
import { FindingChips } from "./Badges";
import { DataTable } from "./DataTable";
import { Select, TextField } from "./Fields";
import { Host } from "./Host";
import { LoadState } from "./LoadState";

function one(v: string | null): string | undefined {
  return v && v.trim() !== "" ? v.trim() : undefined;
}

const CERTS_SHOWN = 10;

/** Live check results for the filters in the URL (?finding=&status=&endpoint=&days=). */
export function Exposure() {
  const sp = useSearchParams();
  const finding = one(sp.get("finding"));
  const status = one(sp.get("status"));
  const endpoint = one(sp.get("endpoint"));
  const days = one(sp.get("days"));
  const loaded = useJson<LiveCheckReport>(`/api/checks${queryOf({ finding, status, endpoint, days })}`);
  const filtering = Boolean(finding || status || endpoint || days);

  const form = (
    <form className="filter-form" method="get" action="/exposure" role="search" aria-label="Filter live checks">
      <div className="filters">
        <Select
          name="finding"
          label="Finding"
          value={finding}
          options={[{ value: "any", label: "any finding" }, ...FINDINGS.map((f) => ({ value: f.code, label: f.label }))]}
        />
        <Select name="status" label="Status" value={status} options={Object.entries(CHECK_STATUSES).map(([value, label]) => ({ value, label }))} />
        <TextField name="endpoint" label="Endpoint" value={endpoint} placeholder="host, address or key" />
        <label>
          Expiring within
          <input type="number" name="days" min={1} max={3650} defaultValue={days ?? ""} placeholder="30" className="num" />
          days
        </label>
        <button className="btn-quiet" type="submit">
          Show
        </button>
        {filtering && (
          <Link href="/exposure" className="clear">
            Clear filters
          </Link>
        )}
      </div>
    </form>
  );

  const state = <LoadState loaded={loaded} what="the live checks" />;
  if (!loaded || loaded.result.kind !== "ok") return state;
  const rep = loaded.result.data;
  const now = loaded.result.now;
  if (rep.lastRun === null && rep.total === 0) {
    return (
      <div className="empty">
        <h2>Live checks are off</h2>
        <p>
          No live check has run. The worker probes the listed endpoints (DNS, TCP, TLS and an HTTP <code>GET /</code>) only when{" "}
          <code>LIVECHECK_ENABLED=true</code>; results then appear here after the first run.
        </p>
      </div>
    );
  }
  return (
    <>
      <RunStrip rep={rep} now={now} />
      <Findings rep={rep} current={finding} />
      {form}
      <Certificates checks={rep.checks} now={now} days={rep.expiringDays} />
      <section className="block" aria-labelledby="checks-h">
        <h2 id="checks-h">
          {filtering ? `${plural(rep.matched, "matching check")} of ${rep.total}` : `All ${plural(rep.total, "check")}`}
        </h2>
        {rep.checks.length === 0 ? (
          <p className="quiet">No check matches these filters.</p>
        ) : (
          <ChecksTable checks={rep.checks} now={now} />
        )}
      </section>
    </>
  );
}

function RunStrip({ rep, now }: { rep: LiveCheckReport; now: string }) {
  const run = rep.lastRun;
  const withFindings = Object.values(rep.counts).some((n) => n > 0);
  return (
    <ul className="status-strip" aria-label="Last live check run">
      {run ? (
        <>
          <li>
            Last run finished <strong>{formatAgo(run.finishedAt, now)}</strong>
          </li>
          <li>
            <strong>{run.endpoints}</strong> endpoints, <strong>{run.targets}</strong> host:port targets
          </li>
          {run.noAddress > 0 && <li>{plural(run.noAddress, "endpoint")} with nothing to probe</li>}
          {(run.excluded ?? 0) > 0 && <li>{plural(run.excluded ?? 0, "external endpoint")} not probed</li>}
          <li>{plural(run.changed, "result")} changed in that run</li>
        </>
      ) : (
        <li className="warn">No finished run is recorded; these results are from an earlier one.</li>
      )}
      <li>{withFindings ? `${plural(rep.total, "check")} stored` : `${plural(rep.total, "check")}, no findings`}</li>
    </ul>
  );
}

function Findings({ rep, current }: { rep: LiveCheckReport; current?: string }) {
  const known = FINDINGS.map((f) => ({ ...f, n: rep.counts[f.code] ?? 0 }));
  const extra = Object.keys(rep.counts)
    .filter((k) => !FINDINGS.some((f) => f.code === k))
    .map((code) => ({ code, label: findingLabel(code), explain: () => "", n: rep.counts[code] }));
  const all = [...known, ...extra];
  const found = all.filter((f) => f.n > 0);
  const none = all.filter((f) => f.n === 0);
  return (
    <section className="block" aria-labelledby="findings-h">
      <h2 id="findings-h">Findings</h2>
      {found.length === 0 ? (
        <p className="quiet">No check has a finding.</p>
      ) : (
        <ul className="finding-grid">
          {found.map((f) => (
            <li key={f.code} className={current === f.code ? "current" : undefined}>
              <Link href={current === f.code ? "/exposure" : `/exposure?finding=${f.code}`} aria-current={current === f.code ? "true" : undefined}>
                <strong className="n">{f.n}</strong>
                <span className="label">{f.label}</span>
              </Link>
              <span className="explain">{f.explain(rep.expiringDays)}</span>
            </li>
          ))}
        </ul>
      )}
      {none.length > 0 && found.length > 0 && <p className="quiet small">None found: {none.map((f) => f.label).join(", ")}.</p>}
    </section>
  );
}

function hostPort(c: LiveCheck): string {
  return `${c.result.host}:${c.result.port}`;
}

function CheckEndpoint({ c }: { c: LiveCheck }) {
  return (
    <>
      <span className="mono">
        <Host value={hostPort(c)} />
      </span>
      {c.address && (
        <div className="sub">
          <Link href={`/?q=${encodeURIComponent(c.result.host)}`}>{c.cluster} / {c.namespace}</Link>
        </div>
      )}
    </>
  );
}

function Certificates({ checks, now, days }: { checks: LiveCheck[]; now: string; days: number }) {
  const [all, setAll] = useState(false);
  const certs = checks
    .filter((c) => c.result.tls?.notAfter)
    .sort((a, b) => Date.parse(a.result.tls!.notAfter!) - Date.parse(b.result.tls!.notAfter!));
  if (certs.length === 0) return null;
  const shown = all ? certs : certs.slice(0, CERTS_SHOWN);
  return (
    <section className="block" aria-labelledby="certs-h">
      <h2 id="certs-h">Certificates, soonest expiry first</h2>
      <DataTable
        label="Certificates by expiry"
        rows={shown}
        rowKey={(c) => `${c.subject}|${hostPort(c)}`}
        columns={[
          { label: "Host", className: "col-wide", cell: (c) => <CheckEndpoint c={c} /> },
          {
            label: "Expires",
            cell: (c) => {
              const na = c.result.tls!.notAfter!;
              const d = daysUntil(na, now);
              return (
                <span className={d < days ? "warn" : undefined}>
                  {formatDate(na)}
                  <div className="sub">{d < 0 ? `expired ${formatAgo(na, now)}` : formatRelative(na, now)}</div>
                </span>
              );
            },
          },
          { label: "Issuer", cell: (c) => <span className="mono small">{c.result.tls!.issuer ?? ""}</span> },
          {
            label: "Trust",
            cell: (c) => {
              const t = c.result.tls!;
              const bad = [!t.chainValid && "untrusted chain", !t.hostnameMatch && "wrong name"].filter(Boolean);
              return bad.length ? <span className="warn">{bad.join(", ")}</span> : <span className="quiet">ok</span>;
            },
          },
        ]}
      />
      {certs.length > CERTS_SHOWN && (
        <p className="more-link">
          <button type="button" className="btn-quiet" onClick={() => setAll(!all)}>
            {all ? `Show the first ${CERTS_SHOWN}` : `Show all ${certs.length} certificates`}
          </button>
        </p>
      )}
    </section>
  );
}

function Facts({ c }: { c: LiveCheck }) {
  const r = c.result;
  const parts: string[] = [];
  if (r.tls?.version) parts.push(r.tls.version);
  if (r.http?.status) {
    parts.push(`HTTP ${r.http.status}${r.http.location ? ` → ${r.http.location}` : ""}`);
  }
  for (const [k, v] of Object.entries(r.http?.headers ?? {})) parts.push(`${k}: ${v}`);
  const err = r.error || r.dns.error || r.tls?.error || r.http?.error;
  return (
    <>
      {parts.length > 0 && <div className="sub mono">{parts.join(" · ")}</div>}
      {err && <div className="sub warn">{err}</div>}
    </>
  );
}

function ChecksTable({ checks, now }: { checks: LiveCheck[]; now: string }) {
  return (
    <DataTable
      label="Live checks"
      rows={checks}
      rowKey={(c) => `${c.subject}|${hostPort(c)}`}
      columns={[
        { label: "Host", className: "col-wide", cell: (c) => <CheckEndpoint c={c} /> },
        {
          label: "Probe",
          cell: (c) => (
            <>
              {c.result.probe}
              <div className={c.result.status === "ok" ? "sub" : "sub warn"}>{CHECK_STATUSES[c.result.status] ?? c.result.status}</div>
            </>
          ),
        },
        {
          label: "Findings",
          className: "col-wide",
          cell: (c) => (
            <>
              <FindingChips findings={c.findings} none="no findings" />
              <Facts c={c} />
            </>
          ),
        },
        {
          label: "Checked",
          cell: (c) => (
            <>
              {formatAgo(c.checkedAt, now)}
              {c.changedAt !== c.checkedAt && <div className="sub">changed {formatAgo(c.changedAt, now)}</div>}
            </>
          ),
        },
      ]}
    />
  );
}
