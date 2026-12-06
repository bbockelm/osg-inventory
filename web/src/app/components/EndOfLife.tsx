"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Fragment } from "react";
import { formatAgo, formatDate, hostOf, plural } from "@/lib/format";
import { EOL_BASES, EOL_STATUSES, eolBasisLabel } from "@/lib/labels";
import type { EOLGroup, EOLReport } from "@/lib/types";
import { queryOf, useJson } from "@/lib/useJson";
import { EOLBadge } from "./Badges";
import { DataTable } from "./DataTable";
import { Select, TextField } from "./Fields";
import { Host } from "./Host";
import { LoadState } from "./LoadState";

function one(v: string | null): string | undefined {
  return v && v.trim() !== "" ? v.trim() : undefined;
}

const ITEM_LIMIT = "500";

/** End-of-life status of the scanned images' operating systems and software (?status=&basis=&kind=&name=). */
export function EndOfLife() {
  const sp = useSearchParams();
  const status = one(sp.get("status"));
  const basis = one(sp.get("basis"));
  const kind = one(sp.get("kind"));
  const name = one(sp.get("name"));
  // The counts cover the other filters but every status, so each status stays one click away.
  const base = useJson<EOLReport>(`/api/eol${queryOf({ basis, kind, name, limit: "1" })}`);
  const loaded = useJson<EOLReport>(`/api/eol${queryOf({ status, basis, kind, name, limit: ITEM_LIMIT })}`);
  const filtering = Boolean(status || basis || kind || name);
  const link = (over: Record<string, string | undefined>) => `/eol${queryOf({ status, basis, kind, name, ...over })}`;

  const state = <LoadState loaded={loaded} what="the end-of-life status" />;
  if (!loaded || loaded.result.kind !== "ok") return state;
  const rep = loaded.result.data;
  const now = loaded.result.now;
  const counts = base?.result.kind === "ok" ? base.result.data.counts : rep.counts;
  const cat = rep.catalog;

  if (!cat.fetchedAt && rep.total === 0 && !filtering) {
    return (
      <div className="empty">
        <h2>No end-of-life data yet</h2>
        <p>
          The endoflife.date catalogue has not been fetched{cat.lastError ? ` (the last attempt failed: ${cat.lastError})` : ""}. The worker
          fetches it when <code>EOL_ENABLED</code> is on (the default) and then evaluates every scanned image.
        </p>
      </div>
    );
  }

  const os = rep.groups.filter((g) => g.kind === "os");
  const sw = rep.groups.filter((g) => g.kind !== "os");
  return (
    <>
      <ul className="status-strip" aria-label="Catalogue">
        <li>
          {cat.fetchedAt ? (
            <>
              endoflife.date catalogue fetched <strong>{formatAgo(cat.fetchedAt, now)}</strong> ({plural(cat.products, "product")})
            </>
          ) : (
            <span className="warn">endoflife.date catalogue not fetched yet</span>
          )}
        </li>
        <li>{rep.computedAt ? `Evaluated ${formatAgo(rep.computedAt, now)}` : "Not evaluated yet"}</li>
      </ul>
      {cat.lastError && <p className="banner">The last catalogue refresh failed: {cat.lastError}. The cached catalogue is still used.</p>}

      <section className="verdict-band tight" aria-label="Counts by status">
        <p className="verdict">
          {EOL_STATUSES.map((s) => (
            <Link
              key={s.code}
              href={link({ status: status === s.code ? undefined : s.code })}
              className={[s.code === "eol" || s.code === "approaching" ? (counts[s.code] ? "warn" : "") : "", status === s.code ? "current" : ""]
                .filter(Boolean)
                .join(" ") || undefined}
              aria-current={status === s.code ? "true" : undefined}
              title={s.explain}
            >
              <strong>{counts[s.code] ?? 0}</strong> {s.label.toLowerCase()}
            </Link>
          ))}
        </p>
      </section>

      <form className="filter-form" method="get" action="/eol" role="search" aria-label="Filter end-of-life status">
        <div className="filters">
          <Select name="status" label="Status" value={status} options={EOL_STATUSES.map((s) => ({ value: s.code, label: s.label }))} />
          <Select name="basis" label="Basis" value={basis} options={EOL_BASES.map((b) => ({ value: b.code, label: b.label }))} />
          <Select
            name="kind"
            label="Kind"
            value={kind}
            options={[
              { value: "os", label: "operating systems" },
              { value: "component", label: "software" },
            ]}
          />
          <TextField name="name" label="Name" value={name} placeholder="openssl, almalinux" size={16} />
          <button className="btn-quiet" type="submit">
            Show
          </button>
          {filtering && (
            <Link href="/eol" className="clear">
              Clear filters
            </Link>
          )}
        </div>
      </form>

      <details className="explainer">
        <summary>Where a status comes from</summary>
        <dl className="facts">
          {EOL_BASES.map((b) => (
            <Fragment key={b.code}>
              <dt>{b.label}</dt>
              <dd>{b.explain}</dd>
            </Fragment>
          ))}
        </dl>
      </details>

      {rep.groups.length === 0 ? (
        <div className="empty spaced">
          <p>{filtering ? "Nothing matches these filters." : "No scanned image has been evaluated yet."}</p>
        </div>
      ) : (
        <>
          {os.length > 0 && (kind === undefined || kind === "os") && (
            <section className="block" aria-labelledby="os-h">
              <h2 id="os-h">Operating systems</h2>
              <Groups groups={os} link={link} label="Operating system releases" />
            </section>
          )}
          {sw.length > 0 && kind !== "os" && (
            <section className="block" aria-labelledby="sw-h">
              <h2 id="sw-h">Software</h2>
              <Groups groups={sw} link={link} label="Software releases" />
            </section>
          )}
        </>
      )}

      {filtering && rep.items.length > 0 && (
        <section className="block" aria-labelledby="items-h">
          <h2 id="items-h">
            {rep.truncated ? `The first ${rep.items.length} of ${rep.total}` : plural(rep.total, "evaluation")} for these filters
          </h2>
          <DataTable
            label="Evaluations"
            rows={rep.items}
            rowKey={(e, i) => `${e.endpoint.key}|${e.container}|${e.kind}|${e.name}|${i}`}
            columns={[
              {
                label: "Endpoint",
                className: "col-wide",
                cell: (e) => (
                  <>
                    <Link className="mono" href={`/?q=${encodeURIComponent(hostOf(e.endpoint.address))}`}>
                      <Host value={e.endpoint.address} />
                    </Link>
                    <div className="sub">
                      {e.endpoint.cluster} / {e.endpoint.namespace}
                      {e.container ? `, container ${e.container}` : ""}
                    </div>
                  </>
                ),
              },
              {
                label: "Software",
                cell: (e) => (
                  <>
                    <span className="mono">
                      {e.name} {e.version ?? ""}
                    </span>
                    {e.package && (
                      <div className="sub mono">
                        {e.package.name}-{e.package.version}
                        {e.package.vendor ? ` (${e.package.vendor})` : ""}
                      </div>
                    )}
                  </>
                ),
              },
              {
                label: "Status",
                cell: (e) => (
                  <>
                    <EOLBadge status={e.status} />
                    <div className="sub">{eolBasisLabel(e.basis)}</div>
                  </>
                ),
              },
              { label: "Why", className: "col-wide", cell: (e) => <span className="small">{e.reason}</span> },
            ]}
          />
        </section>
      )}
      {!filtering && <p className="quiet small spaced">Pick a status, or a release&rsquo;s endpoint count, to list the endpoints.</p>}
    </>
  );
}

function Groups({ groups, link, label }: { groups: EOLGroup[]; link: (o: Record<string, string | undefined>) => string; label: string }) {
  return (
    <DataTable
      label={label}
      rows={groups}
      rowKey={(g, i) => `${g.kind}|${g.name}|${g.product}|${g.cycle}|${g.status}|${g.basis}|${i}`}
      columns={[
        { label: "Name", cell: (g) => <span className="mono">{g.name}</span> },
        {
          label: "Release",
          cell: (g) => (g.product ? <span className="mono">{`${g.product} ${g.cycle ?? ""}`.trim()}</span> : <span className="quiet">no product</span>),
        },
        { label: "End of life", cell: (g) => (g.eolDate ? formatDate(g.eolDate) : <span className="quiet">not listed</span>) },
        { label: "Status", cell: (g) => <EOLBadge status={g.status} /> },
        { label: "Basis", cell: (g) => <span title={EOL_BASES.find((b) => b.code === g.basis)?.explain}>{eolBasisLabel(g.basis)}</span> },
        {
          label: "Endpoints",
          className: "num",
          cell: (g) => <Link href={link({ name: g.name, status: g.status, basis: g.basis, kind: g.kind })}>{g.endpoints}</Link>,
        },
      ]}
    />
  );
}
