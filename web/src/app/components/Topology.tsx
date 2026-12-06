"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { formatAgo, formatRelative, formatUTC, plural } from "@/lib/format";
import { githubCommitUrl } from "@/lib/github";
import type {
  TopologyDowntime,
  TopologyLink,
  TopologyLinks,
  TopologyResourceDetail,
  TopologySearch,
  TopologyStatus,
  UnmatchedEndpoint,
} from "@/lib/types";
import { useJson } from "@/lib/useJson";
import { DataTable } from "./DataTable";
import { Host } from "./Host";
import { InlineLoadState, LoadState } from "./LoadState";

function one(v: string | null): string | undefined {
  return v && v.trim() !== "" ? v.trim() : undefined;
}

const SEARCH_LIMIT = 50;
const COVERAGE_SHOWN = 25;

/** A button that shows a long list in full, or its first rows again. */
function ShowAll({ all, total, onToggle }: { all: boolean; total: number; onToggle: () => void }) {
  if (total <= COVERAGE_SHOWN) return null;
  return (
    <p className="more-link">
      <button type="button" className="btn-quiet" onClick={onToggle}>
        {all ? `Show the first ${COVERAGE_SHOWN}` : `Show all ${total.toLocaleString("en-US")}`}
      </button>
    </p>
  );
}

function resourceHref(name: string): string {
  return `/topology?resource=${encodeURIComponent(name)}`;
}

function inventoryHref(host: string): string {
  return `/?q=${encodeURIComponent(host)}`;
}

/** The stored OSG Topology copy: search (?q=), one resource (?resource=), or how it covers the inventory. */
export function Topology() {
  const sp = useSearchParams();
  const q = one(sp.get("q"));
  const resource = one(sp.get("resource"));
  const status = useJson<TopologyStatus>("/api/topology/status");
  const detail = useJson<TopologyResourceDetail>(resource ? `/api/topology/resource?name=${encodeURIComponent(resource)}` : null);
  const search = useJson<TopologySearch>(!resource && q ? `/api/topology/search?q=${encodeURIComponent(q)}&limit=${SEARCH_LIMIT}` : null);
  const links = useJson<TopologyLinks>(!resource && !q ? "/api/topology/links" : null);

  const state = <LoadState loaded={status} what="Topology" />;
  if (!status || status.result.kind !== "ok") return state;
  const st = status.result.data;
  const now = status.result.now;
  if (!st.commit) {
    return (
      <div className="empty">
        <h2>Topology has not been fetched yet</h2>
        <p>
          The worker keeps a copy of the public OSG Topology repository when <code>TOPOLOGY_ENABLED</code> is on (the default).
          {st.lastError ? ` The last attempt failed: ${st.lastError}.` : " The first fetch has not finished."}
        </p>
      </div>
    );
  }
  return (
    <>
      <TopologyStrip st={st} now={now} />
      <form className="query compact" method="get" action="/topology" role="search">
        <label className="ask" htmlFor="tq">
          Find a resource, host, site, facility, VO or project
        </label>
        <div className="query-row">
          <input
            id="tq"
            name="q"
            className="query-input"
            defaultValue={q ?? ""}
            placeholder="a host name, CE, site or facility"
            autoComplete="off"
            spellCheck={false}
          />
          <button className="btn" type="submit">
            Search
          </button>
        </div>
      </form>
      {resource ? (
        <ResourceView loaded={detail} name={resource} now={now} />
      ) : q ? (
        <SearchView loaded={search} q={q} />
      ) : (
        <Coverage loaded={links} />
      )}
    </>
  );
}

function TopologyStrip({ st, now }: { st: TopologyStatus; now: string }) {
  const link = st.repoUrl && st.commit ? githubCommitUrl(st.repoUrl, st.commit) : null;
  const c = st.counts;
  const warnings = st.warnings ?? [];
  return (
    <>
      <ul className="status-strip" aria-label="Topology copy">
        <li>
          Commit{" "}
          {link ? (
            <a className="mono" href={link}>
              {st.commit!.slice(0, 7)}
            </a>
          ) : (
            <span className="mono">{st.commit!.slice(0, 7)}</span>
          )}
          {st.ingestedAt && <> stored {formatAgo(st.ingestedAt, now)}</>}
        </li>
        {st.checkedAt && <li>checked {formatAgo(st.checkedAt, now)}</li>}
        <li>
          <strong>{c.resources.toLocaleString("en-US")}</strong> {c.resources === 1 ? "resource" : "resources"},{" "}
          {plural(c.services, "service")} at {plural(c.sites, "site")}
        </li>
        <li>
          {plural(c.downtimes, "downtime")}, {plural(c.vos, "VO")}, {plural(c.projects, "project")}
        </li>
      </ul>
      {st.lastError && <p className="banner">The last Topology fetch failed: {st.lastError}. The stored copy is still used.</p>}
      {warnings.length > 0 && (
        <details className="explainer">
          <summary className="warn">{plural(warnings.length, "file or entry", "files or entries")} skipped in the last ingest</summary>
          <ul className="missing mono small">
            {warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}

function Flags({ active, disabled, production }: { active: boolean; disabled: boolean; production?: boolean }) {
  const f = [!active && "inactive", disabled && "disabled", production === false && "not production"].filter(Boolean) as string[];
  if (f.length === 0) return null;
  return (
    <>
      {" "}
      <span className="badges">
        {f.map((x) => (
          <span key={x} className="badge muted">
            {x}
          </span>
        ))}
      </span>
    </>
  );
}

function Count({ n, shown }: { n: number; shown: number }) {
  return <span className="count">({n > shown ? `first ${shown} of ${n.toLocaleString("en-US")}` : n})</span>;
}

function SearchView({ loaded, q }: { loaded: ReturnType<typeof useJson<TopologySearch>>; q: string }) {
  const state = <LoadState loaded={loaded} what="the Topology search" />;
  if (!loaded || loaded.result.kind !== "ok") return state;
  const r = loaded.result.data;
  const total = r.resources.total + r.sites.total + r.resourceGroups.total + r.facilities.total + r.vos.total + r.projects.total;
  if (total === 0) {
    return (
      <div className="empty spaced">
        <p>
          Nothing in Topology matches <strong>{q}</strong>. Every word must appear in a name, host, description, location or service
          type. <Link href="/topology">Clear the search</Link>.
        </p>
      </div>
    );
  }
  return (
    <>
      {r.resources.total > 0 && (
        <section className="block" aria-labelledby="res-h">
          <h2 id="res-h">
            Resources <Count n={r.resources.total} shown={r.resources.rows.length} />
          </h2>
          <DataTable
            label="Resources"
            rows={r.resources.rows}
            rowKey={(x) => x.name}
            columns={[
              {
                label: "Resource",
                className: "col-wide",
                cell: (x) => (
                  <>
                    <Link href={resourceHref(x.name)}>{x.name}</Link>
                    <div className="sub mono">
                      <Host value={x.fqdn} />
                    </div>
                  </>
                ),
              },
              {
                label: "Services",
                cell: (x) => (
                  <>
                    {(x.serviceTypes ?? []).join(", ") || <span className="quiet">none</span>}
                    <Flags active={x.active} disabled={x.disabled} production={x.production} />
                  </>
                ),
              },
              {
                label: "Site",
                cell: (x) => (
                  <>
                    {x.site}
                    <div className="sub">{x.facility}</div>
                  </>
                ),
              },
            ]}
          />
        </section>
      )}
      {r.sites.total > 0 && (
        <section className="block" aria-labelledby="sites-h">
          <h2 id="sites-h">
            Sites <Count n={r.sites.total} shown={r.sites.rows.length} />
          </h2>
          <ul className="plain-list">
            {r.sites.rows.map((s) => (
              <li key={`${s.facility}/${s.name}`}>
                <Link href={`/topology?q=${encodeURIComponent(s.name)}`}>{s.name}</Link>{" "}
                <span className="quiet">
                  {[s.facility, [s.city, s.state, s.country].filter(Boolean).join(", ")].filter(Boolean).join(" · ")}
                  {s.resourceGroups?.length ? ` · ${plural(s.resourceGroups.length, "resource group")}` : ""}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.resourceGroups.total > 0 && (
        <section className="block" aria-labelledby="rg-h">
          <h2 id="rg-h">
            Resource groups <Count n={r.resourceGroups.total} shown={r.resourceGroups.rows.length} />
          </h2>
          <ul className="plain-list">
            {r.resourceGroups.rows.map((g) => (
              <li key={`${g.site}/${g.name}`}>
                {g.name} <span className="quiet">{g.site}</span>
                {g.resources && g.resources.length > 0 && (
                  <span className="sub-inline">
                    {" "}
                    {g.resources.slice(0, 6).map((n, i) => (
                      <span key={n}>
                        {i > 0 && ", "}
                        <Link href={resourceHref(n)}>{n}</Link>
                      </span>
                    ))}
                    {g.resources.length > 6 && <span className="quiet">, and {g.resources.length - 6} more</span>}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.facilities.total > 0 && (
        <section className="block" aria-labelledby="fac-h">
          <h2 id="fac-h">
            Facilities <Count n={r.facilities.total} shown={r.facilities.rows.length} />
          </h2>
          <ul className="plain-list">
            {r.facilities.rows.map((f) => (
              <li key={f.name}>
                {f.name} <span className="quiet">{(f.sites ?? []).join(", ")}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.vos.total > 0 && (
        <section className="block" aria-labelledby="vo-h">
          <h2 id="vo-h">
            VOs <Count n={r.vos.total} shown={r.vos.rows.length} />
          </h2>
          <ul className="plain-list">
            {r.vos.rows.map((v) => (
              <li key={v.name}>
                {v.name} {v.longName && <span className="quiet">{v.longName}</span>}
                {v.disabled && <span className="badge muted">disabled</span>}
              </li>
            ))}
          </ul>
        </section>
      )}
      {r.projects.total > 0 && (
        <section className="block" aria-labelledby="proj-h">
          <h2 id="proj-h">
            Projects <Count n={r.projects.total} shown={r.projects.rows.length} />
          </h2>
          <ul className="plain-list">
            {r.projects.rows.map((p) => (
              <li key={p.name}>
                {p.name} <span className="quiet">{[p.organization, p.fieldOfScience].filter(Boolean).join(" · ")}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

function Downtimes({ downtimes, now }: { downtimes: TopologyDowntime[]; now: string }) {
  if (downtimes.length === 0) return <p className="quiet">None current, planned or recent.</p>;
  return (
    <DataTable
      label="Downtimes"
      rows={downtimes}
      rowKey={(d) => d.id}
      columns={[
        {
          label: "When",
          cell: (d) => (
            <span className={d.timeframe === "current" ? "warn" : d.timeframe === "past" ? "quiet" : undefined}>
              {d.timeframe === "current" ? "now" : d.timeframe === "future" ? "planned" : "past"}
            </span>
          ),
        },
        { label: "From", cell: (d) => formatUTC(d.start) },
        {
          label: "Until",
          cell: (d) => (
            <>
              {formatUTC(d.end)}
              {d.timeframe === "current" && <div className="sub">ends {formatRelative(d.end, now)}</div>}
            </>
          ),
        },
        {
          label: "What",
          className: "col-wide",
          cell: (d) => (
            <>
              {d.class.toLowerCase()} {d.severity.toLowerCase()}
              {d.services?.length ? <span className="quiet"> · {d.services.join(", ")}</span> : null}
              {d.description && <div className="sub">{d.description}</div>}
            </>
          ),
        },
      ]}
    />
  );
}

function ResourceView({
  loaded,
  name,
  now,
}: {
  loaded: ReturnType<typeof useJson<TopologyResourceDetail>>;
  name: string;
  now: string;
}) {
  if (loaded?.result.kind === "error" && /no such topology resource/i.test(loaded.result.message)) {
    return (
      <div className="empty spaced">
        <h2>No resource {name}</h2>
        <p>
          Topology has no resource with that name or host. <Link href={`/topology?q=${encodeURIComponent(name)}`}>Search for it</Link>.
        </p>
      </div>
    );
  }
  const state = <LoadState loaded={loaded} what="the resource" />;
  if (!loaded || loaded.result.kind !== "ok") return state;
  const d = loaded.result.data;
  const r = d.resource;
  const services = r.services ?? [];
  const eps = d.inventoryEndpoints ?? [];
  const contacts = r.contacts ?? [];
  const owners = Object.entries(r.voOwnership ?? {});
  return (
    <article className="block resource" aria-labelledby="resource-h">
      <h2 id="resource-h">
        {r.name} <Flags active={r.active} disabled={r.disabled} production={r.production} />
      </h2>
      {r.description && <p className="lede">{r.description}</p>}
      <div className="detail-grid">
        <dl className="facts">
          <dt>Host</dt>
          <dd className="mono">
            <Host value={r.fqdn} />
          </dd>
          {(r.fqdnAliases ?? []).length > 0 && (
            <>
              <dt>Aliases</dt>
              <dd className="mono">{r.fqdnAliases!.join(", ")}</dd>
            </>
          )}
          <dt>Site</dt>
          <dd>
            <Link href={`/topology?q=${encodeURIComponent(r.site)}`}>{r.site}</Link> <span className="quiet">({r.facility})</span>
          </dd>
          <dt>Group</dt>
          <dd>{r.resourceGroup}</dd>
          {(r.tags ?? []).length > 0 && (
            <>
              <dt>Tags</dt>
              <dd>{r.tags!.join(", ")}</dd>
            </>
          )}
        </dl>
        <dl className="facts">
          {owners.length > 0 && (
            <>
              <dt>Owned by</dt>
              <dd>{owners.map(([vo, pct]) => `${vo} ${String(pct)}%`).join(", ")}</dd>
            </>
          )}
          {(r.allowedVos ?? []).length > 0 && (
            <>
              <dt>Allowed VOs</dt>
              <dd>{r.allowedVos!.join(", ")}</dd>
            </>
          )}
          {contacts.length > 0 && (
            <>
              <dt>Contacts</dt>
              <dd>
                {contacts.map((c, i) => (
                  <div key={`${c.type}-${c.rank}-${c.name}-${i}`}>
                    {c.name} <span className="quiet">{[c.rank, c.type.replace(/ Contact$/, "").toLowerCase()].filter(Boolean).join(" ")}</span>
                  </div>
                ))}
              </dd>
            </>
          )}
        </dl>
      </div>

      <h3>Services</h3>
      {services.length === 0 ? (
        <p className="quiet">None registered.</p>
      ) : (
        <DataTable
          label="Services"
          rows={services}
          rowKey={(s, i) => `${s.serviceType}|${s.uri}|${i}`}
          columns={[
            { label: "Type", cell: (s) => s.serviceType },
            {
              label: "Address",
              className: "col-wide",
              cell: (s) => (
                <>
                  <span className="mono">
                    <Host value={s.port ? `${s.fqdn}:${s.port}` : s.fqdn} />
                  </span>
                  {s.port && (
                    <div className="sub">{s.portSource === "conventional" ? "usual port for the service type" : "port from Topology"}</div>
                  )}
                </>
              ),
            },
            {
              label: "State",
              cell: (s) =>
                !s.active || s.disabled || s.hidden ? (
                  <Flags active={s.active} disabled={s.disabled} />
                ) : (
                  <span className="quiet">active</span>
                ),
            },
            { label: "Description", className: "col-wide", cell: (s) => <span className="small">{s.description ?? ""}</span> },
          ]}
        />
      )}

      <h3>Downtimes</h3>
      <Downtimes downtimes={d.downtimes ?? []} now={now} />

      <h3>Inventory endpoints on its hosts</h3>
      {eps.length === 0 ? (
        <p className="quiet">None: no inventory endpoint uses these host names.</p>
      ) : (
        <LinkTable links={eps} showResource={false} />
      )}
    </article>
  );
}

function LinkTable({ links, showResource = true }: { links: TopologyLink[]; showResource?: boolean }) {
  return (
    <DataTable
      label="Linked endpoints"
      rows={links}
      rowKey={(l) => `${l.endpointKey}|${l.host}|${l.resource}`}
      columns={[
        {
          label: "Endpoint",
          className: "col-wide",
          cell: (l) => (
            <>
              <Link className="mono" href={inventoryHref(l.host)}>
                <Host value={l.endpointAddress} />
              </Link>
              <div className="sub">
                {l.cluster} / {l.namespace}
              </div>
            </>
          ),
        },
        ...(showResource
          ? [
              {
                label: "Resource",
                cell: (l: TopologyLink) => (
                  <>
                    <Link href={resourceHref(l.resource)}>{l.resource}</Link>
                    <div className="sub">{l.site}</div>
                  </>
                ),
              },
            ]
          : []),
        {
          label: "Matched by",
          cell: (l) => (
            <>
              <span className="mono">{l.host}</span>
              <div className="sub">{l.match === "fqdn" ? "resource host" : l.match === "alias" ? "host alias" : "service host"}</div>
            </>
          ),
        },
        {
          label: "Services",
          cell: (l) => (
            <>
              {(l.serviceTypes ?? []).join(", ") || <span className="quiet">none</span>}
              {(l.ports ?? []).length > 0 && <div className="sub">port {l.ports!.join(", ")}</div>}
              <Flags active={l.active} disabled={l.disabled} />
            </>
          ),
        },
      ]}
    />
  );
}

function Coverage({ loaded }: { loaded: ReturnType<typeof useJson<TopologyLinks>> }) {
  const [allUnmatched, setAllUnmatched] = useState(false);
  const [allLinks, setAllLinks] = useState(false);
  if (!loaded || loaded.result.kind !== "ok") return <InlineLoadState loaded={loaded} what="inventory links" />;
  const { links, unmatched } = loaded.result.data;
  const endpoints = new Set(links.map((l) => l.endpointKey)).size;
  return (
    <>
      <section className="block" aria-labelledby="unmatched-h">
        <h2 id="unmatched-h">
          Inventory endpoints Topology does not list <span className="count">({unmatched.length})</span>
        </h2>
        <p className="lede">No Topology resource registers any of these endpoints&rsquo; host names.</p>
        {unmatched.length === 0 ? (
          <p className="quiet">None.</p>
        ) : (
          <DataTable
            label="Endpoints without a Topology resource"
            rows={allUnmatched ? unmatched : unmatched.slice(0, COVERAGE_SHOWN)}
            rowKey={(u: UnmatchedEndpoint) => u.endpointKey}
            columns={[
              {
                label: "Endpoint",
                className: "col-wide",
                cell: (u) => (
                  <Link className="mono" href={inventoryHref((u.hosts ?? [])[0] ?? u.endpointAddress)}>
                    <Host value={u.endpointAddress} />
                  </Link>
                ),
              },
              {
                label: "Cluster / namespace",
                cell: (u) => (
                  <>
                    {u.cluster} <span className="quiet">/ {u.namespace}</span>
                  </>
                ),
              },
              {
                label: "Other hosts",
                cell: (u) => {
                  const others = (u.hosts ?? []).filter((h) => !u.endpointAddress.includes(h));
                  return others.length ? <span className="mono small">{others.join(", ")}</span> : <span className="quiet">none</span>;
                },
              },
            ]}
          />
        )}
        <ShowAll all={allUnmatched} total={unmatched.length} onToggle={() => setAllUnmatched(!allUnmatched)} />
      </section>
      <section className="block" aria-labelledby="linked-h">
        <h2 id="linked-h">
          Inventory endpoints Topology lists <span className="count">({endpoints})</span>
        </h2>
        {links.length === 0 ? <p className="quiet">None.</p> : <LinkTable links={allLinks ? links : links.slice(0, COVERAGE_SHOWN)} />}
        <ShowAll all={allLinks} total={links.length} onToggle={() => setAllLinks(!allLinks)} />
      </section>
    </>
  );
}
