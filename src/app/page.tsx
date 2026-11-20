import Link from "next/link";
import { connection } from "next/server";
import { Suspense, type ReactNode } from "react";
import { getReadDb } from "@/lib/db/client";
import { getInventory, type EndpointView, type InventoryParams, type InventoryResult } from "@/lib/db/read";
import { formatAgo } from "@/lib/format";
import { githubCommitUrl } from "@/lib/github";
import type { Op } from "@/lib/versions";
import { slimEndpoint } from "@/lib/view";
import { DocumentTitle } from "./components/DocumentTitle";
import { InventoryTable } from "./components/InventoryTable";
import { ResultActions } from "./components/ResultActions";
import { SearchBar } from "./components/SearchBar";

type SP = Promise<Record<string, string | string[] | undefined>>;

function one(v: string | string[] | undefined): string | undefined {
  const s = Array.isArray(v) ? v[0] : v;
  return s && s.trim() !== "" ? s : undefined;
}

const OP_WORDS: Record<Op, string> = {
  "<": "below",
  "<=": "at or below",
  ">": "above",
  ">=": "at or above",
  "=": "exactly",
  "!=": "other than",
  ":": "in",
};

function describe(c: { name: string; op: Op; version: string }): string {
  return c.op === ":" ? `${c.name} ${c.version}.x` : `${c.name} ${OP_WORDS[c.op]} ${c.version}`;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

function addressesOf(rows: EndpointView[]): string[] {
  return [...new Set(rows.flatMap((r) => (r.detail.hosts.length > 0 ? r.detail.hosts : [r.address])))];
}

function Section({ id, title, lede, children }: { id: string; title: string; lede: ReactNode; children: ReactNode }) {
  return (
    <section className="bucket" id={id} aria-labelledby={`${id}-h`}>
      <h2 id={`${id}-h`}>{title}</h2>
      <p className="lede">{lede}</p>
      {children}
    </section>
  );
}

function Coverage({ inv, now }: { inv: InventoryResult; now: string }) {
  const h = inv.header;
  const commitLink = h.repoUrl && h.commitSha ? githubCommitUrl(h.repoUrl, h.commitSha) : null;
  const notScanned = h.total - h.scanned;
  return (
    <ul className="status-strip" aria-label="Inventory coverage">
      <li>
        {h.commitSha && h.syncedAt ? (
          <>
            Synced{" "}
            {commitLink ? (
              <a className="mono" href={commitLink}>
                {h.commitSha.slice(0, 7)}
              </a>
            ) : (
              <span className="mono">{h.commitSha.slice(0, 7)}</span>
            )}{" "}
            {formatAgo(h.syncedAt, now)}
          </>
        ) : (
          "Not synced yet"
        )}
      </li>
      <li>
        <strong>{h.scanned}</strong> of {h.total} endpoints scanned
      </li>
      {notScanned > 0 && (
        <li className={h.scanDisabled ? "warn" : undefined}>{plural(notScanned, "endpoint")} not scanned yet</li>
      )}
      <li>
        <Link href="/status" className={h.renderErrors > 0 ? "warn" : undefined}>
          {h.renderErrors > 0 ? `${plural(h.renderErrors, "source")} failed to render` : "Status"}
        </Link>
      </li>
    </ul>
  );
}

async function Inventory({ searchParams }: { searchParams: SP }) {
  const sp = await searchParams;
  await connection();
  const params: InventoryParams = {
    q: one(sp.q),
    cluster: one(sp.cluster),
    namespace: one(sp.namespace),
    type: one(sp.type),
  };
  const now = new Date().toISOString();
  const db = getReadDb();
  if (!db) {
    return (
      <div className="empty">
        <h2>No data yet</h2>
        <p>The worker has not finished its first sync of the GitOps repository. This page fills in once it does.</p>
      </div>
    );
  }
  const inv = getInventory(db, params, now);
  const { header, query } = inv;
  const versionSearch = query.components.length > 0;
  const filtering = Boolean(params.q || params.cluster || params.namespace || params.type);
  const hits = query.components.map((c) => c.name);
  const exportQuery = new URLSearchParams(
    Object.entries(params).filter((e): e is [string, string] => Boolean(e[1])),
  ).toString();
  const slim = (rows: EndpointView[]) => rows.map(slimEndpoint);
  const table = (rows: EndpointView[], label: string) => (
    <InventoryTable rows={slim(rows)} hits={hits} repoUrl={header.repoUrl} commitSha={header.commitSha} now={now} label={label} />
  );
  const shown = [...inv.rows, ...inv.versionUnknown, ...inv.notChecked];
  const sought = query.components.map(describe).join(" and ");

  return (
    <>
      <DocumentTitle title={params.q ? `${params.q}: OSG Inventory` : "OSG Inventory"} />
      <Coverage inv={inv} now={now} />
      {header.scanDisabled && (
        <p className="banner">
          Scanning is off ({header.scanDisabled}). Versions shown come from earlier scans only, and{" "}
          {plural(header.total - header.scanned, "endpoint has", "endpoints have")} never been scanned.
        </p>
      )}

      <SearchBar q={params.q} cluster={params.cluster} namespace={params.namespace} type={params.type} facets={inv.facets} />

      {(versionSearch || query.interpretedAsText.length > 0) && (
        <p className="interpreted">
          {versionSearch && (
            <>
              Checking <strong>{sought}</strong>
              {query.text.length > 0 && <> among endpoints matching {query.text.map((t) => `"${t}"`).join(" and ")}</>}.
            </>
          )}{" "}
          {query.interpretedAsText.length > 0 && (
            <>
              No scanned endpoint runs software called{" "}
              {query.interpretedAsText.map((t) => `"${t.split(/[<>=!:]/)[0]}"`).join(" or ")}, so{" "}
              {query.interpretedAsText.map((t) => `"${t}"`).join(" and ")} {query.interpretedAsText.length === 1 ? "was" : "were"}{" "}
              searched as text.
            </>
          )}
        </p>
      )}

      {versionSearch ? (
        <>
          <p className="verdict" aria-live="polite">
            <a href="#confirmed">
              <strong>{inv.rows.length}</strong> confirmed
            </a>
            <a href="#cant-tell" className={inv.versionUnknown.length ? "warn" : undefined}>
              <strong>{inv.versionUnknown.length}</strong> can&rsquo;t tell
            </a>
            <a href="#not-checked" className={inv.notChecked.length ? "warn" : undefined}>
              <strong>{inv.notChecked.length}</strong> not checked
            </a>
            {inv.missing.length > 0 && (
              <a href="#missing" className="warn">
                <strong>{inv.missing.length}</strong> {inv.missing.length === 1 ? "source" : "sources"} missing
              </a>
            )}
          </p>
          <ResultActions addresses={addressesOf(shown)} exportQuery={exportQuery} />

          <Section
            id="confirmed"
            title={`Confirmed (${inv.rows.length})`}
            lede={
              inv.rows.length > 0
                ? `Scanned, and the scanner is confident the version matches ${sought}.`
                : `No scanned endpoint is confirmed to run ${sought}. Check the groups below before calling it clear.`
            }
          >
            {inv.rows.length > 0 && table(inv.rows, "Confirmed endpoints")}
          </Section>

          {inv.versionUnknown.length > 0 && (
            <Section
              id="cant-tell"
              title={`Can't tell (${inv.versionUnknown.length})`}
              lede="The software is there, but its version is missing, low-confidence or not backed by the evidence. Check these by hand."
            >
              {table(inv.versionUnknown, "Endpoints where the version can't be told")}
            </Section>
          )}

          {inv.notChecked.length > 0 && (
            <Section
              id="not-checked"
              title={`Not checked (${inv.notChecked.length})`}
              lede="Never scanned, but the image or name mentions the software. Nobody has looked inside these yet."
            >
              {table(inv.notChecked, "Endpoints not checked yet")}
            </Section>
          )}

          {inv.missing.length > 0 && (
            <Section
              id="missing"
              title={`Missing from the inventory (${inv.missing.length})`}
              lede="These sources failed to render in the latest sync, so whatever they deploy is not listed above."
            >
              <ul className="missing">
                {inv.missing.map((m, i) => (
                  <li key={i}>
                    <span className="mono">{m.object ? `${m.object} in ${m.path}` : m.path}</span>{" "}
                    <span className="quiet">
                      {m.cluster} / {m.namespace}
                    </span>
                  </li>
                ))}
              </ul>
              <p className="quiet">
                <Link href="/status">See why on the status page</Link>
              </p>
            </Section>
          )}
        </>
      ) : (
        <section className="bucket" aria-labelledby="all-h">
          <h2 id="all-h">
            {filtering ? `${plural(inv.rows.length, "matching endpoint")}` : `All ${plural(inv.rows.length, "endpoint")}`}
            {filtering && (
              <>
                {" "}
                <Link href="/" className="clear">
                  Clear search
                </Link>
              </>
            )}
          </h2>
          {inv.rows.length > 0 ? (
            <>
              <ResultActions addresses={addressesOf(inv.rows)} exportQuery={exportQuery} />
              {table(inv.rows, "Endpoints")}
            </>
          ) : (
            <div className="empty">
              <p>
                Nothing in the inventory matches. Text search looks at addresses, hostnames, images, clusters, namespaces,
                summaries and software names; for versions, write a software name and a version, like <code>xrootd&lt;5.8</code>.
              </p>
            </div>
          )}
        </section>
      )}
    </>
  );
}

export default function Page({ searchParams }: { searchParams: SP }) {
  return (
    <main className="shell">
      <header className="topbar">
        <h1 className="brand">
          <Link href="/">OSG Inventory</Link>
        </h1>
      </header>
      <Suspense fallback={<p className="lede">Loading the inventory…</p>}>
        <Inventory searchParams={searchParams} />
      </Suspense>
    </main>
  );
}
