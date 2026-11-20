import Link from "next/link";
import { connection } from "next/server";
import { Suspense } from "react";
import { getReadDb } from "@/lib/db/client";
import { getInventory, type InventoryParams } from "@/lib/db/read";
import { formatAgo } from "@/lib/format";
import { githubCommitUrl } from "@/lib/github";
import { InventoryTable } from "./components/InventoryTable";
import { SearchBar } from "./components/SearchBar";

type SP = Promise<Record<string, string | string[] | undefined>>;

function one(v: string | string[] | undefined): string | undefined {
  const s = Array.isArray(v) ? v[0] : v;
  return s && s.trim() !== "" ? s : undefined;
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
  const { header } = inv;
  const commitLink = header.repoUrl && header.commitSha ? githubCommitUrl(header.repoUrl, header.commitSha) : null;
  const filtering = Boolean(params.q || params.cluster || params.namespace || params.type);

  return (
    <>
      <ul className="status-strip" aria-label="Inventory status">
        {header.commitSha && header.syncedAt ? (
          <li>
            Synced{" "}
            {commitLink ? (
              <a className="mono" href={commitLink}>
                {header.commitSha.slice(0, 7)}
              </a>
            ) : (
              <span className="mono">{header.commitSha.slice(0, 7)}</span>
            )}{" "}
            {formatAgo(header.syncedAt, now)}
          </li>
        ) : (
          <li>Not synced yet</li>
        )}
        <li>
          <strong>{header.scanned}</strong> of {header.total} endpoints scanned
        </li>
        <li>{header.queued} waiting to scan</li>
        <li>
          <Link href="/status" className={header.renderErrors > 0 ? "warn" : undefined}>
            {header.renderErrors === 1 ? "1 render error" : `${header.renderErrors} render errors`}
          </Link>
        </li>
      </ul>

      <SearchBar q={params.q} cluster={params.cluster} namespace={params.namespace} type={params.type} facets={inv.facets} />

      <p className="result-line" aria-live="polite">
        {filtering
          ? `${inv.rows.length} matching ${inv.rows.length === 1 ? "endpoint" : "endpoints"}`
          : `${inv.rows.length} endpoints`}
        {filtering && (
          <>
            {" "}
            <Link href="/">Clear search</Link>
          </>
        )}
      </p>

      {inv.rows.length > 0 ? (
        <InventoryTable
          rows={inv.rows}
          repoUrl={header.repoUrl}
          commitSha={header.commitSha}
          now={now}
          label="Endpoints"
        />
      ) : inv.versionUnknown.length > 0 ? (
        <p className="section-lede">No endpoint is confirmed to run a matching version.</p>
      ) : (
        <div className="empty">
          <h2>No endpoints match</h2>
          <p>Check the spelling of the software name, or loosen the version: nginx:1 matches every 1.x release.</p>
        </div>
      )}

      {inv.versionUnknown.length > 0 && (
        <>
          <h2 className="section-title">Running it, version unknown</h2>
          <p className="section-lede">
            These endpoints run the software you searched for, but the scanner could not establish which version. Check
            them by hand.
          </p>
          <InventoryTable
            rows={inv.versionUnknown}
            repoUrl={header.repoUrl}
            commitSha={header.commitSha}
            now={now}
            label="Endpoints with unknown version"
          />
        </>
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
      <Suspense fallback={<p className="result-line">Loading the inventory…</p>}>
        <Inventory searchParams={searchParams} />
      </Suspense>
    </main>
  );
}
