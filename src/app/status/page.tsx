import Link from "next/link";
import { connection } from "next/server";
import { Suspense } from "react";
import { getReadDb } from "@/lib/db/client";
import { getStatus } from "@/lib/db/read";
import { formatAgo } from "@/lib/format";
import type { RenderError } from "@/lib/types";

const STAGE_TITLE: Record<RenderError["stage"], string> = {
  kustomize: "Kustomize builds that failed",
  helm: "Helm charts that could not be rendered",
  hop: "Flux references that were not followed",
};

const QUEUE_REASON = { never: "never scanned", changed: "manifests or image changed", stale: "due for refresh" };

async function Status() {
  await connection();
  const now = new Date().toISOString();
  const db = getReadDb();
  if (!db) {
    return (
      <div className="empty">
        <h2>No data yet</h2>
        <p>The worker has not finished its first sync of the GitOps repository.</p>
      </div>
    );
  }
  const st = getStatus(db, now);
  const stages = (["kustomize", "helm", "hop"] as const).filter((s) => st.renderErrors.some((e) => e.stage === s));

  return (
    <div className="status-page">
      {st.scanDisabled && <p className="banner">Scanning is off: {st.scanDisabled}.</p>}
      {st.rateLimitedUntil && Date.parse(st.rateLimitedUntil) > Date.parse(now) && (
        <p className="banner">The NRP model service asked the scanner to slow down. Scanning resumes {st.rateLimitedUntil}.</p>
      )}

      <h2>Recent syncs</h2>
      {st.syncRuns.length === 0 ? (
        <p className="pending">No syncs yet.</p>
      ) : (
        <div className="table-wrap">
          <table className="inv">
            <thead>
              <tr>
                <th scope="col">Commit</th>
                <th scope="col">Started</th>
                <th scope="col">Result</th>
                <th scope="col">Roots rendered</th>
                <th scope="col">Roots failed</th>
              </tr>
            </thead>
            <tbody>
              {st.syncRuns.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.commitSha.slice(0, 12)}</td>
                  <td>{formatAgo(r.startedAt, now)}</td>
                  <td>{r.error ? `${r.status}: ${r.error}` : r.status}</td>
                  <td>{r.rootsOk}</td>
                  <td>{r.rootsFailed}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2>Render errors in the latest sync</h2>
      {stages.length === 0 && <p className="pending">None.</p>}
      {stages.map((stage) => (
        <div key={stage}>
          <h3 style={{ fontSize: 15, margin: "16px 0 6px" }}>{STAGE_TITLE[stage]}</h3>
          <div className="table-wrap">
            <table className="inv">
              <thead>
                <tr>
                  <th scope="col">Cluster / namespace</th>
                  <th scope="col">Path</th>
                  <th scope="col">Object</th>
                  <th scope="col">Message</th>
                </tr>
              </thead>
              <tbody>
                {st.renderErrors
                  .filter((e) => e.stage === stage)
                  .map((e, i) => (
                    <tr key={i}>
                      <td className="where">
                        {e.cluster} <span className="ns">/ {e.namespace}</span>
                      </td>
                      <td className="mono">{e.path}</td>
                      <td className="mono">{e.object ?? ""}</td>
                      <td className="mono" style={{ whiteSpace: "pre-wrap", maxWidth: 640 }}>
                        {e.message}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      ))}

      <h2>Failed scans</h2>
      {st.failedScans.length === 0 ? (
        <p className="pending">None.</p>
      ) : (
        <div className="table-wrap">
          <table className="inv">
            <thead>
              <tr>
                <th scope="col">Endpoint</th>
                <th scope="col">Failures in a row</th>
                <th scope="col">Last attempt</th>
                <th scope="col">Error</th>
              </tr>
            </thead>
            <tbody>
              {st.failedScans.map((f) => (
                <tr key={f.key}>
                  <td className="mono">{f.key}</td>
                  <td>{f.failures}</td>
                  <td>{formatAgo(f.at, now)}</td>
                  <td className="mono" style={{ whiteSpace: "pre-wrap", maxWidth: 640 }}>
                    {f.error}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2>Next up for scanning</h2>
      {st.queue.length === 0 ? (
        <p className="pending">Nothing is waiting.</p>
      ) : (
        <ol className="mono" style={{ paddingLeft: 22, lineHeight: 1.7 }}>
          {st.queue.map((q) => (
            <li key={q.key}>
              {q.key} <span style={{ color: "var(--ink-muted)", fontFamily: "var(--font-sans)" }}>{QUEUE_REASON[q.reason]}</span>
            </li>
          ))}
        </ol>
      )}

      <h2>Roots in the latest sync</h2>
      <div className="table-wrap">
        <table className="inv">
          <thead>
            <tr>
              <th scope="col">Cluster / namespace</th>
              <th scope="col">Path</th>
              <th scope="col">Reached via</th>
              <th scope="col">Result</th>
            </tr>
          </thead>
          <tbody>
            {st.roots.map((r) => (
              <tr key={`${r.cluster}/${r.namespace}/${r.path}`}>
                <td className="where">
                  {r.cluster} <span className="ns">/ {r.namespace}</span>
                </td>
                <td className="mono">{r.path}</td>
                <td>{r.origin === "entrypoint" ? "entry point" : `${r.origin} from ${r.parent ?? "?"}`}</td>
                <td className={r.status === "failed" ? "inferred" : undefined}>{r.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function StatusPage() {
  return (
    <main className="shell">
      <header className="topbar">
        <h1 className="brand">
          <Link href="/">OSG Inventory</Link>
        </h1>
        <Link href="/">Back to the inventory</Link>
      </header>
      <Suspense fallback={<p className="result-line">Loading status…</p>}>
        <Status />
      </Suspense>
    </main>
  );
}
