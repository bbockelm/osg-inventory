import { formatAgo, shortDigest } from "@/lib/format";
import { githubTreeUrl } from "@/lib/github";
import { sourceRepo } from "@/lib/repos";
import Link from "next/link";
import { Fragment } from "react";
import { isExternal } from "@/lib/endpoint";
import { observeSourceLabel } from "@/lib/labels";
import type { Component, ContainerInfo, EndpointView, RepoState } from "@/lib/types";
import { OriginBadge } from "./Badges";
import { EndpointActivity } from "./EndpointActivity";
import { Host } from "./Host";
import { SoftwareChip } from "./SoftwareChips";

function addressSourceText(src: string): string {
  if (src.startsWith("certificate:")) return `inferred from the cert-manager Certificate ${src.slice("certificate:".length)}`;
  if (src.startsWith("env:")) return `inferred from the ${src.slice("env:".length)} environment variable`;
  if (src === "nodeSelector") return "inferred from the node the pod is pinned to";
  if (src === "none") return "no hostname found in the manifests";
  return src;
}

function originText(ep: EndpointView): string {
  switch (ep.rootOrigin) {
    case "entrypoint":
      return "a configured entry point";
    case "flux-kustomization":
      return `a Flux Kustomization in ${ep.rootParent ?? "?"}`;
    case "helmrelease":
      return `a HelmRelease in ${ep.rootParent ?? "?"}`;
    default:
      return "unknown";
  }
}

function ComponentsTable({ comps }: { comps: Component[] }) {
  return (
    <table className="comps">
      <thead>
        <tr>
          <th scope="col">Software</th>
          <th scope="col">Role</th>
          <th scope="col">Confidence</th>
          <th scope="col">Evidence</th>
        </tr>
      </thead>
      <tbody>
        {comps.map((x, i) => (
          <tr key={`${x.name}-${i}`}>
            <td>
              <SoftwareChip c={x} />
              <div className="sub">{x.displayName}</div>
            </td>
            <td>{x.role}</td>
            <td>
              {x.confidence}
              {x.unverified && <div className="sub warn">version not in the evidence</div>}
            </td>
            <td className="evidence">{x.evidence}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Container({ c, ep }: { c: ContainerInfo; ep: EndpointView }) {
  const comps = ep.components.filter((x) => x.container === c.name);
  const digest = ep.digests[c.name];
  const ports = (c.ports ?? [])
    .map((p) => `${p.containerPort}${p.hostPort !== undefined ? ` (host ${p.hostPort})` : ""}${p.name ? ` ${p.name}` : ""}`)
    .join(", ");
  const cmd = [...(c.command ?? []), ...(c.args ?? [])].join(" ");
  const configs = (c.mounts ?? []).filter((m) => m.configMap);
  return (
    <div className="container">
      <h4>
        {c.name}
        {c.primary && <span className="primary">serves the endpoint</span>}
      </h4>
      <dl className="facts">
        <dt>Image</dt>
        <dd className="mono">{c.image || "set by the operator"}</dd>
        {digest && (
          <>
            <dt>Digest</dt>
            <dd className="mono" title={digest}>
              {shortDigest(digest)}
            </dd>
          </>
        )}
        {cmd && (
          <>
            <dt>Command</dt>
            <dd className="mono">{cmd}</dd>
          </>
        )}
        {ports && (
          <>
            <dt>Ports</dt>
            <dd className="mono">{ports}</dd>
          </>
        )}
        {configs.length > 0 && (
          <>
            <dt>Config</dt>
            <dd className="mono">{configs.map((m) => `${m.configMap} at ${m.mountPath}`).join(", ")}</dd>
          </>
        )}
      </dl>
      {comps.length > 0 ? (
        <ComponentsTable comps={comps} />
      ) : (
        ep.scanned && <p className="quiet">Nothing notable found in this container.</p>
      )}
    </div>
  );
}

/** A Topology summary value worth a line: scalars and lists of scalars. */
function scalarText(v: unknown): string | null {
  if (v === null || v === undefined || v === "") return null;
  if (typeof v === "string" || typeof v === "number") return String(v);
  if (typeof v === "boolean") return v ? "yes" : "no";
  if (Array.isArray(v) && v.every((x) => typeof x === "string" || typeof x === "number")) return v.length ? v.join(", ") : null;
  return null;
}

function words(key: string): string {
  const w = key.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_-]/g, " ").toLowerCase();
  return w.charAt(0).toUpperCase() + w.slice(1);
}

/** Facts about an external endpoint already shown elsewhere in its details, left out of the Topology list. */
const SHOWN_KEYS = new Set([
  "commit",
  "services",
  "file",
  "resourceGroup",
  "facility",
  "resource",
  "name",
  "site",
  "serviceType",
  "service",
  "type",
  "fqdn",
  "host",
  "port",
  "portSource",
  "active",
  "disabled",
  "production",
  "hidden",
]);

const KEY_LABELS: Record<string, string> = { vos: "VOs", uri: "URI", resourceFqdn: "Resource host" };

function Registered({ ep, now }: { ep: EndpointView; now: string }) {
  const registered = ep.namespace !== "unregistered";
  const raw = ep.detail.topology ?? {};
  // The detail lists every Topology service merged into this endpoint; older details were flat.
  const services: Record<string, unknown>[] = Array.isArray(raw.services)
    ? (raw.services as Record<string, unknown>[])
    : [raw];
  const topo = services.find((s) => typeof s.port === "number") ?? services[0] ?? {};
  const state = [
    services.every((s) => s.active === false) && "inactive",
    services.every((s) => s.disabled === true) && "disabled",
    services.every((s) => s.production === false) && "not production",
    services.every((s) => s.hidden === true) && "hidden",
  ].filter(Boolean) as string[];
  const port = typeof topo.port === "number" ? topo.port : null;
  const types = [...new Set(services.map((s) => s.serviceType).filter((t): t is string => typeof t === "string"))];
  const extra = Object.entries(topo)
    .filter(([k]) => !SHOWN_KEYS.has(k))
    .map(([k, v]) => [k, scalarText(v)] as const)
    .filter((e): e is readonly [string, string] => e[1] !== null);
  return (
    <div>
      <h3>Where it is registered</h3>
      <dl className="facts">
        <dt>Site</dt>
        <dd>
          {registered ? (
            <Link href={`/topology?q=${encodeURIComponent(ep.namespace)}`}>{ep.namespace}</Link>
          ) : (
            <span className="warn">not in OSG Topology</span>
          )}
        </dd>
        <dt>Service</dt>
        <dd>{types.length > 1 ? types.join(", ") : ep.sourceKind}</dd>
        <dt>{registered ? "Resource" : "Name"}</dt>
        <dd className="mono">{registered ? <Link href={`/topology?resource=${encodeURIComponent(ep.sourceName)}`}>{ep.sourceName}</Link> : ep.sourceName}</dd>
        {port !== null && (
          <>
            <dt>Port</dt>
            <dd>
              {port}
              {topo.portSource === "conventional" && <span className="quiet"> (the service type&rsquo;s usual port)</span>}
            </dd>
          </>
        )}
        {registered && (
          <>
            <dt>State</dt>
            <dd className={state.length ? "warn" : undefined}>{state.length ? state.join(", ") : "active"}</dd>
          </>
        )}
        {extra.map(([k, v]) => (
          <Fragment key={k}>
            <dt>{KEY_LABELS[k] ?? words(k)}</dt>
            <dd>{v}</dd>
          </Fragment>
        ))}
        <dt>Source</dt>
        <dd className="mono">{ep.sourcePath}</dd>
        <dt>Listed since</dt>
        <dd>{formatAgo(ep.firstSeen, now)}</dd>
      </dl>
    </div>
  );
}

function Reported({ ep, now }: { ep: EndpointView; now: string }) {
  const o = ep.detail.observed;
  const software = o?.software ?? [];
  return (
    <div>
      <h3>What it advertises</h3>
      {o ? (
        <dl className="facts">
          {o.source && (
            <>
              <dt>Seen by</dt>
              <dd>{observeSourceLabel(o.source)}</dd>
            </>
          )}
          {o.name && (
            <>
              <dt>Name</dt>
              <dd className="mono">{o.name}</dd>
            </>
          )}
          {(o.os || o.arch) && (
            <>
              <dt>System</dt>
              <dd className="mono">{[o.os, o.arch].filter(Boolean).join(" ")}</dd>
            </>
          )}
          {software.length > 0 && ep.components.length === 0 && (
            <>
              <dt>Software</dt>
              <dd className="mono">{software.map((s) => `${s.name} ${s.version}`).join(", ")}</dd>
            </>
          )}
          {o.lastSeen && (
            <>
              <dt>Last seen</dt>
              <dd>{formatAgo(o.lastSeen, now)}</dd>
            </>
          )}
        </dl>
      ) : (
        <p className="quiet">
          {ep.namespace === "unregistered" ? "No observation recorded yet." : "Nothing observed: only OSG Topology lists this service."}
        </p>
      )}
      {ep.components.length > 0 && <ComponentsTable comps={ep.components} />}
    </div>
  );
}

export function EndpointDetails({
  ep,
  repoUrl: singleRepoUrl,
  commitSha: singleCommitSha,
  repos,
  now,
}: {
  ep: EndpointView;
  repoUrl?: string;
  commitSha?: string;
  /** The repositories of a multi-repository inventory. */
  repos?: RepoState[];
  now: string;
}) {
  const { repoUrl, commitSha } = sourceRepo(ep, singleRepoUrl, singleCommitSha, repos);
  const sourcePath = ep.sourcePath.startsWith("helmrelease:") ? ep.rootParent : ep.sourcePath;
  const link = repoUrl && commitSha && sourcePath ? githubTreeUrl(repoUrl, commitSha, sourcePath) : null;
  const ports = ep.detail.ports.map((p) => `${p.port}/${p.protocol}${p.name ? ` ${p.name}` : ""}`).join(", ");
  const external = isExternal(ep);

  return (
    <div className="detail">
      <div className="detail-head">
        <div>
          <h3>What it is</h3>
          <p>
            {external && (
              <>
                <OriginBadge />{" "}
              </>
            )}
            {ep.summary ?? (external ? "A service outside the GitOps repository." : ep.scanned ? "The scan gave no summary." : "Not scanned yet.")}
          </p>
          {ep.lastScanError && (
            <p className="scan-error">
              The last {ep.scanFailures === 1 ? "scan" : `${ep.scanFailures} scans`} failed: <span className="mono">{ep.lastScanError}</span>
            </p>
          )}
        </div>
        <a className="permalink" href={`#ep-${ep.id}`}>
          Link to this endpoint
        </a>
      </div>

      <div className="detail-grid">
        <div>
          <h3>How it is reached</h3>
          <dl className="facts">
            <dt>Address</dt>
            <dd className="mono">
              <Host value={ep.address} />
            </dd>
            {ep.detail.hosts.length > 1 && (
              <>
                <dt>All hosts</dt>
                <dd className="mono">{ep.detail.hosts.join(", ")}</dd>
              </>
            )}
            {ep.detail.paths.length > 0 && (
              <>
                <dt>Paths</dt>
                <dd className="mono">{ep.detail.paths.join(", ")}</dd>
              </>
            )}
            {ports && (
              <>
                <dt>Ports</dt>
                <dd className="mono">{ports}</dd>
              </>
            )}
            {ep.addressSource && (
              <>
                <dt>Hostname</dt>
                <dd>{addressSourceText(ep.addressSource)}</dd>
              </>
            )}
          </dl>
        </div>
        {external ? (
          <Registered ep={ep} now={now} />
        ) : (
        <div>
          <h3>Where it is defined</h3>
          <dl className="facts">
            <dt>Cluster</dt>
            <dd>
              {ep.cluster} / {ep.namespace}
            </dd>
            <dt>Object</dt>
            <dd className="mono">
              {ep.sourceKind}/{ep.sourceName}
            </dd>
            {ep.repo && (
              <>
                <dt>Repository</dt>
                <dd className="mono">{ep.repo}</dd>
              </>
            )}
            <dt>Source</dt>
            <dd className="mono">{link ? <a href={link}>{ep.sourcePath}</a> : ep.sourcePath}</dd>
            <dt>Found via</dt>
            <dd>{originText(ep)}</dd>
            <dt>Last scan</dt>
            <dd>{ep.scannedAt ? `${formatAgo(ep.scannedAt, now)} with ${ep.model ?? "unknown model"}` : "never"}</dd>
          </dl>
        </div>
        )}
      </div>

      {external ? (
        <Reported ep={ep} now={now} />
      ) : (
      <div>
        <h3>What serves it</h3>
        {ep.backend.unresolved ? (
          <p className="quiet">The backend could not be traced in the manifests: {ep.backend.unresolved}.</p>
        ) : (
          <ol className="chain">
            {!ep.backend.workloads.some((w) => w.kind === ep.sourceKind && w.name === ep.sourceName) && (
              <li className="mono">
                {ep.sourceKind}/{ep.sourceName}
              </li>
            )}
            {ep.backend.services.length > 0 && (
              <li className="mono">Service {ep.backend.services.map((s) => (s.port === "*" ? s.name : `${s.name}:${s.port}`)).join(", ")}</li>
            )}
            {ep.backend.workloads.map((w) => (
              <li key={`${w.kind}/${w.name}`} className="mono">
                {w.kind}/{w.name}
                {w.customResource?.version ? ` (version ${w.customResource.version})` : ""}
              </li>
            ))}
          </ol>
        )}
        {ep.backend.workloads.map((w) => w.containers.map((c) => <Container key={`${w.kind}/${w.name}/${c.name}`} c={c} ep={ep} />))}
      </div>
      )}

      {ep.notes.length > 0 && (
        <div>
          <h3>Notes</h3>
          <ul className="note-list">
            {ep.notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </div>
      )}

      <EndpointActivity ep={ep} now={now} />
    </div>
  );
}
