import type { EndpointView } from "@/lib/db/read";
import { formatAgo, shortDigest } from "@/lib/format";
import { githubTreeUrl } from "@/lib/github";
import type { ContainerInfo } from "@/lib/types";
import { SoftwareChip } from "./SoftwareChips";

const ADDRESS_SOURCE: Record<string, string> = {
  nodeSelector: "the pod's node selector",
  none: "no hostname found in the manifests",
};

function addressSourceText(src: string): string {
  if (src.startsWith("certificate:")) return `cert-manager Certificate ${src.slice("certificate:".length)}`;
  if (src.startsWith("env:")) return `env var ${src.slice("env:".length)}`;
  return ADDRESS_SOURCE[src] ?? src;
}

function originText(ep: EndpointView): string {
  switch (ep.rootOrigin) {
    case "entrypoint":
      return "configured entry point";
    case "flux-kustomization":
      return `Flux Kustomization from ${ep.rootParent ?? "?"}`;
    case "helmrelease":
      return `HelmRelease rendered from ${ep.rootParent ?? "?"}`;
    default:
      return "unknown";
  }
}

function Container({ c, ep }: { c: ContainerInfo; ep: EndpointView }) {
  const comps = ep.components.filter((x) => x.container === c.name);
  const digest = ep.digests[c.name];
  const ports = c.ports
    .map((p) => `${p.containerPort}${p.hostPort !== undefined ? `→host ${p.hostPort}` : ""}${p.name ? ` (${p.name})` : ""}`)
    .join(", ");
  const cmd = [...(c.command ?? []), ...(c.args ?? [])].join(" ");
  return (
    <div className="container">
      <h4>
        {c.name}
        {c.primary && <span className="primary">serves the endpoint</span>}
      </h4>
      <dl className="facts">
        <dt>Image</dt>
        <dd className="mono">{c.image || "(set by the operator)"}</dd>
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
        {c.mounts.some((m) => m.configMap) && (
          <>
            <dt>Config</dt>
            <dd className="mono">
              {c.mounts
                .filter((m) => m.configMap)
                .map((m) => `${m.configMap} → ${m.mountPath}`)
                .join(", ")}
            </dd>
          </>
        )}
      </dl>
      {comps.length > 0 ? (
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
                  <div style={{ fontSize: 12.5, color: "var(--ink-muted)" }}>{x.displayName}</div>
                </td>
                <td>{x.role}</td>
                <td>
                  {x.confidence}
                  {x.unverified && <div style={{ fontSize: 12.5, color: "var(--amber)" }}>version not in evidence</div>}
                </td>
                <td>{x.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        ep.scannedAt && <p className="pending">No important software listed for this container.</p>
      )}
    </div>
  );
}

export function EndpointDetails({
  ep,
  repoUrl,
  commitSha,
  now,
}: {
  ep: EndpointView;
  repoUrl?: string;
  commitSha?: string;
  now: string;
}) {
  const sourcePath = ep.sourcePath.startsWith("helmrelease:") ? ep.rootParent : ep.sourcePath;
  const link = repoUrl && commitSha && sourcePath ? githubTreeUrl(repoUrl, commitSha, sourcePath) : null;
  const hosts = ep.detail.hosts;
  const ports = ep.detail.ports.map((p) => `${p.port}/${p.protocol}${p.name ? ` (${p.name})` : ""}`).join(", ");

  return (
    <div className="detail">
      <div>
        <h3>What it is</h3>
        <p>{ep.summary ?? "Not scanned yet. The scanner works through endpoints a few at a time."}</p>
      </div>

      <div className="detail-grid">
        <div>
          <h3>How it is reached</h3>
          <dl className="facts">
            <dt>Address</dt>
            <dd className="mono">{ep.address}</dd>
            {hosts.length > 1 && (
              <>
                <dt>All hosts</dt>
                <dd className="mono">{hosts.join(", ")}</dd>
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
                <dt>Address from</dt>
                <dd>{addressSourceText(ep.addressSource)}</dd>
              </>
            )}
          </dl>
        </div>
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
            <dt>Source</dt>
            <dd className="mono">{link ? <a href={link}>{ep.sourcePath}</a> : ep.sourcePath}</dd>
            <dt>Reached via</dt>
            <dd>{originText(ep)}</dd>
            <dt>Last scan</dt>
            <dd>{ep.scannedAt ? `${formatAgo(ep.scannedAt, now)} with ${ep.model ?? "?"}` : "not yet"}</dd>
          </dl>
        </div>
      </div>

      <div>
        <h3>Backend</h3>
        {ep.backend.unresolved ? (
          <p className="pending">{ep.backend.unresolved}</p>
        ) : (
          <div className="chain">
            <span className="hop mono">
              {ep.sourceKind}/{ep.sourceName}
            </span>
            {ep.backend.services.length > 0 && (
              <>
                <span className="arrow" aria-hidden="true">
                  ›
                </span>
                <span className="hop mono">
                  {ep.backend.services.map((s) => `${s.name}:${s.port}`).join(", ")}
                </span>
              </>
            )}
            {ep.backend.workloads.map((w) => (
              <span key={`${w.kind}/${w.name}`} style={{ display: "contents" }}>
                <span className="arrow" aria-hidden="true">
                  ›
                </span>
                <span className="hop mono">
                  {w.kind}/{w.name}
                  {w.customResource?.version ? ` v${w.customResource.version}` : ""}
                </span>
              </span>
            ))}
          </div>
        )}
        {ep.backend.workloads.map((w) =>
          w.containers.map((c) => <Container key={`${w.kind}/${w.name}/${c.name}`} c={c} ep={ep} />),
        )}
      </div>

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
    </div>
  );
}
