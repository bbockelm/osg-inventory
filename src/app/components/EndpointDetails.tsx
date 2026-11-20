import type { EndpointView } from "@/lib/db/read";
import { formatAgo, shortDigest } from "@/lib/format";
import { githubTreeUrl } from "@/lib/github";
import type { ContainerInfo } from "@/lib/types";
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

function Container({ c, ep }: { c: ContainerInfo; ep: EndpointView }) {
  const comps = ep.components.filter((x) => x.container === c.name);
  const digest = ep.digests[c.name];
  const ports = c.ports
    .map((p) => `${p.containerPort}${p.hostPort !== undefined ? ` (host ${p.hostPort})` : ""}${p.name ? ` ${p.name}` : ""}`)
    .join(", ");
  const cmd = [...(c.command ?? []), ...(c.args ?? [])].join(" ");
  const configs = c.mounts.filter((m) => m.configMap);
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
      ) : (
        ep.scanned && <p className="quiet">Nothing notable found in this container.</p>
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
  const ports = ep.detail.ports.map((p) => `${p.port}/${p.protocol}${p.name ? ` ${p.name}` : ""}`).join(", ");

  return (
    <div className="detail">
      <div className="detail-head">
        <div>
          <h3>What it is</h3>
          <p>{ep.summary ?? (ep.scanned ? "The scan gave no summary." : "Not scanned yet.")}</p>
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
            <dt>Found via</dt>
            <dd>{originText(ep)}</dd>
            <dt>Last scan</dt>
            <dd>{ep.scannedAt ? `${formatAgo(ep.scannedAt, now)} with ${ep.model ?? "unknown model"}` : "never"}</dd>
          </dl>
        </div>
      </div>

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
