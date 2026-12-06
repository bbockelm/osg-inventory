import type { Facets } from "@/lib/types";
import { Select } from "./Fields";

const EXAMPLES = ["xrootd<5.8", "pelican:7.26", "httpd>=2.4", "nautilus"];

const ORIGINS = [
  { value: "gitops", label: "GitOps" },
  { value: "external", label: "external" },
];

export function SearchBar({
  q,
  cluster,
  namespace,
  type,
  origin,
  repo,
  facets,
}: {
  q?: string;
  cluster?: string;
  namespace?: string;
  type?: string;
  origin?: string;
  repo?: string;
  facets: Facets;
}) {
  return (
    <form className={q ? "query has-query" : "query"} method="get" action="/" role="search">
      <label className="ask" htmlFor="q">
        Where are we running…
      </label>
      <div className="query-row">
        <input
          id="q"
          name="q"
          className="query-input"
          defaultValue={q ?? ""}
          placeholder="xrootd<5.8, a hostname, an image, a namespace"
          autoComplete="off"
          spellCheck={false}
          list="software-names"
          aria-describedby="query-help"
        />
        <datalist id="software-names">
          {facets.software.map((s) => (
            <option key={s} value={s} />
          ))}
        </datalist>
        <button className="btn" type="submit">
          Search
        </button>
      </div>
      <div className="filters">
        <Select name="cluster" label="Cluster" value={cluster} options={facets.clusters} />
        <Select name="namespace" label="Namespace" value={namespace} options={facets.namespaces} />
        <Select name="type" label="Type" value={type} options={facets.types} />
        <Select name="origin" label="Origin" value={origin} options={ORIGINS} />
        {facets.repos && facets.repos.length > 0 && (
          <Select name="repo" label="Repository" value={repo} options={facets.repos} />
        )}
      </div>
      <div className="query-help" id="query-help">
        <span className="examples">
          Try
          {EXAMPLES.map((e) => (
            <a key={e} href={`/?q=${encodeURIComponent(e)}`}>
              {e}
            </a>
          ))}
        </span>
        <details className="syntax">
          <summary>How searching works</summary>
          <p>
            Write a software name, an operator and a version to check versions: <code>xrootd&lt;5.8</code>,{" "}
            <code>pelican&gt;=7.26</code>, <code>nginx=1.27.5</code>, <code>httpd!=2.4.62</code>. A colon matches a version
            prefix: <code>pelican:7.26</code> is any 7.26.x.
          </p>
          <p>
            Anything else (a hostname, URL, image, cluster or namespace) is matched as text. Separate terms with spaces; every
            term must match. External services (registered in OSG Topology or seen advertising themselves) are in cluster{" "}
            <code>external</code>, with their Topology site as the namespace; the Origin filter keeps only them, or only
            what the GitOps repository deploys.
            {facets.repos && facets.repos.length > 0 && (
              <>
                {" "}
                This inventory reads several GitOps repositories: <code>repo:</code> and a repository name (or the
                Repository filter) keeps what one of them deploys.
              </>
            )}
          </p>
          <p>
            Version searches sort endpoints into four groups: <strong>confirmed</strong> (a version the scanner is sure of
            matches), <strong>can&rsquo;t tell</strong> (the software is there but the version is missing or doubtful),{" "}
            <strong>not checked</strong> (never scanned, but the image or name mentions the software) and{" "}
            <strong>missing</strong> (sources that failed to render, so nothing they deploy is listed).
          </p>
        </details>
      </div>
    </form>
  );
}
