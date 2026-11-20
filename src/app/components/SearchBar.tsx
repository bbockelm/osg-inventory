"use client";

import { useRef } from "react";

const EXAMPLES = ["tomcat<9.0.90", "nginx:1.25", "pelican>=7.10", "xrootd"];

function Select({
  name,
  label,
  value,
  options,
  onChange,
}: {
  name: string;
  label: string;
  value?: string;
  options: string[];
  onChange: () => void;
}) {
  return (
    <label>
      {label}
      <select name={name} defaultValue={value ?? ""} onChange={onChange}>
        <option value="">all</option>
        {options.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </select>
    </label>
  );
}

export function SearchBar({
  q,
  cluster,
  namespace,
  type,
  facets,
}: {
  q?: string;
  cluster?: string;
  namespace?: string;
  type?: string;
  facets: { clusters: string[]; namespaces: string[]; types: string[] };
}) {
  const form = useRef<HTMLFormElement>(null);
  const submit = () => form.current?.requestSubmit();
  return (
    <form ref={form} className="query" method="get" action="/" role="search">
      <label className="ask" htmlFor="q">
        Where are we running…
      </label>
      <div className="query-row">
        <input
          id="q"
          name="q"
          className="query-input"
          defaultValue={q ?? ""}
          placeholder="tomcat<9.0.90   or a hostname, image, namespace"
          autoComplete="off"
          spellCheck={false}
          aria-describedby="query-help"
        />
        <button className="btn" type="submit">
          Search
        </button>
      </div>
      <div className="filters">
        <Select name="cluster" label="Cluster" value={cluster} options={facets.clusters} onChange={submit} />
        <Select name="namespace" label="Namespace" value={namespace} options={facets.namespaces} onChange={submit} />
        <Select name="type" label="Type" value={type} options={facets.types} onChange={submit} />
        <span className="examples" id="query-help">
          Try
          {EXAMPLES.map((e) => (
            <a key={e} href={`/?q=${encodeURIComponent(e)}`}>
              {e}
            </a>
          ))}
        </span>
      </div>
    </form>
  );
}
