import type { Loaded } from "@/lib/api";

/**
 * What to show instead of a page's content while it loads, before the worker's first sync (503),
 * or when the request failed. Null once there is data.
 */
export function LoadState<T>({
  loaded,
  what,
  noData = "The worker has not finished its first sync yet. This page fills in once it does.",
}: {
  loaded: { result: Loaded<T> } | null;
  what: string;
  noData?: string;
}) {
  if (!loaded) return <p className="lede">Loading {what}…</p>;
  const r = loaded.result;
  if (r.kind === "no-data") {
    return (
      <div className="empty">
        <h2>No data yet</h2>
        <p>{noData}</p>
      </div>
    );
  }
  if (r.kind === "error") {
    return (
      <div className="empty">
        <h2>{what.charAt(0).toUpperCase() + what.slice(1)} could not be loaded</h2>
        <p>{r.message}. Reload the page to try again.</p>
      </div>
    );
  }
  return null;
}

/** One line for a small section of a page that loads on its own (status sections, endpoint details). */
export function InlineLoadState<T>({ loaded, what }: { loaded: { result: Loaded<T> } | null; what: string }) {
  if (!loaded) return <p className="quiet">Loading {what}…</p>;
  const r = loaded.result;
  if (r.kind === "no-data") return <p className="quiet">No data yet: the worker has not finished its first sync.</p>;
  if (r.kind === "error") return <p className="warn">The {what} could not be loaded: {r.message}.</p>;
  return null;
}
