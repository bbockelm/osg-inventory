import type { InventoryParams } from "./types";

export type Loaded<T> =
  | { kind: "ok"; data: T; now: string }
  /** The server has no data yet: the worker has not finished its first sync. */
  | { kind: "no-data" }
  | { kind: "error"; message: string };

/** The non-empty filters as a query string, in a stable order (q, cluster, namespace, type). */
export function inventoryQuery(params: InventoryParams): string {
  return new URLSearchParams(
    Object.entries(params).filter((e): e is [string, string] => Boolean(e[1])),
  ).toString();
}

/** GET a JSON document from the server. A 503 means "no data yet", not a failure. */
export async function getJson<T>(path: string, signal?: AbortSignal): Promise<Loaded<T>> {
  let res: Response;
  try {
    res = await fetch(path, { signal, cache: "no-store", headers: { accept: "application/json" } });
  } catch (e) {
    if (signal?.aborted) throw e;
    return { kind: "error", message: "the server could not be reached" };
  }
  if (res.status === 503) {
    await res.body?.cancel();
    return { kind: "no-data" };
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`.trim();
    try {
      const body = (await res.json()) as { error?: unknown };
      if (typeof body.error === "string" && body.error) message = body.error;
    } catch {
      // Not JSON: keep the status line.
    }
    return { kind: "error", message };
  }
  return { kind: "ok", data: (await res.json()) as T, now: new Date().toISOString() };
}
