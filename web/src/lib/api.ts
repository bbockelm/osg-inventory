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

/** The server's web sign-in, which returns to its next parameter afterwards, and sign-out (POST). */
export const LOGIN_PATH = "/auth/login";
export const LOGOUT_PATH = "/auth/logout";

const SIGN_IN_KEY = "osginv-sign-in";
const SIGN_IN_RETRY_MS = 60_000;

/**
 * Sends the browser to sign in and back to this page. False, without navigating, when it did so
 * less than a minute ago: a sign-in that does not stick (cookies blocked) would otherwise loop.
 */
function signIn(): boolean {
  try {
    if (Date.now() - Number(sessionStorage.getItem(SIGN_IN_KEY) ?? 0) < SIGN_IN_RETRY_MS) return false;
    sessionStorage.setItem(SIGN_IN_KEY, String(Date.now()));
  } catch {
    // No session storage: sign in anyway.
  }
  const here = window.location.pathname + window.location.search + window.location.hash;
  // A full navigation: the sign-in is the Go server's, not a page of this app.
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  window.location.assign(`${LOGIN_PATH}?next=${encodeURIComponent(here)}`);
  return true;
}

/**
 * GET a JSON document from the server. A 503 means "no data yet", not a failure; a 401 means the
 * sign-in expired, and sends the browser to sign in again.
 */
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
  if (res.status === 401) {
    await res.body?.cancel();
    return { kind: "error", message: signIn() ? "signing in…" : "sign-in required: reload the page to sign in" };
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
