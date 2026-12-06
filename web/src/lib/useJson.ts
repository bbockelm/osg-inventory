"use client";

import { useEffect, useState } from "react";
import { getJson, type Loaded } from "./api";

/**
 * The JSON document at path, fetched again whenever path changes. While a new path loads, the
 * previous result stays (with the path it was for), so filters don't blank the page. Null before
 * the first answer, or always when path is null.
 */
export function useJson<T>(path: string | null): { path: string; result: Loaded<T> } | null {
  const [loaded, setLoaded] = useState<{ path: string; result: Loaded<T> } | null>(null);
  useEffect(() => {
    if (path === null) return;
    const ctl = new AbortController();
    getJson<T>(path, ctl.signal).then(
      (result) => setLoaded({ path, result }),
      () => {
        // Aborted: a newer path replaced this one, or the page went away.
      },
    );
    return () => ctl.abort();
  }, [path]);
  return path === null ? null : loaded;
}

/** A query string from the non-empty values, in the order given; "" when there are none. */
export function queryOf(values: Record<string, string | undefined | null>): string {
  const q = new URLSearchParams(Object.entries(values).filter((e): e is [string, string] => Boolean(e[1] && e[1].trim()))).toString();
  return q ? `?${q}` : "";
}
