"use client";

import { useEffect, useState } from "react";
import { LOGOUT_PATH } from "@/lib/api";

/** "Signed in as X · Sign out", when the server has web login; nothing otherwise. */
export function SignedIn() {
  const [user, setUser] = useState<string | null>(null);
  useEffect(() => {
    const ctl = new AbortController();
    fetch("/api/whoami", { signal: ctl.signal, cache: "no-store", headers: { accept: "application/json" } })
      .then(async (res) => {
        // 204: the server has no web login. Anything else but 200: show nothing.
        if (res.status !== 200) {
          await res.body?.cancel();
          return;
        }
        const body = (await res.json()) as { username?: unknown };
        if (typeof body.username === "string" && body.username) setUser(body.username);
      })
      .catch(() => {
        // Aborted, or the server could not be reached: show nothing.
      });
    return () => ctl.abort();
  }, []);
  if (!user) return null;
  return (
    <form className="signed-in" method="post" action={LOGOUT_PATH}>
      <span>
        Signed in as <strong>{user}</strong>
      </span>
      <span aria-hidden="true">·</span>
      <button type="submit">Sign out</button>
    </form>
  );
}
