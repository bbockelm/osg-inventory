"use client";

import { useEffect, useState } from "react";

/** Says so when a #ep-<id> permalink names an endpoint that isn't in this result, instead of silently doing nothing. */
export function PermalinkNotice({ ids, filtered }: { ids: number[]; filtered: boolean }) {
  const [missing, setMissing] = useState<number | null>(null);
  useEffect(() => {
    const check = () => {
      const m = /^#ep-(\d+)$/.exec(window.location.hash);
      const id = m ? Number(m[1]) : null;
      setMissing(id !== null && !ids.includes(id) ? id : null);
    };
    check();
    window.addEventListener("hashchange", check);
    return () => window.removeEventListener("hashchange", check);
  }, [ids]);
  if (missing === null) return null;
  return (
    <p className="banner" role="status">
      {filtered ? (
        <>
          Endpoint #{missing} isn&rsquo;t in this result. <a href={`/#ep-${missing}`}>Open it in the full inventory</a>.
        </>
      ) : (
        <>Endpoint #{missing} isn&rsquo;t in the inventory any more; it may have been removed from the GitOps repository.</>
      )}
    </p>
  );
}
