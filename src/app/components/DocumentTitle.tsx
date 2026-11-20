"use client";

import { useEffect } from "react";

/** Distinguishable tab titles for searches (the page itself is one static route). */
export function DocumentTitle({ title }: { title: string }) {
  useEffect(() => {
    document.title = title;
  }, [title]);
  return null;
}
