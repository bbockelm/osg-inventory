import { connection } from "next/server";
import { getReadDb } from "@/lib/db/client";
import { getInventory } from "@/lib/db/read";
import { toCsv, toJson } from "@/lib/export";

function param(url: URL, name: string): string | undefined {
  const v = url.searchParams.get(name);
  return v && v.trim() !== "" ? v : undefined;
}

function slug(s: string | undefined): string {
  return (s ?? "all").toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "all";
}

/** Download the current search as CSV or JSON (same filters as the page). */
export async function GET(request: Request): Promise<Response> {
  await connection();
  const url = new URL(request.url);
  const db = getReadDb();
  if (!db) return new Response("No data yet: the worker has not finished its first sync.\n", { status: 503 });
  const q = param(url, "q");
  const inv = getInventory(db, { q, cluster: param(url, "cluster"), namespace: param(url, "namespace"), type: param(url, "type") });
  const ctx = { repoUrl: inv.header.repoUrl, commitSha: inv.header.commitSha };
  const json = url.searchParams.get("format") === "json";
  const name = `osg-inventory-${slug(q)}-${(inv.header.commitSha ?? "nosync").slice(0, 7)}.${json ? "json" : "csv"}`;
  return new Response(json ? toJson(inv, ctx) : toCsv(inv, ctx), {
    headers: {
      "content-type": json ? "application/json; charset=utf-8" : "text/csv; charset=utf-8",
      "content-disposition": `attachment; filename="${name}"`,
      "cache-control": "no-store",
    },
  });
}
