import fs from "node:fs";
import path from "node:path";
import { openDb, type DB } from "./db";

const cache = new Map<string, DB>();

/** Read-only connection for the web app; null until the worker has created the database. */
export function getReadDb(file: string = process.env.DB_PATH ?? "data/inventory.db"): DB | null {
  const abs = path.resolve(/*turbopackIgnore: true*/ file);
  const cached = cache.get(abs);
  if (cached?.open) return cached;
  if (!fs.existsSync(/*turbopackIgnore: true*/ abs)) return null;
  try {
    const db = openDb(abs, { readonly: true });
    cache.set(abs, db);
    return db;
  } catch {
    return null;
  }
}
