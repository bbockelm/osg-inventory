import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";

export type DB = Database.Database;

const SCHEMA_V1 = `
CREATE TABLE sync_runs (
  id INTEGER PRIMARY KEY,
  commit_sha TEXT NOT NULL,
  config_hash TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL DEFAULT 'running',
  roots_ok INTEGER NOT NULL DEFAULT 0,
  roots_failed INTEGER NOT NULL DEFAULT 0,
  error TEXT
);

CREATE TABLE roots (
  id INTEGER PRIMARY KEY,
  sync_run_id INTEGER NOT NULL REFERENCES sync_runs(id) ON DELETE CASCADE,
  cluster TEXT NOT NULL,
  namespace TEXT NOT NULL,
  path TEXT NOT NULL,
  origin TEXT NOT NULL,
  parent TEXT,
  status TEXT NOT NULL
);
CREATE INDEX roots_run ON roots(sync_run_id);

CREATE TABLE render_errors (
  id INTEGER PRIMARY KEY,
  sync_run_id INTEGER NOT NULL REFERENCES sync_runs(id) ON DELETE CASCADE,
  cluster TEXT NOT NULL,
  namespace TEXT NOT NULL,
  path TEXT NOT NULL,
  stage TEXT NOT NULL,
  object TEXT,
  message TEXT NOT NULL
);
CREATE INDEX render_errors_run ON render_errors(sync_run_id);

CREATE TABLE endpoints (
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  cluster TEXT NOT NULL,
  namespace TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  source_name TEXT NOT NULL,
  source_path TEXT NOT NULL,
  type TEXT NOT NULL,
  address TEXT NOT NULL,
  address_source TEXT,
  detail_json TEXT NOT NULL,
  backend_json TEXT NOT NULL,
  primary_image TEXT,
  notes_json TEXT NOT NULL DEFAULT '[]',
  context_hash TEXT NOT NULL,
  current_scan_id INTEGER,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  removed_at TEXT,
  next_scan_at TEXT,
  needs_rescan INTEGER NOT NULL DEFAULT 0,
  last_scanned_at TEXT,
  scan_failures INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE images (
  ref TEXT PRIMARY KEY,
  digest TEXT NOT NULL,
  resolved_at TEXT NOT NULL
);

CREATE TABLE sboms (
  digest TEXT PRIMARY KEY,
  generated_at TEXT NOT NULL,
  syft_version TEXT NOT NULL,
  image_config_json TEXT NOT NULL,
  packages_json TEXT NOT NULL
);

CREATE TABLE scans (
  id INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  error TEXT,
  model TEXT,
  context_hash TEXT,
  digests_json TEXT,
  summary TEXT
);
CREATE INDEX scans_endpoint ON scans(endpoint_id);

CREATE TABLE components (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
  container TEXT NOT NULL,
  name TEXT NOT NULL,
  display_name TEXT NOT NULL,
  version TEXT,
  role TEXT NOT NULL,
  evidence TEXT NOT NULL,
  confidence TEXT NOT NULL,
  unverified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX components_name ON components(name);
CREATE INDEX components_scan ON components(scan_id);

CREATE TABLE worker_state (
  key TEXT PRIMARY KEY,
  value TEXT
);
`;

export function migrate(db: DB): void {
  const version = db.pragma("user_version", { simple: true }) as number;
  if (version < 1) {
    db.transaction(() => {
      db.exec(SCHEMA_V1);
      db.pragma("user_version = 1");
    })();
  }
  if (version < 2) {
    db.transaction(() => {
      db.exec("ALTER TABLE endpoints ADD COLUMN root_chain_json TEXT NOT NULL DEFAULT '[]'");
      db.pragma("user_version = 2");
    })();
  }
  if (version < 3) {
    db.transaction(() => {
      // What the worker last wrote to Dependency-Track per endpoint project, so unchanged ones are skipped.
      db.exec(`CREATE TABLE dt_projects (
        name TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        uuid TEXT NOT NULL,
        hash TEXT NOT NULL,
        pushed_at TEXT NOT NULL
      )`);
      db.pragma("user_version = 3");
    })();
  }
}

export function openDb(file: string, opts: { readonly?: boolean } = {}): DB {
  if (opts.readonly) {
    return new Database(file, { readonly: true, fileMustExist: true });
  }
  if (file !== ":memory:") fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const db = new Database(file);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.pragma("busy_timeout = 5000");
  migrate(db);
  return db;
}
