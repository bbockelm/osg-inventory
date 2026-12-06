// Package db is the inventory's SQLite database: schema and migrations, the worker's writes
// (sync runs, endpoints, scans, worker state) and the read views the web UI, the export and the
// MCP tools use.
//
// The worker is the only writer and opens the file with Open. Everything else opens it with
// OpenReadOnly (or through a Reader). Timestamps are stored as strings in model.TimeLayout and
// compared as strings; functions take time.Time and format it themselves.
//
// A read-write DB uses a single connection, so its methods are serialized; none of them holds a
// connection after returning.
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver

	"github.com/djw8605/osg-inventory/internal/model"
)

// SchemaVersion is the user_version the migrations bring a database to.
const SchemaVersion = 10

const schemaV1 = `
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
`

const schemaV2 = "ALTER TABLE endpoints ADD COLUMN root_chain_json TEXT NOT NULL DEFAULT '[]'"

// dt_projects records what the worker last wrote to Dependency-Track per endpoint project, so
// unchanged ones are skipped.
const schemaV3 = `CREATE TABLE dt_projects (
        name TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        uuid TEXT NOT NULL,
        hash TEXT NOT NULL,
        pushed_at TEXT NOT NULL
      )`

// schemaTopology holds the OSG Topology repository as of its last ingested commit (see
// topology.go). An ingest replaces every row.
const schemaTopology = `
CREATE TABLE topology_facilities (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  topology_id INTEGER,
  institution_id TEXT
);

CREATE TABLE topology_sites (
  id INTEGER PRIMARY KEY,
  facility_id INTEGER NOT NULL REFERENCES topology_facilities(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  topology_id INTEGER,
  long_name TEXT,
  description TEXT,
  city TEXT,
  state TEXT,
  country TEXT,
  latitude REAL,
  longitude REAL,
  UNIQUE (facility_id, name)
);

CREATE TABLE topology_resource_groups (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES topology_sites(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  topology_id INTEGER,
  description TEXT,
  production INTEGER NOT NULL,
  disabled INTEGER NOT NULL,
  support_center TEXT,
  file TEXT NOT NULL,
  UNIQUE (site_id, name)
);

CREATE TABLE topology_resources (
  id INTEGER PRIMARY KEY,
  resource_group_id INTEGER NOT NULL REFERENCES topology_resource_groups(id) ON DELETE CASCADE,
  name TEXT NOT NULL UNIQUE,
  topology_id INTEGER,
  fqdn TEXT NOT NULL,
  fqdn_aliases_json TEXT NOT NULL DEFAULT '[]',
  description TEXT,
  active INTEGER NOT NULL,
  disabled INTEGER NOT NULL,
  dn TEXT,
  tags_json TEXT NOT NULL DEFAULT '[]',
  vo_ownership_json TEXT NOT NULL DEFAULT '{}',
  allowed_vos_json TEXT NOT NULL DEFAULT '[]',
  contacts_json TEXT NOT NULL DEFAULT '[]',
  wlcg_json TEXT
);
CREATE INDEX topology_resources_fqdn ON topology_resources(fqdn);

CREATE TABLE topology_services (
  id INTEGER PRIMARY KEY,
  resource_id INTEGER NOT NULL REFERENCES topology_resources(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER,
  port_source TEXT,
  uri TEXT NOT NULL,
  hidden INTEGER NOT NULL DEFAULT 0,
  description TEXT,
  details_json TEXT
);
CREATE INDEX topology_services_host ON topology_services(host);
CREATE INDEX topology_services_type ON topology_services(type);

CREATE TABLE topology_downtimes (
  id INTEGER PRIMARY KEY,
  topology_id TEXT NOT NULL,
  resource_group_id INTEGER NOT NULL REFERENCES topology_resource_groups(id) ON DELETE CASCADE,
  resource TEXT NOT NULL,
  class TEXT NOT NULL,
  severity TEXT NOT NULL,
  description TEXT,
  start_time TEXT NOT NULL,
  end_time TEXT NOT NULL,
  created_time TEXT,
  services_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX topology_downtimes_end ON topology_downtimes(end_time);
CREATE INDEX topology_downtimes_resource ON topology_downtimes(resource);

CREATE TABLE topology_vos (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  topology_id INTEGER,
  long_name TEXT,
  description TEXT,
  community TEXT,
  primary_url TEXT,
  support_url TEXT,
  disabled INTEGER NOT NULL,
  fields_of_science_json TEXT NOT NULL DEFAULT '[]',
  contacts_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE topology_projects (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  topology_id TEXT,
  pi_name TEXT,
  organization TEXT,
  department TEXT,
  field_of_science TEXT,
  description TEXT
);
`

// schemaObserve holds what external OSG services advertise about themselves (see
// internal/observe): observe_polls records each poll of a source, service_observations the
// latest observation per service, and startd_census the OSPool's execute points aggregated per
// poll (counts per group, never per-slot rows).
const schemaObserve = `
CREATE TABLE observe_polls (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  target TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT,
  observed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX observe_polls_source ON observe_polls(source, id);

CREATE TABLE service_observations (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  fqdn TEXT NOT NULL,
  port INTEGER NOT NULL,
  service TEXT NOT NULL,
  name TEXT NOT NULL,
  os TEXT,
  arch TEXT,
  software_json TEXT NOT NULL,
  attrs_json TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  changed_at TEXT NOT NULL,
  UNIQUE (source, fqdn, port, service, name)
);
CREATE INDEX service_observations_fqdn ON service_observations(fqdn);

CREATE TABLE startd_census (
  poll_id INTEGER NOT NULL REFERENCES observe_polls(id) ON DELETE CASCADE,
  site TEXT NOT NULL,
  resource TEXT NOT NULL,
  os TEXT NOT NULL,
  condor_version TEXT NOT NULL,
  kernel TEXT NOT NULL,
  arch TEXT NOT NULL,
  startds INTEGER NOT NULL,
  slots INTEGER NOT NULL,
  cpus INTEGER NOT NULL
);
CREATE INDEX startd_census_poll ON startd_census(poll_id);
`

// schemaOrigin records where each endpoint comes from: the GitOps sync (gitops) or the
// reconcile of OSG Topology and observed services (external). Each writer only removes or notes
// endpoints of its own origin.
const schemaOrigin = `
ALTER TABLE endpoints ADD COLUMN origin TEXT NOT NULL DEFAULT 'gitops';
CREATE INDEX endpoints_origin ON endpoints(origin);
`

// schemaRepos supports inventories of several GitOps repositories. The repo columns name the
// repository an endpoint, root, render error or sync event comes from; they are NULL in the
// single-repository form (and for external endpoints). sync_run_repos records each repository a
// multi-repository sync fetched: its commit, or the error that kept it from being fetched or
// rendered (commit_sha NULL when it could not be fetched), the commits of its includes
// (includes_json, NULL without includes), and whether the run rendered it (rendered: its
// endpoints come from commit_sha; otherwise they were kept from an earlier run).
const schemaRepos = `
ALTER TABLE endpoints ADD COLUMN repo TEXT;
ALTER TABLE roots ADD COLUMN repo TEXT;
ALTER TABLE render_errors ADD COLUMN repo TEXT;
ALTER TABLE endpoint_events ADD COLUMN repo TEXT;
CREATE TABLE sync_run_repos (
  sync_run_id INTEGER NOT NULL REFERENCES sync_runs(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  branch TEXT NOT NULL,
  commit_sha TEXT,
  error TEXT,
  includes_json TEXT,
  rendered INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (sync_run_id, name)
);
CREATE INDEX sync_run_repos_name ON sync_run_repos(name, sync_run_id);
CREATE INDEX endpoint_events_repo_at ON endpoint_events(repo, at);
`

// ErrNoDatabase is returned (wrapped) by OpenReadOnly when the file does not exist yet: the
// worker has not created it. It matches fs.ErrNotExist too.
var ErrNoDatabase = fmt.Errorf("no inventory database: %w", fs.ErrNotExist)

// querier is what *sql.DB, *sql.Conn and *sql.Tx have in common.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// DB is an open inventory database.
type DB struct {
	sql      *sql.DB
	path     string
	readOnly bool
}

// Path is the file the database was opened from (":memory:" for an in-memory one).
func (d *DB) Path() string { return d.path }

// ReadOnly reports whether the database was opened with OpenReadOnly.
func (d *DB) ReadOnly() bool { return d.readOnly }

// SQL returns the underlying handle for queries this package does not offer. For a read-write
// DB it has a single connection: close every *sql.Rows before issuing the next statement.
func (d *DB) SQL() *sql.DB { return d.sql }

// Close closes the database.
func (d *DB) Close() error { return d.sql.Close() }

func dsn(path string, params string) string {
	if path == ":memory:" {
		return "file::memory:?" + params
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + params
}

// Open opens (creating it and its directory if needed) the database for writing, in WAL mode
// with foreign keys enforced and a 5 s busy timeout, and migrates it to SchemaVersion. path may
// be ":memory:" for a private in-memory database.
func Open(ctx context.Context, path string) (*DB, error) {
	if path != ":memory:" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("open database %s: %w", path, err)
		}
		path = abs
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}
	h, err := sql.Open("sqlite", dsn(path, "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"))
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	// One connection: an in-memory database lives in it, and the worker's writes are serial.
	h.SetMaxOpenConns(1)
	h.SetMaxIdleConns(1)
	h.SetConnMaxLifetime(0)
	h.SetConnMaxIdleTime(0)
	d := &DB{sql: h, path: path}
	if err := d.Migrate(ctx); err != nil {
		_ = h.Close()
		return nil, err
	}
	return d, nil
}

// OpenReadOnly opens an existing database for reading. It does not migrate. A missing file is
// reported as ErrNoDatabase.
func OpenReadOnly(ctx context.Context, path string) (*DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", path, err)
	}
	if _, err := os.Stat(abs); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", abs, ErrNoDatabase)
		}
		return nil, fmt.Errorf("open database %s: %w", abs, err)
	}
	h, err := sql.Open("sqlite", dsn(abs, "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"))
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", abs, err)
	}
	if err := h.PingContext(ctx); err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("open database %s: %w", abs, err)
	}
	return &DB{sql: h, path: abs, readOnly: true}, nil
}

// UserVersion returns the schema version recorded in the database.
func (d *DB) UserVersion(ctx context.Context) (int, error) {
	var v int
	if err := d.sql.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("read user_version: %w", err)
	}
	return v, nil
}

// Migrate brings the schema to SchemaVersion, one transaction per step. It is idempotent.
func (d *DB) Migrate(ctx context.Context) error {
	version, err := d.UserVersion(ctx)
	if err != nil {
		return err
	}
	steps := []string{schemaV1, schemaV2, schemaV3, schemaEvents, schemaTopology, schemaObserve, schemaLiveChecks, schemaEOL, schemaOrigin, schemaRepos}
	for i, stmt := range steps {
		target := i + 1
		if version >= target {
			continue
		}
		err := d.tx(ctx, func(q querier) error {
			if _, err := q.ExecContext(ctx, stmt); err != nil {
				return err
			}
			_, err := q.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", target))
			return err
		})
		if err != nil {
			return fmt.Errorf("migrate database to version %d: %w", target, err)
		}
	}
	return nil
}

// tx runs fn in a transaction, committing when it returns nil.
func (d *DB) tx(ctx context.Context, fn func(q querier) error) error {
	t, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		_ = t.Rollback()
		return err
	}
	return t.Commit()
}

// VacuumInto writes a consistent, standalone copy of the database to dest (which must not
// exist), in rollback-journal mode so it needs no -wal/-shm files.
func (d *DB) VacuumInto(ctx context.Context, dest string) error {
	if _, err := d.sql.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("vacuum into %s: %w", dest, err)
	}
	c, err := sql.Open("sqlite", dsn(dest, "_pragma=busy_timeout(5000)"))
	if err != nil {
		return fmt.Errorf("open snapshot %s: %w", dest, err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.ExecContext(ctx, "PRAGMA journal_mode = DELETE"); err != nil {
		return fmt.Errorf("set snapshot journal mode: %w", err)
	}
	return nil
}

// InterruptRunningSyncRuns marks sync runs a restart cut short as failed. The worker calls it
// at startup.
func (d *DB) InterruptRunningSyncRuns(ctx context.Context, now time.Time) error {
	_, err := d.sql.ExecContext(ctx,
		"UPDATE sync_runs SET status='failed', error='interrupted (worker restarted)', finished_at=? WHERE status='running'", model.FormatTime(now))
	if err != nil {
		return fmt.Errorf("close interrupted sync runs: %w", err)
	}
	return nil
}
