import path from "node:path";
import { defineConfig } from "@playwright/test";

// Browser tests of the UI the binary embeds; `make e2e` builds everything and runs them. Four
// servers, one per database:
//   full    every page has data (fixturedb)
//   bare    only a GitOps sync (fixturedb -bare): Topology, observations, end of life and live checks off
//   repos   a multi-repository inventory (fixturedb -repos)
//   nodata  no database file: the API answers 503
//
// E2E_BIN      the osg-inventory binary, built with the UI embedded (make build-prod)
// E2E_DATA     directory holding full.db, bare.db and repos.db
// E2E_SHOTS    where the full-page screenshots go
// E2E_PORT     first of the four ports the servers listen on (127.0.0.1)
const bin = path.resolve(process.env.E2E_BIN ?? "../bin/osg-inventory");
const data = path.resolve(process.env.E2E_DATA ?? "../data/e2e");
const port = Number(process.env.E2E_PORT ?? 18181);

const servers = [
  { name: "full", db: path.join(data, "full.db") },
  { name: "bare", db: path.join(data, "bare.db") },
  { name: "repos", db: path.join(data, "repos.db") },
  // Never created: serve opens the database read-only, so the file stays missing.
  { name: "nodata", db: path.join(data, "missing.db") },
].map((s, i) => ({ ...s, url: `http://127.0.0.1:${port + i}` }));

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: process.env.CI ? 4 : undefined,
  timeout: 30_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["github"], ["html", { open: "never" }]] : [["list"]],
  use: {
    browserName: "chromium",
    deviceScaleFactor: 1,
    trace: "retain-on-failure",
  },
  projects: servers.map((s) => ({
    name: s.name,
    testMatch: `${s.name}.spec.ts`,
    use: { baseURL: s.url },
  })),
  webServer: servers.map((s) => ({
    command: `"${bin}" serve`,
    url: `${s.url}/healthz`,
    env: { DB_PATH: s.db, LISTEN_ADDR: s.url.replace("http://", ""), LOG_LEVEL: "warn" },
    reuseExistingServer: false,
    stdout: "pipe" as const,
    stderr: "pipe" as const,
    timeout: 30_000,
  })),
});
