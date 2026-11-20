import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";
import { openDb } from "@/lib/db/db";
import { getState, startSyncRun } from "@/lib/db/syncRuns";
import { getStatus } from "@/lib/db/read";
import { prepareWorkerState, recordSyncError } from "@/worker/main";
import { toolEnv } from "@/worker/exec";

describe("prepareWorkerState", () => {
  test("clears leftover image layouts and marks interrupted sync runs", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "scratch-"));
    fs.mkdirSync(path.join(tmp, "img-abc", "oci"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "img-abc", "oci", "blob"), "x".repeat(1000));
    const db = openDb(":memory:");
    startSyncRun(db, "c1", "h", "2026-11-19T00:00:00Z");
    prepareWorkerState(db, tmp, "2026-11-19T01:00:00Z");
    expect(fs.readdirSync(tmp)).toEqual([]);
    expect(db.prepare("SELECT status, error, finished_at FROM sync_runs").get()).toEqual({
      status: "failed",
      error: "interrupted (worker restarted)",
      finished_at: "2026-11-19T01:00:00Z",
    });
  });

  // In Kubernetes TMP_DIR is an emptyDir mount: the worker (uid 1000) may empty it but cannot remove
  // the mount point from its parent. A read-only parent reproduces that. Root ignores permissions.
  test.skipIf(process.getuid?.() === 0)("empties a scratch dir it cannot remove (a mount point)", () => {
    const parent = fs.mkdtempSync(path.join(os.tmpdir(), "mount-"));
    const tmp = path.join(parent, "scratch");
    fs.mkdirSync(path.join(tmp, "img-abc", "oci"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "img-abc", "oci", "blob"), "x");
    fs.writeFileSync(path.join(tmp, "stray-file"), "x");
    fs.chmodSync(parent, 0o555);
    try {
      prepareWorkerState(openDb(":memory:"), tmp, "2026-11-19T01:00:00Z");
      expect(fs.readdirSync(tmp)).toEqual([]);
    } finally {
      fs.chmodSync(parent, 0o755);
      fs.rmSync(parent, { recursive: true, force: true });
    }
  });

  test("missing scratch dir is created", () => {
    const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "scratch-")), "nested");
    prepareWorkerState(openDb(":memory:"), tmp, "2026-11-19T01:00:00Z");
    expect(fs.existsSync(tmp)).toBe(true);
  });
});

describe("recordSyncError", () => {
  test("errors before a sync run starts are kept and shown on /status, cleared on success", () => {
    const db = openDb(":memory:");
    recordSyncError(db, new Error("git fetch: Permission denied (publickey)"), "2026-11-19T01:00:00Z");
    expect(getState(db, "last_sync_error")).toBe("2026-11-19T01:00:00Z git fetch: Permission denied (publickey)");
    expect(getStatus(db).lastSyncError).toBe("2026-11-19T01:00:00Z git fetch: Permission denied (publickey)");
    recordSyncError(db, null, "2026-11-19T02:00:00Z");
    expect(getState(db, "last_sync_error")).toBeNull();
  });
});

describe("toolEnv", () => {
  test("keeps what CLIs need and drops secrets", () => {
    const env = toolEnv({ HELM_CACHE_HOME: "/c" }, { PATH: "/bin", HOME: "/h", NRP_API_KEY: "secret", GIT_SSH_COMMAND: "ssh -i k", DOCKER_CONFIG: "/d", LANG: "C" });
    expect(env).toEqual({ PATH: "/bin", HOME: "/h", LANG: "C", DOCKER_CONFIG: "/d", HELM_CACHE_HOME: "/c" });
  });
});
