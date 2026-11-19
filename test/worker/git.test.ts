import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { beforeEach, describe, expect, test } from "vitest";
import { headCommit, syncRepo } from "@/worker/git";

function git(cwd: string, ...args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "t",
      GIT_AUTHOR_EMAIL: "t@example.org",
      GIT_COMMITTER_NAME: "t",
      GIT_COMMITTER_EMAIL: "t@example.org",
    },
  }).trim();
}

let tmp: string;
let bare: string;
let work: string;

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "gitsync-"));
  bare = path.join(tmp, "origin.git");
  work = path.join(tmp, "work");
  git(tmp, "init", "-q", "--bare", "-b", "master", bare);
  git(tmp, "clone", "-q", bare, work);
  git(work, "checkout", "-q", "-b", "master");
  fs.writeFileSync(path.join(work, "a.txt"), "one\n");
  git(work, "add", "a.txt");
  git(work, "commit", "-q", "-m", "one");
  git(work, "push", "-q", "origin", "master");
});

describe("syncRepo", () => {
  test("clones, follows new commits, and resets local changes", async () => {
    const dir = path.join(tmp, "mirror");
    const first = await syncRepo({ url: bare, branch: "master", dir });
    expect(first.commit).toBe(git(work, "rev-parse", "HEAD"));
    expect(await headCommit(dir)).toBe(first.commit);

    fs.writeFileSync(path.join(work, "a.txt"), "two\n");
    git(work, "commit", "-q", "-am", "two");
    git(work, "push", "-q", "origin", "master");

    fs.writeFileSync(path.join(dir, "a.txt"), "local edit\n");
    fs.writeFileSync(path.join(dir, "junk.txt"), "junk\n");
    const second = await syncRepo({ url: bare, branch: "master", dir });
    expect(second.commit).toBe(git(work, "rev-parse", "HEAD"));
    expect(second.commit).not.toBe(first.commit);
    expect(fs.readFileSync(path.join(dir, "a.txt"), "utf8")).toBe("two\n");
    expect(fs.existsSync(path.join(dir, "junk.txt"))).toBe(false);
  });
});
