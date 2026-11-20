import { describe, expect, test } from "vitest";
import { githubCommitUrl, githubTreeUrl } from "@/lib/github";

describe("github urls", () => {
  test("ssh, scp and https forms", () => {
    const want = "https://github.com/opensciencegrid/tiger-osg-config/tree/abc/manifests/production";
    expect(githubTreeUrl("ssh://git@github.com/opensciencegrid/tiger-osg-config.git", "abc", "manifests/production")).toBe(want);
    expect(githubTreeUrl("git@github.com:opensciencegrid/tiger-osg-config.git", "abc", "manifests/production")).toBe(want);
    expect(githubTreeUrl("https://github.com/opensciencegrid/tiger-osg-config", "abc", "/manifests/production/")).toBe(want);
    expect(githubCommitUrl("ssh://git@github.com/opensciencegrid/tiger-osg-config.git", "abc")).toBe(
      "https://github.com/opensciencegrid/tiger-osg-config/commit/abc",
    );
  });

  test("non-GitHub hosts and helmrelease pseudo-paths give null", () => {
    expect(githubTreeUrl("ssh://git@gitlab.example/x/y.git", "a", "p")).toBeNull();
    expect(githubCommitUrl("ssh://git@gitlab.example/x/y.git", "a")).toBeNull();
    expect(githubTreeUrl("https://github.com/o/r", "a", "helmrelease:ns/name")).toBeNull();
  });
});
