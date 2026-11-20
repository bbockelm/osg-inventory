import { describe, expect, test } from "vitest";
import { doubtReason } from "@/lib/triage";
import type { Component } from "@/lib/types";

function comp(o: Partial<Component>): Component {
  return { container: "c", name: "xrootd", displayName: "XRootD", version: "5.7.1", role: "server", evidence: "rpm xrootd-server 5.7.1", confidence: "high", unverified: false, ...o };
}

describe("doubtReason", () => {
  test("explains why an endpoint is 'can't tell' or 'not checked'", () => {
    expect(doubtReason({ scanned: false, components: [] }, "xrootd")).toBe("Not scanned yet; its image or name mentions xrootd.");
    expect(doubtReason({ scanned: true, components: [comp({ name: "pelican" })] }, "xrootd")).toBe(
      "The scan didn't list xrootd, but the image or name mentions it.",
    );
    expect(doubtReason({ scanned: true, components: [comp({ version: null, evidence: "xrootd binary present; version string not found" })] }, "xrootd")).toBe(
      "Version unknown: xrootd binary present; version string not found",
    );
    expect(doubtReason({ scanned: true, components: [comp({ confidence: "low", evidence: "guess from tag" })] }, "xrootd")).toBe(
      "Low confidence: guess from tag",
    );
    expect(doubtReason({ scanned: true, components: [comp({ unverified: true })] }, "xrootd")).toBe(
      "Version 5.7.1 isn't backed by the scan evidence: rpm xrootd-server 5.7.1",
    );
    expect(doubtReason({ scanned: true, components: [comp({})] }, "xrootd")).toBeNull();
  });

  test("long evidence is shortened", () => {
    const r = doubtReason({ scanned: true, components: [comp({ version: null, evidence: "x".repeat(400) })] }, "xrootd")!;
    expect(r.length).toBeLessThanOrEqual(200);
    expect(r.endsWith("…")).toBe(true);
  });
});
