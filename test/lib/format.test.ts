import { describe, expect, test } from "vitest";
import { formatAgo, imageParts, shortDigest, splitImage } from "@/lib/format";

const NOW = "2026-11-19T12:00:00.000Z";

describe("formatAgo", () => {
  test("buckets", () => {
    expect(formatAgo("2026-11-19T11:59:30.000Z", NOW)).toBe("just now");
    expect(formatAgo("2026-11-19T11:55:00.000Z", NOW)).toBe("5 min ago");
    expect(formatAgo("2026-11-19T09:00:00.000Z", NOW)).toBe("3 h ago");
    expect(formatAgo("2026-11-17T12:00:00.000Z", NOW)).toBe("2 days ago");
    expect(formatAgo("2026-11-18T11:00:00.000Z", NOW)).toBe("1 day ago");
  });
});

describe("shortDigest", () => {
  test("first 12 hex chars", () => {
    expect(shortDigest("sha256:0123456789abcdef0123")).toBe("0123456789ab");
    expect(shortDigest(undefined)).toBe("");
  });
});

describe("splitImage", () => {
  test("repository and tag", () => {
    expect(splitImage("hub.opensciencegrid.org/pelican_platform/cache:v7.10.2")).toEqual({
      repository: "hub.opensciencegrid.org/pelican_platform/cache",
      tag: "v7.10.2",
    });
    expect(splitImage("localhost:5000/x")).toEqual({ repository: "localhost:5000/x", tag: "latest" });
    expect(splitImage("nginx@sha256:abc")).toEqual({ repository: "nginx", tag: "@sha256:abc" });
    expect(splitImage("nginx:1.27@sha256:abc")).toEqual({ repository: "nginx", tag: "1.27" });
  });
});

describe("imageParts", () => {
  test("splits the registry from the path that tells images apart", () => {
    expect(imageParts("hub.opensciencegrid.org/pelican_platform/cache")).toEqual({ registry: "hub.opensciencegrid.org", path: "pelican_platform/cache" });
    expect(imageParts("localhost:5000/x")).toEqual({ registry: "localhost:5000", path: "x" });
    expect(imageParts("library/nginx")).toEqual({ registry: "", path: "library/nginx" });
    expect(imageParts("nginx")).toEqual({ registry: "", path: "nginx" });
  });
});
