import { describe, expect, test } from "vitest";
import { compareVersions, satisfies, versionHasPrefix } from "@/lib/versions";
import { filterEndpoints, parseQuery, type Searchable } from "@/lib/search";

describe("compareVersions", () => {
  test.each([
    ["9.0.85", "9.0.90", -1],
    ["v7.10.2", "7.10.2", 0],
    ["1.25.3-alpine", "1.25.3", 0],
    ["7.10.2-rc.1", "7.10.2", -1],
    ["7.10.2-rc.1", "7.10.2-rc.2", -1],
    ["9.0", "9.0.85", -1],
    ["10.0.1", "9.9", 1],
    ["2.11.1", "2.11.1", 0],
    ["1.2.10", "1.2.9", 1],
    ["V3", "3.0.1", -1],
  ])("compareVersions(%s, %s) has sign %i", (a, b, s) => {
    expect(Math.sign(compareVersions(a, b))).toBe(s);
    expect(Math.sign(compareVersions(b, a))).toBe(-s || 0);
  });
});

describe("versionHasPrefix", () => {
  test("segment-wise prefix", () => {
    expect(versionHasPrefix("9.0.85", "9.0")).toBe(true);
    expect(versionHasPrefix("9.0.85", "9")).toBe(true);
    expect(versionHasPrefix("v9.0.85", "9.0")).toBe(true);
    expect(versionHasPrefix("9.01", "9.0")).toBe(false);
    expect(versionHasPrefix("9.10.1", "9.1")).toBe(false);
  });
});

describe("satisfies", () => {
  test("operators", () => {
    expect(satisfies("9.0.85", "<", "9.0.90")).toBe(true);
    expect(satisfies("9.0.90", "<", "9.0.90")).toBe(false);
    expect(satisfies("9.0.90", "<=", "9.0.90")).toBe(true);
    expect(satisfies("9.0.95", ">", "9.0.90")).toBe(true);
    expect(satisfies("9.0.90", ">=", "9.0.90")).toBe(true);
    expect(satisfies("v9.0.90", "=", "9.0.90")).toBe(true);
    expect(satisfies("9.0.91", "!=", "9.0.90")).toBe(true);
    expect(satisfies("1.25.3", ":", "1.25")).toBe(true);
  });
});

describe("parseQuery", () => {
  test("splits text and component terms", () => {
    expect(parseQuery("tomcat<9.0.90 osdf nginx:1.25")).toEqual({
      text: ["osdf"],
      components: [
        { name: "tomcat", op: "<", version: "9.0.90" },
        { name: "nginx", op: ":", version: "1.25" },
      ],
    });
    expect(parseQuery("foo-bar").text).toEqual(["foo-bar"]);
    expect(parseQuery("  ")).toEqual({ text: [], components: [] });
    expect(parseQuery("Pelican>=7.10").components).toEqual([{ name: "pelican", op: ">=", version: "7.10" }]);
    expect(parseQuery("x!=1").components[0].op).toBe("!=");
  });

  test("URLs, host:port and dotted names are text, not software", () => {
    expect(parseQuery("https://web.example.org")).toEqual({ text: ["https://web.example.org"], components: [] });
    expect(parseQuery("xrootd.example.org:1094")).toEqual({ text: ["xrootd.example.org:1094"], components: [] });
    expect(parseQuery("hub.opensciencegrid.org/x/y:1").text).toEqual(["hub.opensciencegrid.org/x/y:1"]);
    expect(parseQuery("osdf-origin:v7.26.2").components).toEqual([{ name: "osdf-origin", op: ":", version: "v7.26.2" }]);
  });
});

function ep(address: string, comps: [string, string | null][], extra: Partial<Searchable> = {}): Searchable {
  return {
    address,
    cluster: "tiger",
    namespace: "osg",
    primaryImage: "img:1",
    summary: null,
    detail: { hosts: [address] },
    components: comps.map(([name, version]) => ({ name, version })),
    ...extra,
  };
}

describe("filterEndpoints", () => {
  const rows = [
    ep("alpha", [["tomcat", "9.0.85"]]),
    ep("bravo", [["tomcat", null]]),
    ep("charlie", [["tomcat", "9.0.95"]]),
    ep("delta", [["nginx", "1.25.3"]], { cluster: "river", summary: "Static OSDF website" }),
  ];

  test("version match and version-unknown bucket", () => {
    const r = filterEndpoints(rows, parseQuery("tomcat<9.0.90"));
    expect(r.matches.map((x) => x.address)).toEqual(["alpha"]);
    expect(r.versionUnknown.map((x) => x.address)).toEqual(["bravo"]);
  });

  test("bare word matches component names and other text", () => {
    expect(filterEndpoints(rows, parseQuery("nginx")).matches.map((x) => x.address)).toEqual(["delta"]);
    expect(filterEndpoints(rows, parseQuery("RIVER")).matches.map((x) => x.address)).toEqual(["delta"]);
    expect(filterEndpoints(rows, parseQuery("osdf")).matches.map((x) => x.address)).toEqual(["delta"]);
  });

  test("terms are ANDed, and version-unknown requires the other terms to pass", () => {
    expect(filterEndpoints(rows, parseQuery("tomcat:9.0 charlie")).matches.map((x) => x.address)).toEqual(["charlie"]);
    const r = filterEndpoints(rows, parseQuery("tomcat<9.0.90 zzz"));
    expect(r.matches).toEqual([]);
    expect(r.versionUnknown).toEqual([]);
  });

  test("empty query returns everything", () => {
    expect(filterEndpoints(rows, parseQuery("")).matches).toHaveLength(4);
  });

  test("software no scan has identified still gets a verdict, never a silent text search", () => {
    const withImage = [
      ...rows,
      ep("echo", [], { primaryImage: "hub.example.org/pelican_platform/osdf-origin:v7.26.2", scanned: false }),
      ep("foxtrot", [["pelican", "7.26.2"]], { primaryImage: "hub.example.org/pelican_platform/osdf-origin:v7.26.2" }),
    ];
    const r = filterEndpoints(withImage, parseQuery("osdf-origin:v7.26.2"));
    expect(r.matches).toEqual([]);
    expect(r.notChecked.map((x) => x.address)).toEqual(["echo"]);
    expect(r.versionUnknown.map((x) => x.address)).toEqual(["foxtrot"]);
    expect(r.unidentified).toEqual(["osdf-origin"]);
  });

  test("a scanned endpoint whose image mentions the software, but whose scan didn't list it, is 'can't tell'", () => {
    const r = filterEndpoints(
      [ep("mon", [["shoveler", "1.0"]], { primaryImage: "hub.example.org/xrootd-mon-shoveler:1.0" }), ep("other", [["nginx", "1.27"]])],
      parseQuery("xrootd<5.8"),
    );
    expect(r.versionUnknown.map((x) => x.address)).toEqual(["mon"]);
    expect(r.unidentified).toEqual(["xrootd"]);
  });

  test("low-confidence or unverified versions are 'can't tell', even when they satisfy the range", () => {
    const r = filterEndpoints(
      [
        ep("lowconf", [["tomcat", "9.0.10"]], { components: [{ name: "tomcat", version: "9.0.10", confidence: "low" }] }),
        ep("unver", [["tomcat", "9.0.10"]], { components: [{ name: "tomcat", version: "9.0.10", unverified: true }] }),
        ep("sure", [["tomcat", "9.0.10"]]),
      ],
      parseQuery("tomcat<9.0.90"),
    );
    expect(r.matches.map((x) => x.address)).toEqual(["sure"]);
    expect(r.versionUnknown.map((x) => x.address)).toEqual(["lowconf", "unver"]);
  });

  test("unscanned endpoints that mention the software are 'not checked'", () => {
    const r = filterEndpoints(
      [
        ...rows,
        ep("pending-tc", [], { primaryImage: "library/tomcat:9.0-jdk17", scanned: false }),
        ep("pending-other", [], { primaryImage: "library/redis:7", scanned: false }),
      ],
      parseQuery("tomcat<9.0.90"),
    );
    expect(r.matches.map((x) => x.address)).toEqual(["alpha"]);
    expect(r.notChecked.map((x) => x.address)).toEqual(["pending-tc"]);
    expect(r.versionUnknown.map((x) => x.address)).toEqual(["bravo"]);
  });
});
