import { describe, expect, test } from "vitest";
import { OciImageFs } from "@/worker/scan/ociFs";
import { makeOciLayout } from "../helpers/oci";

describe("OciImageFs", () => {
  test("upper layer wins, whiteout hides, opaque dir resets, truncation marker", async () => {
    const dir = await makeOciLayout([
      { "/etc/": "", "/etc/a": "one", "/etc/b": "b", "/opt/x/y": "y", "/opt/keep": "k" },
      { "/etc/a": "two", "/etc/.wh.b": "", "/opt/x/.wh..wh..opq": "", "/opt/x/z": "z" },
    ]);
    const fs = await OciImageFs.open(dir);
    expect(await fs.readFile("/etc/a")).toBe("two");
    expect(await fs.readFile("/etc/b")).toBeNull();
    expect(await fs.readFile("/opt/x/y")).toBeNull();
    expect(await fs.readFile("/opt/x/z")).toBe("z");
    expect(await fs.readFile("/nope")).toBeNull();
    expect(await fs.listDir("/opt/x")).toEqual(["z"]);
    expect(await fs.listDir("/opt")).toEqual(["keep", "x/"]);
    expect(await fs.listDir("/etc")).toEqual(["a"]);
    expect(await fs.listDir("/")).toEqual(["etc/", "opt/"]);
    expect(await fs.readFile("/etc/a", 1)).toBe("t…[truncated]");
  });

  test("binary files return a summary with version-like strings instead of raw bytes", async () => {
    const bin = "\u0000\u0001ELF\u0000\u0000garbage\u0000pelican version v7.10.2 build abc\u0000\u0002zz\u0000go1.23.4\u0000";
    const dir = await makeOciLayout([{ "/usr/bin/pelican": bin }]);
    const fs = await OciImageFs.open(dir);
    const out = (await fs.readFile("/usr/bin/pelican"))!;
    expect(out).toMatch(/^\(binary file, \d+ bytes/);
    expect(out).toContain("pelican version v7.10.2 build abc");
    expect(out).toContain("go1.23.4");
    expect(out).not.toContain("\u0000");
  });

  test("uncompressed layers work and listDir caps at 200", async () => {
    const many: Record<string, string> = {};
    for (let i = 0; i < 250; i++) many[`/many/f${String(i).padStart(3, "0")}`] = "x";
    const dir = await makeOciLayout([many], { gzip: false });
    const fs = await OciImageFs.open(dir);
    const ls = await fs.listDir("/many");
    expect(ls).toHaveLength(201);
    expect(ls[200]).toBe("…[truncated]");
    expect(await fs.readFile("many/f001")).toBe("x");
  });
});
