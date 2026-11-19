import { describe, expect, test } from "vitest";
import { ExecError, run } from "@/worker/exec";

describe("run", () => {
  test("captures stdout", async () => {
    const r = await run("node", ["-e", 'process.stdout.write("hi")']);
    expect(r.stdout).toBe("hi");
  });

  test("non-zero exit rejects with stderr", async () => {
    const p = run("node", ["-e", 'process.stderr.write("bad thing"); process.exit(3)']);
    await expect(p).rejects.toBeInstanceOf(ExecError);
    await expect(p).rejects.toMatchObject({ code: 3, stderr: expect.stringContaining("bad thing") });
  });

  test("timeout rejects", async () => {
    await expect(run("node", ["-e", "setTimeout(()=>{}, 5000)"], { timeoutMs: 100 })).rejects.toBeInstanceOf(ExecError);
  });

  test("missing binary rejects with ExecError", async () => {
    await expect(run("definitely-not-a-binary-xyz", [])).rejects.toBeInstanceOf(ExecError);
  });

  test("passes cwd and env", async () => {
    const r = await run("node", ["-e", "process.stdout.write(process.cwd() + '|' + process.env.FOO)"], {
      cwd: "/",
      env: { ...process.env, FOO: "bar" },
    });
    expect(r.stdout).toBe("/|bar");
  });
});
