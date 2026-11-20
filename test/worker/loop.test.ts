import { describe, expect, test } from "vitest";
import { loop } from "@/worker/main";

describe("loop", () => {
  test("survives errors and keeps going", async () => {
    const ac = new AbortController();
    let calls = 0;
    const errors: unknown[] = [];
    await loop(
      async () => {
        calls++;
        if (calls === 1) throw new Error("first fails");
        if (calls === 3) ac.abort();
      },
      1,
      ac.signal,
      (e) => errors.push(e),
    );
    expect(calls).toBe(3);
    expect(errors).toHaveLength(1);
  });

  test("a numeric return overrides the next delay", async () => {
    const ac = new AbortController();
    let calls = 0;
    const started = Date.now();
    await loop(
      async () => {
        calls++;
        if (calls === 3) ac.abort();
        return 1;
      },
      60_000,
      ac.signal,
    );
    expect(calls).toBe(3);
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  test("abort interrupts a long sleep", async () => {
    const ac = new AbortController();
    const p = loop(async () => undefined, 60_000, ac.signal);
    setTimeout(() => ac.abort(), 20);
    await p;
  });
});
