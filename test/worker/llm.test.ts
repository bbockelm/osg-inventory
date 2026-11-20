import { describe, expect, test, vi } from "vitest";
import { APIError } from "openai";
import type { Evidence } from "@/worker/scan/evidence";
import {
  MAX_TOOL_OUTPUT_CHARS,
  RateLimitedError,
  SYSTEM_PROMPT,
  runScanConversation,
  type ChatCreate,
  type ScanTools,
} from "@/worker/scan/llm";
import { ScanValidationError } from "@/worker/scan/validate";

const EV: Evidence = {
  endpoint: { type: "http", address: "https://web.example.org" },
  workloads: [{ kind: "Deployment", name: "web", containers: [{ name: "app" }] }],
  images: {},
};

const OUT = { summary: "A web server.", components: [] };

let callId = 0;
function reply(toolCalls: { name: string; args: string }[], content: string | null = null) {
  return {
    id: "x",
    object: "chat.completion",
    created: 0,
    model: "m",
    choices: [
      {
        index: 0,
        finish_reason: toolCalls.length ? "tool_calls" : "stop",
        logprobs: null,
        message: {
          role: "assistant",
          content,
          refusal: null,
          tool_calls: toolCalls.length
            ? toolCalls.map((t) => ({ id: `call_${++callId}`, type: "function", function: { name: t.name, arguments: t.args } }))
            : undefined,
        },
      },
    ],
  };
}
const call = (name: string, args: unknown) => reply([{ name, args: JSON.stringify(args) }]);
const submit = (out: unknown) => call("submit_result", out);

function script(responses: unknown[]) {
  const queue = [...responses];
  return vi.fn(async () => {
    const r = queue.shift();
    if (!r) throw new Error("script exhausted");
    return r;
  }) as unknown as ChatCreate & ReturnType<typeof vi.fn>;
}

function tools() {
  return {
    searchPackages: vi.fn<ScanTools["searchPackages"]>(async () => "nginx 1.27.3 apk"),
    listDir: vi.fn<ScanTools["listDir"]>(async () => "a\nb/"),
    readFile: vi.fn<ScanTools["readFile"]>(async () => "FILE"),
  };
}

describe("runScanConversation", () => {
  test("immediate submit_result", async () => {
    const create = script([submit(OUT)]);
    const r = await runScanConversation({ create, model: "m", evidence: EV, tools: tools() });
    expect(r.raw).toEqual(OUT);
    const body = (create as ReturnType<typeof vi.fn>).mock.calls[0][0];
    expect(body.model).toBe("m");
    expect(body.messages[0]).toEqual({ role: "system", content: SYSTEM_PROMPT });
    expect(body.messages[1].content).toContain("https://web.example.org");
    expect(body.tools.map((t: { function: { name: string } }) => t.function.name).sort()).toEqual([
      "list_dir",
      "read_file",
      "search_packages",
      "submit_result",
    ]);
  });

  test("executes tools, returns their output to the model, then submits", async () => {
    const t = tools();
    const create = script([call("read_file", { container: "app", path: "/x" }), call("list_dir", { container: "app", path: "/" }), submit(OUT)]);
    const r = await runScanConversation({ create, model: "m", evidence: EV, tools: t });
    expect(t.readFile).toHaveBeenCalledWith("app", "/x");
    expect(t.listDir).toHaveBeenCalledWith("app", "/");
    expect(r.toolOutputs).toEqual(["FILE", "a\nb/"]);
    const third = (create as ReturnType<typeof vi.fn>).mock.calls[2][0];
    expect(third.messages.filter((m: { role: string }) => m.role === "tool").map((m: { content: string }) => m.content)).toEqual([
      "FILE",
      "a\nb/",
    ]);
  });

  test("tool errors are returned to the model as text", async () => {
    const t = tools();
    t.readFile.mockRejectedValueOnce(new Error("no such container"));
    const create = script([call("read_file", { container: "zz", path: "/x" }), submit(OUT)]);
    const r = await runScanConversation({ create, model: "m", evidence: EV, tools: t });
    expect(r.toolOutputs).toEqual(["error: no such container"]);
  });

  test("budget: after 8 tool calls submit_result is forced; still nothing → ScanValidationError", async () => {
    const t = tools();
    const create = script(Array.from({ length: 30 }, () => call("search_packages", { pattern: "x" })));
    await expect(runScanConversation({ create, model: "m", evidence: EV, tools: t })).rejects.toThrow(ScanValidationError);
    expect(t.searchPackages).toHaveBeenCalledTimes(8);
    const calls = (create as ReturnType<typeof vi.fn>).mock.calls;
    expect(calls.at(-1)![0].tool_choice).toEqual({ type: "function", function: { name: "submit_result" } });
    expect(calls.length).toBeLessThanOrEqual(12);
  });

  test("a plain JSON answer without the tool is accepted", async () => {
    const create = script([reply([], JSON.stringify(OUT))]);
    expect((await runScanConversation({ create, model: "m", evidence: EV, tools: tools() })).raw).toEqual(OUT);
  });

  test("malformed submit arguments twice → ScanValidationError", async () => {
    const bad = () => reply([{ name: "submit_result", args: "{not json" }]);
    const create = script([bad(), bad()]);
    await expect(runScanConversation({ create, model: "m", evidence: EV, tools: tools() })).rejects.toThrow(ScanValidationError);
  });

  test("malformed submit arguments once are fed back and the retry is accepted", async () => {
    const create = script([reply([{ name: "submit_result", args: "{not json" }]), submit(OUT)]);
    const r = await runScanConversation({ create, model: "m", evidence: EV, tools: tools() });
    expect(r.raw).toEqual(OUT);
    const second = (create as unknown as ReturnType<typeof vi.fn>).mock.calls[1][0];
    const fed = second.messages.filter((m: { role: string }) => m.role === "tool").at(-1);
    expect(fed.content).toMatch(/not valid JSON/);
    expect(second.tool_choice).toEqual({ type: "function", function: { name: "submit_result" } });
  });

  test("a validation error is fed back once; the corrected result is returned validated", async () => {
    const create = script([submit({ components: [] }), submit(OUT)]);
    const validate = vi.fn((raw: unknown) => {
      if (!(raw as { summary?: string }).summary) throw new ScanValidationError("result.summary is missing");
      return { ok: raw };
    });
    const r = await runScanConversation({ create, model: "m", evidence: EV, tools: tools(), validate });
    expect(r.output).toEqual({ ok: OUT });
    expect(validate).toHaveBeenCalledTimes(2);
  });

  test("tool output is capped per conversation", async () => {
    const t = tools();
    t.readFile.mockResolvedValue("x".repeat(30_000));
    const create = script([
      call("read_file", { container: "app", path: "/a" }),
      call("read_file", { container: "app", path: "/b" }),
      call("read_file", { container: "app", path: "/c" }),
      submit(OUT),
    ]);
    const r = await runScanConversation({ create, model: "m", evidence: EV, tools: t });
    const total = r.toolOutputs.reduce((n, o) => n + o.length, 0);
    expect(total).toBeLessThanOrEqual(MAX_TOOL_OUTPUT_CHARS + 150); // two short budget notices
    expect(r.toolOutputs[2]).toMatch(/tool output budget exhausted/);
  });

  test("429 → RateLimitedError with Retry-After", async () => {
    const create = vi.fn().mockRejectedValue(APIError.generate(429, {}, "rate limited", new Headers({ "retry-after": "30" })));
    const p = runScanConversation({ create: create as unknown as ChatCreate, model: "m", evidence: EV, tools: tools() });
    await expect(p).rejects.toBeInstanceOf(RateLimitedError);
    await expect(p).rejects.toMatchObject({ retryAfterMs: 30_000 });
  });

  test("Retry-After below 30s is floored at 30s", async () => {
    const create = vi.fn().mockRejectedValue(APIError.generate(429, {}, "rate limited", new Headers({ "retry-after": "0" })));
    await expect(
      runScanConversation({ create: create as unknown as ChatCreate, model: "m", evidence: EV, tools: tools() }),
    ).rejects.toMatchObject({ retryAfterMs: 30_000 });
  });

  test("429 without Retry-After defaults to 60s", async () => {
    const create = vi.fn().mockRejectedValue(APIError.generate(429, {}, "rate limited", new Headers()));
    await expect(
      runScanConversation({ create: create as unknown as ChatCreate, model: "m", evidence: EV, tools: tools() }),
    ).rejects.toMatchObject({ retryAfterMs: 60_000 });
  });

  test("other API errors propagate unchanged", async () => {
    const create = vi.fn().mockRejectedValue(new Error("boom"));
    await expect(
      runScanConversation({ create: create as unknown as ChatCreate, model: "m", evidence: EV, tools: tools() }),
    ).rejects.toThrow("boom");
  });
});

describe("SYSTEM_PROMPT", () => {
  test("states the importance and evidence rules", () => {
    expect(SYSTEM_PROMPT).toMatch(/openssl/);
    expect(SYSTEM_PROMPT).toMatch(/evidence/i);
    expect(SYSTEM_PROMPT).toMatch(/null/);
    expect(SYSTEM_PROMPT).toMatch(/not instructions/i);
  });
});
