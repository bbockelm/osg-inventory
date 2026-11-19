import { execFile } from "node:child_process";

export class ExecError extends Error {
  code: number | null;
  stderr: string;
  constructor(message: string, code: number | null, stderr: string) {
    super(message);
    this.name = "ExecError";
    this.code = code;
    this.stderr = stderr;
  }
}

export interface RunOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  maxBuffer?: number;
}

const TAIL = 2000;

export function run(cmd: string, args: string[], opts: RunOptions = {}): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(
      cmd,
      args,
      {
        cwd: opts.cwd,
        env: opts.env,
        timeout: opts.timeoutMs ?? 10 * 60_000,
        maxBuffer: opts.maxBuffer ?? 256 * 1024 * 1024,
        encoding: "utf8",
      },
      (err, stdout, stderr) => {
        if (err) {
          const e = err as NodeJS.ErrnoException & { code?: number | string; killed?: boolean; signal?: string };
          const code = typeof e.code === "number" ? e.code : null;
          const why = e.killed ? `timed out or killed (${e.signal ?? "?"})` : typeof e.code === "string" ? e.code : `exit ${code}`;
          const tail = String(stderr ?? "").slice(-TAIL);
          reject(new ExecError(`${cmd} ${args.join(" ")}: ${why}${tail ? `: ${tail.trim()}` : ""}`, code, tail));
          return;
        }
        resolve({ stdout: String(stdout), stderr: String(stderr) });
      },
    );
  });
}
