import fs from "node:fs";
import path from "node:path";
import { run, toolEnv } from "./exec";

export async function headCommit(dir: string): Promise<string> {
  return (await run("git", ["rev-parse", "HEAD"], { cwd: dir, env: toolEnv({}, process.env, ["GIT_CONFIG_"]) })).stdout.trim();
}

export async function syncRepo(o: {
  url: string;
  branch: string;
  dir: string;
  sshKeyPath?: string;
}): Promise<{ commit: string }> {
  const env = toolEnv({ GIT_TERMINAL_PROMPT: "0" }, process.env, ["GIT_CONFIG_"]);
  if (o.sshKeyPath) {
    env.GIT_SSH_COMMAND = `ssh -i ${o.sshKeyPath} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new`;
  }
  if (!fs.existsSync(path.join(o.dir, ".git"))) {
    fs.mkdirSync(path.dirname(path.resolve(o.dir)), { recursive: true });
    await run("git", ["clone", "--quiet", "--branch", o.branch, "--single-branch", "--", o.url, o.dir], { env });
  } else {
    await run("git", ["fetch", "--quiet", "origin", o.branch], { cwd: o.dir, env });
    await run("git", ["reset", "--quiet", "--hard", `origin/${o.branch}`], { cwd: o.dir, env });
    await run("git", ["clean", "-fdxq"], { cwd: o.dir, env });
  }
  return { commit: await headCommit(o.dir) };
}
