/**
 * Shared Dependency-Track API client for push.ts and configure.ts.
 *
 * Authentication, in order:
 * - DT_API_KEY in the environment (an API key of a DT team), for unattended runs such as a CronJob;
 * - the admin password saved for this instance. Each instance gets its own file, so working against
 *   a second instance (a port-forward to the cluster) never overwrites the local one's password;
 * - on a fresh instance, admin/admin: DT forces a password change, so a random password is set and saved.
 *   Run configure.ts right after deploying an instance, so you are the one who claims its admin account.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const HERE = path.dirname(new URL(import.meta.url).pathname);
export const LOCAL_DT = "http://localhost:8080";

/** Read `--name value` from the command line. */
export const arg = (name: string, def: string): string => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : def;
};

/** The file that holds this instance's admin password (git-ignored, mode 600). */
export function passwordFileFor(dtUrl: string): string {
  if (dtUrl === LOCAL_DT) return path.join(HERE, ".dt-admin-password");
  const u = new URL(dtUrl);
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  return path.join(HERE, `.dt-admin-password-${u.hostname}-${port}`);
}

export interface Dt {
  url: string;
  /** How this session authenticated, for log lines. */
  auth: string;
  /** Raw call: `p` is the path below /api, e.g. "/v1/policy". */
  call(method: string, p: string, body?: unknown, form?: URLSearchParams): Promise<Response>;
  /** Call and parse JSON; throws with the response text on an error status. */
  json<T>(method: string, p: string, body?: unknown): Promise<T>;
}

export async function connect(dtUrl: string, passwordFile = passwordFileFor(dtUrl)): Promise<Dt> {
  const url = dtUrl.replace(/\/$/, "");
  const headers: Record<string, string> = {};
  const apiKey = process.env.DT_API_KEY;
  if (apiKey) headers["X-Api-Key"] = apiKey;

  const call = async (method: string, p: string, body?: unknown, form?: URLSearchParams): Promise<Response> => {
    const h = { ...headers };
    let payload: BodyInit | undefined;
    if (form) payload = form;
    else if (body !== undefined) {
      h["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    try {
      return await fetch(`${url}/api${p}`, { method, headers: h, body: payload });
    } catch {
      // A keep-alive socket the server closed while we were busy (e.g. syft); one retry opens a fresh one.
      return fetch(`${url}/api${p}`, { method, headers: h, body: payload });
    }
  };
  const json = async <T>(method: string, p: string, body?: unknown): Promise<T> => {
    const r = await call(method, p, body);
    const text = await r.text();
    if (!r.ok) throw new Error(`${method} ${p}: ${r.status} ${text.slice(0, 300)}`);
    return (text ? JSON.parse(text) : null) as T;
  };
  const dt: Dt = { url, auth: "api key", call, json };
  if (apiKey) return dt;

  const attempt = (password: string) =>
    call("POST", "/v1/user/login", undefined, new URLSearchParams({ username: "admin", password }));
  const applyToken = async (r: Response) => {
    headers.Authorization = `Bearer ${(await r.text()).trim()}`;
  };
  const rel = path.relative(process.cwd(), passwordFile);

  const saved = fs.existsSync(passwordFile) ? fs.readFileSync(passwordFile, "utf8").trim() : null;
  if (saved) {
    const r = await attempt(saved);
    if (r.ok) {
      await applyToken(r);
      dt.auth = `admin (password in ${rel})`;
      return dt;
    }
  }
  const r = await attempt("admin");
  if (r.ok) {
    await applyToken(r);
    dt.auth = "admin with the default password: change it";
    return dt;
  }
  const reason = await r.text();
  if (!/FORCE_PASSWORD_CHANGE/i.test(reason)) {
    throw new Error(
      `login to ${url} failed (${r.status} ${reason.slice(0, 120)}). ` +
        `Put this instance's admin password in ${rel}, pass --password-file, or set DT_API_KEY.`,
    );
  }
  // Fresh instance: admin/admin must be changed before it can be used.
  const newPassword = crypto.randomBytes(12).toString("base64url");
  const c = await call(
    "POST",
    "/v1/user/forceChangePassword",
    undefined,
    new URLSearchParams({ username: "admin", password: "admin", newPassword, confirmPassword: newPassword }),
  );
  if (!c.ok) throw new Error(`password change failed: ${c.status} ${await c.text()}`);
  fs.writeFileSync(passwordFile, newPassword + "\n", { mode: 0o600 });
  console.log(`fresh instance: admin password changed and saved to ${rel}`);
  const again = await attempt(newPassword);
  if (!again.ok) throw new Error(`login after password change failed: ${again.status}`);
  await applyToken(again);
  dt.auth = `admin (password in ${rel})`;
  return dt;
}
