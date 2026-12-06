#!/usr/bin/env node
// Development only: serve the static export (out/) with canned API responses, to try the UI
// without the Go server.
//
//   node scripts/mock-server.mjs [--port 8080] [--out out] [--fixtures DIR] [--no-data]
//
// Fixtures:
//   DIR/status.json                      GET /api/status
//   DIR/inventory/<query>.json           GET /api/inventory?<query>
//   DIR/inventory/<query>.csv            GET /export?<query>&format=csv
//   DIR/inventory/<query>.export.json    GET /export?<query>&format=json
//   DIR/api/<path>.json                  any other GET /api/<path>, whatever its query (for example
//                                        DIR/api/changes.json, DIR/api/topology/status.json)
// where <query> is encodeURIComponent of the non-empty q, cluster, namespace, type, origin
// parameters in that order (for example q%3Dxrootd%253C5.8), or "_" for no filters. --no-data
// answers every API request with 503, as the server does before the worker's first sync.

import fs from "node:fs";
import http from "node:http";
import path from "node:path";

function flag(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

const port = Number(flag("port", "8080"));
const outDir = path.resolve(flag("out", path.join(import.meta.dirname, "..", "out")));
const fixtures = flag("fixtures", undefined);
const noData = process.argv.includes("--no-data");

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".ico": "image/x-icon",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
};

function send(res, status, type, body, headers = {}) {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers });
  res.end(body);
}

function fixtureKey(url) {
  const keep = new URLSearchParams();
  for (const k of ["q", "cluster", "namespace", "type", "origin"]) {
    const v = url.searchParams.get(k);
    if (v && v.trim() !== "") keep.set(k, v);
  }
  return encodeURIComponent(keep.toString()) || "_";
}

function sendFixture(res, file, type, headers) {
  if (!fixtures || !fs.existsSync(file)) {
    send(res, 404, "application/json", JSON.stringify({ error: `no fixture ${file ? path.basename(file) : ""}` }));
    return;
  }
  send(res, 200, type, fs.readFileSync(file), headers);
}

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/** The export file for a URL path: exact file, then <path>.html, then <path>/index.html. */
function staticFile(urlPath) {
  const rel = path.normalize(decodeURIComponent(urlPath)).replace(/^(\.\.[/\\])+/, "");
  const abs = path.join(outDir, rel);
  if (!abs.startsWith(outDir)) return null;
  if (rel === "/" || rel === "") return path.join(outDir, "index.html");
  for (const cand of [abs, `${abs}.html`, path.join(abs, "index.html")]) if (isFile(cand)) return cand;
  return null;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const p = url.pathname;
  if (p === "/api/inventory" || p === "/api/status" || p === "/export") {
    if (noData) {
      if (p === "/export") send(res, 503, "text/plain; charset=utf-8", "No data yet: the worker has not finished its first sync.\n");
      else send(res, 503, "application/json", JSON.stringify({ error: "No data yet: the worker has not finished its first sync." }));
      return;
    }
    if (p === "/api/status") return sendFixture(res, fixtures && path.join(fixtures, "status.json"), TYPES[".json"]);
    const key = fixtureKey(url);
    if (p === "/api/inventory") return sendFixture(res, fixtures && path.join(fixtures, "inventory", `${key}.json`), TYPES[".json"]);
    const json = url.searchParams.get("format") === "json";
    return sendFixture(
      res,
      fixtures && path.join(fixtures, "inventory", `${key}${json ? ".export.json" : ".csv"}`),
      json ? TYPES[".json"] : "text/csv; charset=utf-8",
      { "content-disposition": `attachment; filename="osg-inventory-mock.${json ? "json" : "csv"}"` },
    );
  }
  if (p.startsWith("/api/")) {
    if (noData) {
      send(res, 503, "application/json", JSON.stringify({ error: "No data yet: the worker has not finished its first sync." }));
      return;
    }
    const rel = path.normalize(p.slice("/api/".length)).replace(/^(\.\.[/\\])+/, "");
    return sendFixture(res, fixtures && path.join(fixtures, "api", `${rel}.json`), TYPES[".json"]);
  }
  const file = staticFile(p);
  if (!file) {
    const nf = path.join(outDir, "404.html");
    return send(res, 404, TYPES[".html"], isFile(nf) ? fs.readFileSync(nf) : "not found\n");
  }
  send(res, 200, TYPES[path.extname(file)] ?? "application/octet-stream", fs.readFileSync(file));
});

server.listen(port, () => {
  console.log(`mock server: http://localhost:${port} (out=${outDir}, fixtures=${fixtures ?? "none"}${noData ? ", no data" : ""})`);
});
