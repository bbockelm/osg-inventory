import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import tar from "tar-stream";

const MARK = "…[truncated]";
const BINARY_SCAN_BYTES = 8 * 1024 * 1024;
const VERSIONISH = /\d+\.\d+/;

/** Printable runs from a binary that look like they carry a version number. */
function versionStrings(buf: Buffer, cap = 40): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const re = /[\x20-\x7e]{4,200}/g;
  const text = buf.toString("latin1");
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && out.length < cap) {
    const s = m[0].trim();
    if (VERSIONISH.test(s) && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  return out;
}
const LIST_CAP = 200;

type EntryKind = "file" | "dir" | "symlink" | "other";

interface LayerIndex {
  blob: string;
  mediaType: string;
  entries: Map<string, { kind: EntryKind; linkname?: string }>;
  whiteouts: Set<string>;
  opaque: Set<string>;
}

function norm(p: string): string {
  const n = path.posix.normalize("/" + p).replace(/^\/+/, "").replace(/\/+$/, "");
  return n === "." ? "" : n;
}

function parentsOf(p: string): string[] {
  const out: string[] = [];
  let cur = path.posix.dirname(p);
  while (cur !== "." && cur !== "/" && cur !== "") {
    out.push(cur);
    cur = path.posix.dirname(cur);
  }
  out.push("");
  return out;
}

function decompressor(mediaType: string, head: Buffer): NodeJS.ReadWriteStream | null {
  if (mediaType.includes("zstd") || (head[0] === 0x28 && head[1] === 0xb5 && head[2] === 0x2f && head[3] === 0xfd)) {
    const z = zlib as unknown as { createZstdDecompress?: () => NodeJS.ReadWriteStream };
    if (!z.createZstdDecompress) throw new Error("zstd layers need a newer Node.js");
    return z.createZstdDecompress();
  }
  if (mediaType.includes("gzip") || (head[0] === 0x1f && head[1] === 0x8b)) return zlib.createGunzip();
  return null;
}

/** Stream the tar entries of a layer; `onEntry` returns true to stop early. */
async function walkLayer(
  blob: string,
  mediaType: string,
  onEntry: (header: tar.Header, stream: AsyncIterable<unknown>) => Promise<boolean | void>,
): Promise<void> {
  const fd = fs.openSync(blob, "r");
  const head = Buffer.alloc(4);
  fs.readSync(fd, head, 0, 4, 0);
  fs.closeSync(fd);
  const source = fs.createReadStream(blob);
  const dec = decompressor(mediaType, head);
  const extract = tar.extract();
  let stopped = false;
  const done = new Promise<void>((resolve, reject) => {
    extract.on("entry", (header, stream, next) => {
      if (stopped) {
        stream.resume();
        next();
        return;
      }
      onEntry(header, stream)
        .then((stop) => {
          if (stop) {
            stopped = true;
            source.destroy();
            resolve();
          }
          stream.resume();
          next();
        })
        .catch(reject);
    });
    extract.on("finish", () => resolve());
    extract.on("error", (e) => (stopped ? resolve() : reject(e)));
  });
  (dec ? source.pipe(dec) : source).pipe(extract as unknown as NodeJS.WritableStream);
  await done;
}

export class OciImageFs {
  private constructor(private layers: LayerIndex[]) {}

  static async open(dir: string): Promise<OciImageFs> {
    const blobPath = (digest: string) => path.join(dir, "blobs", ...digest.split(":"));
    const index = JSON.parse(fs.readFileSync(path.join(dir, "index.json"), "utf8"));
    let manifest = JSON.parse(fs.readFileSync(blobPath(index.manifests[0].digest), "utf8"));
    // A nested index: take the first (or linux/amd64) manifest.
    while (Array.isArray(manifest.manifests)) {
      const pick =
        manifest.manifests.find(
          (m: { platform?: { os?: string; architecture?: string } }) =>
            m.platform?.os === "linux" && m.platform?.architecture === "amd64",
        ) ?? manifest.manifests[0];
      manifest = JSON.parse(fs.readFileSync(blobPath(pick.digest), "utf8"));
    }
    const layers: LayerIndex[] = [];
    for (const l of manifest.layers ?? []) {
      const idx: LayerIndex = {
        blob: blobPath(l.digest),
        mediaType: String(l.mediaType ?? ""),
        entries: new Map(),
        whiteouts: new Set(),
        opaque: new Set(),
      };
      await walkLayer(idx.blob, idx.mediaType, async (h) => {
        const name = norm(h.name);
        if (name === "") return;
        const base = path.posix.basename(name);
        const parent = path.posix.dirname(name) === "." ? "" : path.posix.dirname(name);
        if (base === ".wh..wh..opq") {
          idx.opaque.add(parent);
        } else if (base.startsWith(".wh.")) {
          idx.whiteouts.add(parent === "" ? base.slice(4) : `${parent}/${base.slice(4)}`);
        } else {
          const kind: EntryKind =
            h.type === "directory" ? "dir" : h.type === "symlink" ? "symlink" : h.type === "file" || h.type === "link" ? "file" : "other";
          idx.entries.set(name, h.linkname ? { kind, linkname: h.linkname } : { kind });
        }
        for (const p of parentsOf(name)) {
          if (p !== "" && !idx.entries.has(p)) idx.entries.set(p, { kind: "dir" });
        }
      });
      layers.push(idx);
    }
    return new OciImageFs(layers);
  }

  /** Index (from the top) of the layer that provides `p`, or -1 when absent or deleted. */
  private locate(p: string): number {
    const ancestors = parentsOf(p).filter((a) => a !== "");
    for (let i = this.layers.length - 1; i >= 0; i--) {
      const l = this.layers[i];
      if (l.entries.has(p)) return i;
      if (l.whiteouts.has(p) || ancestors.some((a) => l.whiteouts.has(a))) return -1;
      if (ancestors.some((a) => l.opaque.has(a)) || l.opaque.has("")) return -1;
    }
    return -1;
  }

  async readFile(p: string, maxBytes = 65536): Promise<string | null> {
    const target = norm(p);
    const i = this.locate(target);
    if (i < 0) return null;
    const layer = this.layers[i];
    const entry = layer.entries.get(target)!;
    if (entry.kind === "dir") return null;
    if (entry.kind === "symlink") return `symlink -> ${entry.linkname ?? "?"}`;
    let result: string | null = null;
    await walkLayer(layer.blob, layer.mediaType, async (h, stream) => {
      if (norm(h.name) !== target) return false;
      const chunks: Buffer[] = [];
      let size = 0;
      let binary: boolean | undefined;
      for await (const chunk of stream) {
        const b = chunk as Buffer;
        chunks.push(b);
        size += b.length;
        if (binary === undefined && size > 0) binary = Buffer.concat(chunks).subarray(0, 8192).includes(0);
        if (size > (binary ? BINARY_SCAN_BYTES : maxBytes)) break;
      }
      const buf = Buffer.concat(chunks);
      if (binary ?? buf.subarray(0, 8192).includes(0)) {
        const strings = versionStrings(buf);
        result =
          `(binary file, ${h.size ?? buf.length} bytes; ` +
          (strings.length ? `version-like strings:)\n${strings.join("\n")}` : "no version-like strings found)");
        const capped = result.length > maxBytes ? result.slice(0, maxBytes) + MARK : result;
        result = capped;
      } else {
        result = buf.length > maxBytes ? buf.subarray(0, maxBytes).toString("utf8") + MARK : buf.toString("utf8");
      }
      return true;
    });
    return result;
  }

  async listDir(p: string): Promise<string[]> {
    const dir = norm(p);
    const found = new Map<string, boolean>(); // name → isDir
    const hidden = new Set<string>();
    const dirAncestors = dir === "" ? [] : [dir, ...parentsOf(dir).filter((a) => a !== "")];
    for (let i = this.layers.length - 1; i >= 0; i--) {
      const l = this.layers[i];
      for (const [name, e] of l.entries) {
        const parent = path.posix.dirname(name) === "." ? "" : path.posix.dirname(name);
        if (parent !== dir) continue;
        const base = path.posix.basename(name);
        if (hidden.has(base) || found.has(base)) continue;
        found.set(base, e.kind === "dir");
      }
      for (const w of l.whiteouts) {
        const parent = path.posix.dirname(w) === "." ? "" : path.posix.dirname(w);
        if (parent === dir) hidden.add(path.posix.basename(w));
      }
      if (l.opaque.has(dir) || dirAncestors.some((a) => l.whiteouts.has(a) || (a !== dir && l.opaque.has(a)))) break;
    }
    const names = [...found.entries()].map(([n, isDir]) => (isDir ? `${n}/` : n)).sort();
    return names.length > LIST_CAP ? [...names.slice(0, LIST_CAP), MARK] : names;
  }
}
