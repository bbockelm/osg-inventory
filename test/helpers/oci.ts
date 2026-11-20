import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import tar from "tar-stream";

/** Layer spec: path → file content. A key ending in "/" creates a directory. */
export type LayerSpec = Record<string, string>;

async function tarLayer(files: LayerSpec): Promise<Buffer> {
  const pack = tar.pack();
  const chunks: Buffer[] = [];
  pack.on("data", (c: unknown) => {
    chunks.push(c as Buffer);
  });
  const done = new Promise<void>((r) => pack.on("end", () => r()));
  for (const [p, content] of Object.entries(files)) {
    const name = p.replace(/^\/+/, "");
    if (name.endsWith("/")) pack.entry({ name, type: "directory" });
    else pack.entry({ name }, content);
  }
  pack.finalize();
  await done;
  return Buffer.concat(chunks);
}

function writeBlob(dir: string, data: Buffer): { digest: string; size: number } {
  const hex = crypto.createHash("sha256").update(data).digest("hex");
  fs.mkdirSync(path.join(dir, "blobs", "sha256"), { recursive: true });
  fs.writeFileSync(path.join(dir, "blobs", "sha256", hex), data);
  return { digest: `sha256:${hex}`, size: data.length };
}

export async function makeOciLayout(layers: LayerSpec[], opts: { gzip?: boolean } = {}): Promise<string> {
  const gzip = opts.gzip ?? true;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "oci-"));
  fs.writeFileSync(path.join(dir, "oci-layout"), JSON.stringify({ imageLayoutVersion: "1.0.0" }));
  const layerDescs = [];
  for (const l of layers) {
    const raw = await tarLayer(l);
    const data = gzip ? zlib.gzipSync(raw) : raw;
    const b = writeBlob(dir, data);
    layerDescs.push({
      mediaType: gzip ? "application/vnd.oci.image.layer.v1.tar+gzip" : "application/vnd.oci.image.layer.v1.tar",
      ...b,
    });
  }
  const config = writeBlob(dir, Buffer.from(JSON.stringify({ config: {} })));
  const manifest = Buffer.from(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.manifest.v1+json",
      config: { mediaType: "application/vnd.oci.image.config.v1+json", ...config },
      layers: layerDescs,
    }),
  );
  const m = writeBlob(dir, manifest);
  fs.writeFileSync(
    path.join(dir, "index.json"),
    JSON.stringify({
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.index.v1+json",
      manifests: [{ mediaType: "application/vnd.oci.image.manifest.v1+json", ...m }],
    }),
  );
  return dir;
}
