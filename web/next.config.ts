import path from "node:path";
import { fileURLToPath } from "node:url";
import type { NextConfig } from "next";

// The Go server (osg-inventory serve) serves the JSON API, the downloads and this UI. In
// production the UI is a static export (out/) that the server embeds or serves from WEB_DIR; in
// development `next dev` forwards the backend routes to a running server.
const backend = (process.env.OSG_INVENTORY_BACKEND ?? "http://localhost:8080").replace(/\/+$/, "");

const nextConfig: NextConfig = {
  ...(process.env.NODE_ENV === "production" ? { output: "export" as const } : {}),
  turbopack: {
    // web/ is its own project; the TypeScript app at the repository root has a separate lockfile.
    root: path.dirname(fileURLToPath(import.meta.url)),
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  ...(process.env.NODE_ENV === "production"
    ? {}
    : {
        async rewrites() {
          return [
            { source: "/api/:path*", destination: `${backend}/api/:path*` },
            { source: "/export", destination: `${backend}/export` },
          ];
        },
      }),
};

export default nextConfig;
