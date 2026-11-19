import path from "node:path";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["test/**/*.test.ts"],
    testTimeout: 60_000,
  },
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
});
