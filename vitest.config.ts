import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    // Better Auth password hashing is CPU-heavy; keep slow/loaded CI machines from flaking.
    testTimeout: 30_000,
    include: ["test/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: ["src/types.ts"],
    },
  },
});
