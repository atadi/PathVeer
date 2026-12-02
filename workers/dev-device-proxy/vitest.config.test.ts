/**
 * D3-B3.345 — Test runner for the secure first-deployment helper.
 *
 * Runs the Vitest suite. Runtime dependencies:
 *  - vitest (dev)
 *  - @daytonaio/sdk (dependency, for Daytona SDK types)
 *  - @types/node (dev)
 *  - typescript (dev)
 *
 * No network, no credentials, no live secrets.
 */
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["scripts/**/*.test.ts"],
  },
});
