import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  retries: 0,
  use: {
    channel: process.env.CHROME_CHANNEL,
    baseURL: process.env.E2E_BASE_URL || "https://localhost",
    ignoreHTTPSErrors: true, // Local Caddy tls internal CA
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  reporter: [["list"]],
});
