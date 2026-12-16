import { defineConfig, devices } from "@playwright/test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const port = Number(process.env.XERONMX_E2E_PORT ?? 8099);
const baseURL = process.env.XERONMX_E2E_URL ?? `http://127.0.0.1:${port}`;
const binary = process.env.XERONMX_E2E_BINARY ?? join("..", "bin", process.platform === "win32" ? "xeronmx.exe" : "xeronmx");

export default defineConfig({
    testDir: "e2e",
    globalSetup: "./e2e/global-setup.ts",
    fullyParallel: false,
    workers: 1,
    retries: process.env.CI ? 1 : 0,
    reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
    use: {
        baseURL,
        trace: "retain-on-failure",
        locale: "en-GB",
    },
    projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
    webServer: process.env.XERONMX_E2E_URL
        ? undefined
        : {
              command: binary,
              url: `${baseURL}/api/v1/setup`,
              reuseExistingServer: false,
              timeout: 60_000,
              env: {
                  XERONMX_DATA_DIR: mkdtempSync(join(tmpdir(), "xeronmx-e2e-")),
                  XERONMX_HTTP_ADDR: `127.0.0.1:${port}`,
                  XERONMX_SMTP_ADDR: "127.0.0.1:0",
                  XERONMX_SMTP_HOSTNAME: "mx.e2e.test",
                  XERONMX_LOG_FORMAT: "text",
                  XERONMX_LOG_LEVEL: "warn",
              },
          },
});
