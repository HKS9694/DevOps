import { defineConfig, devices } from "@playwright/test";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const tmp = path.join(import.meta.dirname, "e2e", ".tmp");
const IDP = "http://localhost:4010";
const API = "http://127.0.0.1:8100";
const APP = "http://localhost:3100";

export const E2E = { IDP, API, APP, ADMIN_TOKEN: "e2e-admin-token", tmp };

// Everything the browser tests need is started here: a real OIDC provider, the real backend (with
// a fake identity provider) on a throwaway SQLite database, and the production build of the app.
export default defineConfig({
  testDir: "./e2e",
  testMatch: /.*\.spec\.ts/,
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  timeout: 45_000,
  use: {
    baseURL: APP,
    trace: "off",
    screenshot: "only-on-failure",
    // Sandboxes that ship their own Chromium can point here; CI uses Playwright's own browser.
    launchOptions: process.env.PW_CHROMIUM_PATH ? { executablePath: process.env.PW_CHROMIUM_PATH, args: ["--no-sandbox"] } : {},
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] }, testIgnore: /mobile\.spec\.ts/ },
    { name: "mobile", use: { ...devices["Pixel 7"] }, testMatch: /mobile\.spec\.ts/ },
  ],
  webServer: [
    {
      command: "node e2e/idp.mjs",
      url: `${IDP}/.well-known/openid-configuration`,
      reuseExistingServer: process.env.E2E_REUSE === "1", // fresh servers and database by default
      env: { IDP_PORT: "4010", APP_URL: APP },
    },
    {
      command: `bash -c "mkdir -p '${tmp}' && rm -f '${tmp}/e2e.db' && alembic upgrade head && python -m tests.e2e_server"`,
      cwd: path.join(root, "backend"),
      url: `${API}/openapi.json`,
      reuseExistingServer: process.env.E2E_REUSE === "1", // fresh servers and database by default
      timeout: 60_000,
      env: {
        DATABASE_URL: `sqlite:///${tmp}/e2e.db`,
        ADMIN_TOKEN: E2E.ADMIN_TOKEN,
        BOT_SERVICE_TOKEN: "e2e-bot-token",
        ENCRYPTION_KEY: "ZTJlLWtleS1mb3ItdGVzdHMtb25seS0wMTIzNDU2Nzg=",
        OIDC_ISSUER: IDP,
        OIDC_AUDIENCE: "it-api",
        OWNER_EMAILS: "owner@esyshapes.test",
        OIDC_JWKS_URL: `${IDP}/jwks`,
        PYTHONPATH: ".",
        FREE_SCAN_PEPPER: "e2e-pepper-at-least-16-chars",
        PUBLIC_WEB_URL: APP,
        FREE_SCAN_PER_IP_HOUR: "1000",
        FREE_SCAN_PER_EMAIL_DAY: "50",
        FREE_SCAN_PER_DOMAIN_DAY: "1000",
        WATCHDOG_AWS_ACCOUNT_ID: "999999999999",
        WATCHDOG_MIN_SCAN_HOURS: "0",
        WATCHDOG_TEMPLATE_URL: "https://e2e-templates.s3.amazonaws.com/aws-readonly-role.yaml",
        E2E_MAIL_FILE: `${tmp}/last-mail.txt`,
      },
    },
    {
      command: "npm run build && npm run start -- -p 3100",
      url: `${APP}/login`,
      reuseExistingServer: process.env.E2E_REUSE === "1", // fresh servers and database by default
      timeout: 240_000,
      env: {
        APP_URL: APP,
        AUTH_SECRET: "e2e-auth-secret-at-least-32-characters-long",
        BACKEND_URL: API,
        OIDC_ISSUER: IDP,
        OIDC_CLIENT_ID: "it-web",
        OIDC_CLIENT_SECRET: "e2e-client-secret",
        OIDC_INSECURE_HTTP: "true",
        OWNER_CONSOLE_PATH: "e2eownerconsole0123456789",
      },
    },
  ],
});
