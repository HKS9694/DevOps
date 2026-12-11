import fs from "node:fs";
import path from "node:path";
import { type Page } from "@playwright/test";

const tmp = path.join(import.meta.dirname, ".tmp");
export const API = "http://127.0.0.1:8100";

type T = { id: number; api_key: string };
export function seed(): { acme: T; globex: T; rotato: T } {
  return JSON.parse(fs.readFileSync(path.join(tmp, "seed.json"), "utf8"));
}

/** Signs in through the real IdP pages as the given test user. */
export async function signIn(page: Page, email: string, returnTo = "/") {
  await page.goto(`/login?returnTo=${encodeURIComponent(returnTo)}`);
  await page.getByRole("link", { name: "Sign in" }).click();
  await finishIdpLogin(page, email);
}

/** The IdP's own pages, after the "Sign in" link of one of our login pages was clicked. */
export async function finishIdpLogin(page: Page, email: string) {
  await page.locator('input[name="login"]').fill(email);
  await page.locator('input[name="password"]').fill("any-password");
  await page.getByRole("button", { name: /sign-?in/i }).click();
  const consent = page.getByRole("button", { name: "Continue" });
  await consent.click({ timeout: 10_000 }).catch(() => undefined); // only shown the first time
  await page.waitForURL((u) => u.origin === "http://localhost:3100");
}

