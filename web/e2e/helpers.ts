import fs from "node:fs";
import path from "node:path";
import { expect, type Page } from "@playwright/test";

const tmp = path.join(import.meta.dirname, ".tmp");
export const API = "http://127.0.0.1:8100";

export function seed(): { acme: { id: number; api_key: string }; globex: { id: number; api_key: string } } {
  return JSON.parse(fs.readFileSync(path.join(tmp, "seed.json"), "utf8"));
}

/** Creates a ticket through the API on behalf of a user (like a bot would). */
export async function createTicket(tenant: "acme" | "globex", email: string, text: string) {
  const r = await fetch(`${API}/tickets`, {
    method: "POST",
    headers: { "X-API-Key": seed()[tenant].api_key, "X-User-Email": email, "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  });
  expect(r.ok).toBeTruthy();
  return (await r.json()) as { id: number; status: string; approval_action_id: number | null };
}

/** Signs in through the real IdP pages as the given test user. */
export async function signIn(page: Page, email: string, returnTo = "/") {
  await page.goto(`/login?returnTo=${encodeURIComponent(returnTo)}`);
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.locator('input[name="login"]').fill(email);
  await page.locator('input[name="password"]').fill("any-password");
  await page.getByRole("button", { name: /sign-?in/i }).click();
  const consent = page.getByRole("button", { name: "Continue" });
  await consent.click({ timeout: 10_000 }).catch(() => undefined); // only shown the first time
  await page.waitForURL((u) => u.origin === "http://localhost:3100");
}

/** Ticket ids of a user (via the API, as the user). */
export async function ticketIds(tenant: "acme" | "globex", email: string): Promise<number[]> {
  const r = await fetch(`${API}/tickets`, { headers: { "X-API-Key": seed()[tenant].api_key, "X-User-Email": email } });
  return ((await r.json()) as { id: number }[]).map((t) => t.id);
}
