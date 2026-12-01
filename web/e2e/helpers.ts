import fs from "node:fs";
import path from "node:path";
import { expect, type Page } from "@playwright/test";

const tmp = path.join(import.meta.dirname, ".tmp");
export const API = "http://127.0.0.1:8100";

type T = { id: number; api_key: string };
export function seed(): { acme: T; globex: T; rotato: T } {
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

/** Ticket ids of a user (via the API, as the user). */
export async function ticketIds(tenant: "acme" | "globex", email: string): Promise<number[]> {
  const r = await fetch(`${API}/tickets`, { headers: { "X-API-Key": seed()[tenant].api_key, "X-User-Email": email } });
  return ((await r.json()) as { id: number }[]).map((t) => t.id);
}

const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };

const as = (tenant: "acme" | "globex" | "rotato", email: string) => ({
  "X-API-Key": seed()[tenant].api_key, "X-User-Email": email, "Content-Type": "application/json",
});

/** Scores resolved tickets (the batch job), as an operator would. */
export async function runQaJob() {
  const r = await fetch(`${API}/admin/qa/run`, { method: "POST", headers: ADMIN });
  expect(r.ok).toBeTruthy();
  return (await r.json()) as { scored: number };
}

/** A tenant admin asks for a risky change; returns the new ticket and action ids. */
export async function createAdminAction(adminEmail: string, body: Record<string, string>) {
  const r = await fetch(`${API}/actions`, { method: "POST", headers: as("acme", adminEmail), body: JSON.stringify(body) });
  expect(r.status).toBe(201);
  return (await r.json()) as { ticket_id: number; action_id: number; approver_email: string };
}

export async function decideViaApi(approver: string, actionId: number, approve: boolean) {
  const r = await fetch(`${API}/actions/${actionId}/decision`, { method: "POST", headers: as("acme", approver), body: JSON.stringify({ approve }) });
  return r.status;
}

export async function ticketStatus(email: string, id: number): Promise<string> {
  const r = await fetch(`${API}/tickets/${id}`, { headers: as("acme", email) });
  return ((await r.json()) as { status: string }).status;
}
