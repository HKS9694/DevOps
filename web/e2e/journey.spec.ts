import { expect, test } from "@playwright/test";
import { createTicket, runQaJob, signIn, ticketStatus } from "./helpers";

test("end to end: a chat request, a manager's approval, the admin's audit trail and the quality report", async ({ browser }) => {
  // 1. An employee asks in chat (here: the bot path, via the API); a manager approval is requested.
  const t = await createTicket("acme", "emma@acme.test", "I forgot my password, journey test");
  expect(t.status).toBe("waiting_approval");

  // 2. The manager approves in the dashboard.
  const mCtx = await browser.newContext();
  const manager = await mCtx.newPage();
  await signIn(manager, "boss@acme.test", "/approvals");
  await manager.getByRole("listitem").filter({ hasText: `#${t.id}` }).getByRole("button", { name: /Approve/ }).click();
  await expect(manager.getByRole("status").filter({ hasText: "Approved." })).toBeVisible();
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("resolved");

  // 3. The employee sees the outcome.
  const eCtx = await browser.newContext();
  const employee = await eCtx.newPage();
  await signIn(employee, "emma@acme.test", `/tickets/${t.id}`);
  await expect(employee.getByRole("heading", { name: new RegExp(`Ticket #${t.id}`) })).toContainText("Resolved");
  await expect(employee.getByRole("heading", { name: "Audit trail" })).toHaveCount(0);   // staff-only

  // 4. The admin sees the whole story, and after scoring, the quality score and the report.
  await runQaJob();
  const aCtx = await browser.newContext();
  const admin = await aCtx.newPage();
  await signIn(admin, "admin@acme.test", `/tickets/${t.id}`);
  const trail = admin.getByRole("list").filter({ hasText: "Ticket created" });
  for (const step of ["Approval requested", "Approved", "Change applied", "Quality score recorded"]) {
    await expect(trail.locator("li").filter({ hasText: step }).first()).toBeVisible();
  }
  await expect(admin.getByRole("heading", { name: /Quality score/ })).toBeVisible();
  await admin.goto("/qa");
  const scored = admin.locator("dt", { hasText: "Tickets scored" }).locator("xpath=following-sibling::dd");
  await expect(scored).not.toHaveText("0");
  await Promise.all([mCtx.close(), eCtx.close(), aCtx.close()]);
});
