import { expect, test } from "@playwright/test";
import { createAdminAction, createTicket, decideViaApi, signIn, ticketStatus } from "./helpers";

const card = (page: import("@playwright/test").Page, ticketId: number) => page.getByRole("listitem").filter({ hasText: `#${ticketId}` });

test("the named approver approves a password reset; the requester then sees it resolved", async ({ page, browser }) => {
  const t = await createTicket("acme", "emma@acme.test", "I forgot my password and cannot log in");
  expect(t.status).toBe("waiting_approval");
  await signIn(page, "boss@acme.test", "/approvals");
  const c = card(page, t.id);
  await expect(c).toContainText("Emma Employee asks for a password reset");
  await expect(c).toContainText("no password is shared");
  await c.getByRole("button", { name: /Approve/ }).click();
  await expect(page.getByRole("status").filter({ hasText: "Approved." })).toBeVisible();
  await expect(card(page, t.id)).toHaveCount(0);                       // no longer waiting
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("resolved");

  const emma = await (await browser.newContext()).newPage();
  await signIn(emma, "emma@acme.test", `/tickets/${t.id}`);
  await expect(emma.getByRole("heading", { name: new RegExp(`Ticket #${t.id}`) })).toContainText("Resolved");
  await expect(emma.getByText("Approved and applied")).toBeVisible();
  await emma.context().close();
});

test("rejecting passes the request to the IT team and changes nothing", async ({ page }) => {
  const t = await createTicket("acme", "emma@acme.test", "Reset my password please, I forgot it");
  await signIn(page, "boss@acme.test", "/approvals");
  await card(page, t.id).getByRole("button", { name: /Reject/ }).click();
  await expect(page.getByRole("status").filter({ hasText: "Rejected." })).toBeVisible();
  expect(await ticketStatus("emma@acme.test", t.id)).toBe("escalated");
});

test("the requester cannot decide their own request: it is not even listed for them", async ({ page }) => {
  const t = await createTicket("acme", "eli@acme.test", "I forgot my password again");
  await signIn(page, "eli@acme.test", "/approvals");
  await expect(page.getByRole("status").filter({ hasText: "No requests are waiting for you." })).toBeVisible();
  await expect(card(page, t.id)).toHaveCount(0);
  expect(await ticketStatus("eli@acme.test", t.id)).toBe("waiting_approval");
});

test("a request someone else already decided is reported, not applied twice", async ({ page }) => {
  const t = await createTicket("acme", "emma@acme.test", "Forgot my password, locked out");
  await signIn(page, "boss@acme.test", "/approvals");
  await expect(card(page, t.id)).toBeVisible();
  expect(await decideViaApi("boss@acme.test", t.approval_action_id!, true)).toBe(200); // e.g. via Slack
  await card(page, t.id).getByRole("button", { name: /Approve/ }).click();
  await expect(page.getByRole("alert").filter({ hasText: "already been decided or has expired" })).toBeVisible();
});

test("group requests name the group; locking someone out needs an extra confirmation", async ({ page }) => {
  const group = await createAdminAction("admin@acme.test", { action_type: "add_to_group", target_email: "emma@acme.test", group_id: "cccccccc-0000-0000-0000-000000000001" });
  const disable = await createAdminAction("admin@acme.test", { action_type: "disable_account", target_email: "eli@acme.test" });
  await signIn(page, "boss@acme.test", "/approvals");
  await expect(card(page, group.ticket_id)).toContainText("Ada Admin asks to add Emma Employee to the group Finance.");
  const risky = card(page, disable.ticket_id);
  await expect(risky).toContainText("disable the account of Eli Employee");
  const box = risky.getByLabel(/locks this person out/);
  await expect(box).not.toBeChecked();
  await risky.getByRole("button", { name: /Approve/ }).click();       // browser validation stops it
  await expect(page).toHaveURL(/\/approvals$/);
  expect(await ticketStatus("admin@acme.test", disable.ticket_id)).toBe("waiting_approval");
  await box.check();
  await risky.getByRole("button", { name: /Approve/ }).click();
  await expect(page.getByRole("status").filter({ hasText: "Approved." })).toBeVisible();
  expect(await ticketStatus("admin@acme.test", disable.ticket_id)).toBe("resolved");
  await card(page, group.ticket_id).getByRole("button", { name: /Reject/ }).click(); // leave no pending items
});

test("admins can request but not approve, and IT staff never see approvals", async ({ page }) => {
  const a = await createAdminAction("admin@acme.test", { action_type: "enable_account", target_email: "eli@acme.test" });
  await signIn(page, "admin@acme.test", "/approvals");
  await expect(page.getByRole("status").filter({ hasText: "No requests are waiting for you." })).toBeVisible();
  expect(a.approver_email).toBe("boss@acme.test");
  await page.context().clearCookies();
  await signIn(page, "agent@it.example", "/approvals");
  await expect(page.getByRole("link", { name: "Approvals" })).toHaveCount(0);        // not in the menu
  await expect(page.locator("main").getByRole("status")).toContainText("IT staff do not approve requests");
});
