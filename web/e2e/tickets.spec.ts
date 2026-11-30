import { expect, test } from "@playwright/test";
import { createTicket, seed, signIn, ticketIds } from "./helpers";

test.describe("tickets: employee", () => {
  test("an employee sees only their own tickets", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/tickets");
    await expect(page.getByRole("heading", { name: "My tickets" })).toBeVisible();
    const table = page.getByRole("table");
    await expect(table.getByText("Laptop screen flickers when docked")).toBeVisible();
    await expect(table.getByText("Please install Excel for me")).toBeVisible();
    await expect(page.getByText("sticky keys")).toHaveCount(0);       // a colleague's ticket
    await expect(page.getByText("GLOBEX-ONLY")).toHaveCount(0);       // another company's ticket
    await expect(page.getByRole("columnheader", { name: "Requested by" })).toHaveCount(0);
  });

  test("search and filters narrow the list, and Clear resets them", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/tickets");
    const rows = page.getByRole("table").locator("tbody tr");
    await expect(rows.filter({ hasText: "Laptop screen flickers" })).toHaveCount(1);
    await expect(rows.filter({ hasText: "Please install Excel" })).toHaveCount(1);
    await page.getByLabel("Search").fill("excel");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await expect(page).toHaveURL(/q=excel/);
    await expect(rows).toHaveCount(1);
    await page.getByRole("link", { name: "Clear" }).click();
    await expect(page).toHaveURL(/\/tickets$/);
    await expect(rows.filter({ hasText: "Laptop screen flickers" })).toHaveCount(1);
    await expect(rows.filter({ hasText: "Please install Excel" })).toHaveCount(1);
    await page.getByLabel("Category").selectOption("hardware");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText("Laptop screen flickers");
    await page.getByLabel("Search").fill("zzzz-nothing");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await expect(page.getByRole("status").filter({ hasText: "No tickets found." })).toBeVisible();
  });

  test("hand-edited filter values are ignored instead of causing an error", async ({ page }) => {
    await signIn(page, "emma@acme.test");
    await page.goto("/tickets?status=bogus&category=%27%3B--&page=-3&q=" + "x".repeat(400));
    await expect(page.getByRole("heading", { name: "My tickets" })).toBeVisible();
  });

  test("long lists are paged with Previous/Next", async ({ page }) => {
    for (let i = 1; i <= 22; i++) await createTicket("acme", "paula@acme.test", `Paging check ticket ${String(i).padStart(2, "0")}`);
    await signIn(page, "paula@acme.test", "/tickets");
    await expect(page.getByRole("status").filter({ hasText: "Showing 1–20 of 22" })).toBeVisible();
    await expect(page.getByRole("table").locator("tbody tr")).toHaveCount(20);
    await expect(page.getByRole("link", { name: "Previous page" })).toHaveCount(0);
    await page.getByRole("link", { name: "Next page" }).click();
    await expect(page.getByRole("status").filter({ hasText: "Showing 21–22 of 22" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Next page" })).toHaveCount(0);
    await page.getByRole("link", { name: "Previous page" }).click();
    await expect(page).toHaveURL(/\/tickets$/);
  });

  test("a ticket's detail shows its request and status but nothing staff-only", async ({ page }) => {
    const [mine] = (await ticketIds("acme", "emma@acme.test")).slice(-1);
    await signIn(page, "emma@acme.test", `/tickets/${mine}`);
    await expect(page.getByRole("heading", { name: new RegExp(`Ticket #${mine}`) })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Request" })).toBeVisible();
    for (const hidden of ["Audit trail", "AI assistance", "Resolve this ticket", "Quality score", "Resolution note"]) {
      await expect(page.getByRole("heading", { name: new RegExp(hidden) })).toHaveCount(0);
    }
  });

  test("other people's tickets are 'not found', not 'forbidden' (no existence leak)", async ({ page }) => {
    const [eli] = await ticketIds("acme", "eli@acme.test");
    const [gus] = await ticketIds("globex", "gus@globex.test");
    await signIn(page, "emma@acme.test");
    for (const id of [eli, gus, 999999]) {
      await page.goto(`/tickets/${id}`);
      await expect(page.getByRole("heading", { name: "Not found" })).toBeVisible();
      await expect(page.getByText("sticky keys")).toHaveCount(0);
      await expect(page.getByText("GLOBEX-ONLY")).toHaveCount(0);
    }
    for (const bad of ["abc", "1.5", "-1", "1%20OR%201"]) {
      await page.goto(`/tickets/${bad}`);
      await expect(page.getByRole("heading", { name: "Not found" })).toBeVisible();
    }
  });

  test("HTML in a ticket is shown as text and never runs", async ({ page }) => {
    const marker = `xsscheck${Math.random().toString(36).replace(/[0-9.]/g, "").slice(0, 8)}`; // letters only: long digit runs can look like card numbers and be redacted
    const evil = `${marker} <img src=x onerror="window.__xss=1"> <script>window.__xss=2</script> "q" & <b>bold</b>`;
    const t = await createTicket("acme", "xena@acme.test", evil);
    let dialogs = 0;
    page.on("dialog", async (d) => { dialogs++; await d.dismiss(); });
    await signIn(page, "xena@acme.test", "/tickets");
    await page.goto(`/tickets?q=${marker}`);
    await expect(page.getByRole("table").getByText(marker, { exact: false })).toBeVisible();
    await page.goto(`/tickets/${t.id}`);
    await expect(page.getByText(evil, { exact: true })).toBeVisible();
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    expect(await page.locator("main img, main script, main b").count()).toBe(0);
    expect(dialogs).toBe(0);
  });
});

test.describe("tickets: admin", () => {
  test("an admin sees the whole company with requesters, but not other companies", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/tickets");
    await expect(page.getByRole("heading", { name: "Tickets", exact: true })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Requested by" })).toBeVisible();
    const table = page.getByRole("table");
    await page.goto("/tickets?q=flickers");                       // Emma's ticket (the list is paged)
    await expect(table.getByText("Emma Employee")).toBeVisible();
    await page.goto("/tickets?q=sticky");                         // Eli's ticket
    await expect(table.getByText("Eli Employee")).toBeVisible();
    await page.goto("/tickets?q=GLOBEX-ONLY");                    // another company: not visible
    await expect(page.getByRole("status")).toHaveText("No tickets found.");
  });

  test("an admin sees the audit trail and can resolve a ticket with a note", async ({ page }) => {
    const t = await createTicket("acme", "ron@acme.test", "Ron's second monitor is dead");
    await signIn(page, "admin@acme.test", `/tickets/${t.id}`);
    await expect(page.getByRole("heading", { name: "Audit trail" })).toBeVisible();
    await expect(page.getByRole("list").filter({ hasText: "Ticket created" })).toBeVisible();
    await page.getByLabel(/Resolution note/).fill("Swapped the monitor cable and tested.");
    await page.getByRole("button", { name: "Mark as resolved" }).click();
    await expect(page.getByRole("status").filter({ hasText: "marked as resolved" })).toBeVisible();
    await expect(page.getByRole("heading", { name: /Ticket #\d+/ })).toContainText("Resolved");
    await expect(page.getByRole("button", { name: "Mark as resolved" })).toHaveCount(0);
    await expect(page.getByText("Swapped the monitor cable and tested.")).toBeVisible();
    await expect(page.getByRole("list").filter({ hasText: "Resolved" }).getByText("ada@acme.test", { exact: false }).or(page.getByText("admin@acme.test").first())).toBeVisible();
  });

  test("resolving twice is reported, not repeated", async ({ page, request }) => {
    const t = await createTicket("acme", "ron@acme.test", "Ron's keyboard layout is wrong");
    await signIn(page, "admin@acme.test", `/tickets/${t.id}`);
    // another admin session resolves it first
    const r = await request.post(`http://127.0.0.1:8100/tickets/${t.id}/resolve`, {
      headers: { "X-API-Key": seed().acme.api_key, "X-User-Email": "admin@acme.test" }, data: {} });
    expect(r.ok()).toBeTruthy();
    await page.getByRole("button", { name: "Mark as resolved" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "can no longer be resolved" })).toBeVisible();
  });
});

test.describe("tickets: IT staff", () => {
  test("staff see the assigned customer's tickets and nothing from others", async ({ page }) => {
    await signIn(page, "agent@it.example", "/tickets?q=flickers");
    await expect(page.getByRole("table").getByText("Emma Employee")).toBeVisible();
    await page.goto("/tickets?q=GLOBEX-ONLY");
    await expect(page.getByRole("status")).toHaveText("No tickets found.");
    const [gus] = await ticketIds("globex", "gus@globex.test");
    await page.goto(`/tickets/${gus}`);
    await expect(page.getByRole("heading", { name: "Not found" })).toBeVisible();
  });

  test("staff can open a ticket (it is audited) and resolve it, attributed to them", async ({ page }) => {
    const t = await createTicket("acme", "rita@acme.test", "Rita's headset has no sound");
    await signIn(page, "agent@it.example", `/tickets/${t.id}`);
    await expect(page.getByRole("heading", { name: "Audit trail" })).toBeVisible();
    await expect(page.getByText("Viewed by IT staff")).toBeVisible();
    await page.getByLabel(/Resolution note/).fill("Replaced the headset.");
    await page.getByRole("button", { name: "Mark as resolved" }).click();
    await expect(page.getByRole("status").filter({ hasText: "marked as resolved" })).toBeVisible();
    await expect(page.getByText("staff:agent@it.example").first()).toBeVisible();
  });
});
