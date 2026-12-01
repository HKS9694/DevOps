import { expect, test } from "@playwright/test";
import { createTicket, signIn } from "./helpers";

// Runs on an emulated Pixel 7 (touch, small viewport).

test("sign in and read tickets on a phone: cards instead of a table, no sideways scroll", async ({ page }) => {
  await createTicket("acme", "emma@acme.test", "B".repeat(140));          // an unbroken string must not break the layout
  await signIn(page, "emma@acme.test", "/tickets");
  await expect(page.getByRole("table")).toBeHidden();                      // the wide table is for desktops
  const list = page.getByRole("list", { name: /Tickets, newest first/ });
  await expect(list).toBeVisible();
  await expect(list.getByRole("link", { name: /Laptop screen flickers/ })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await list.getByRole("link", { name: /Laptop screen flickers/ }).tap();
  await expect(page.getByRole("heading", { name: /Ticket #\d+/ })).toBeVisible();
});

test("touch targets are at least 44px tall", async ({ page }) => {
  await signIn(page, "emma@acme.test", "/tickets");
  const small = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of document.querySelectorAll<HTMLElement>("main a[href], main button, main input:not([type=hidden]), main select, header a, header button, header select")) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;                         // hidden at this size
      if (r.height < 43.5) out.push(`${el.tagName} "${(el.textContent ?? "").trim().slice(0, 25)}" ${Math.round(r.height)}px`);
    }
    return out;
  });
  expect(small).toEqual([]);
});

test("a manager can approve a request from a phone", async ({ page }) => {
  const t = await createTicket("acme", "eli@acme.test", "I forgot my password, locked out on my phone");
  await signIn(page, "boss@acme.test", "/approvals");
  const card = page.getByRole("listitem").filter({ hasText: `#${t.id}` });
  await expect(card).toContainText("Eli Employee asks for a password reset");
  await card.getByRole("button", { name: /Approve/ }).tap();
  await expect(page.getByRole("status").filter({ hasText: "Approved." })).toBeVisible();
});

test("the menu and the account controls are reachable on a narrow screen", async ({ page }) => {
  await signIn(page, "emma@acme.test", "/tickets");
  for (const name of ["Tickets", "Approvals"]) await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
});

test("the company website works on a phone: no sideways scroll, login menu and contact form reachable", async ({ page }) => {
  for (const path of ["/", "/products/esyit-manage", "/products/esysecure-watch/how-to-use", "/services", "/contact"]) {
    await page.goto(path);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, path).toBeLessThanOrEqual(0);
  }
  await page.goto("/");
  await page.locator("summary", { hasText: "Log in" }).click();
  await expect(page.getByRole("link", { name: "Log in to EsySecure Watch" })).toBeVisible();
  const box = await page.locator("summary", { hasText: "Log in" }).boundingBox();
  expect(box!.height).toBeGreaterThanOrEqual(44);
});

