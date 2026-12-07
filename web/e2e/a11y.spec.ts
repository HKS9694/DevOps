import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { createAdminAction, createTicket, runQaJob, signIn, ticketIds } from "./helpers";

/**
 * Automated WCAG 2.0/2.1 A + AA checks (axe-core). These catch roughly a third of real-world
 * accessibility problems (labels, names, roles, contrast, landmarks, ids...). They do not replace
 * a manual review with a screen reader and keyboard; docs/web.md says so.
 */
async function scan(page: Page, label: string) {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"]).analyze();
  const summary = results.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`);
  expect(summary, `${label} has accessibility violations`).toEqual([]);
}

async function headings(page: Page) {
  return page.locator("main h1");
}

test.describe("axe scans: every page and state", () => {
  test("sign-in page, including its error state", async ({ page }) => {
    await page.goto("/login");
    await scan(page, "login");
    await page.goto("/login?error=failed");
    await expect(page.locator("main").getByRole("alert")).toBeVisible();
    await scan(page, "login error");
  });

  test("employee pages", async ({ page }) => {
    const [mine] = (await ticketIds("acme", "emma@acme.test")).slice(-1);
    await signIn(page, "emma@acme.test", "/tickets");
    await scan(page, "tickets list");
    await page.goto("/tickets?q=zzz-nothing");
    await scan(page, "tickets list, empty");
    await page.goto(`/tickets/${mine}`);
    await scan(page, "ticket detail (employee)");
    await page.goto("/tickets/999999");
    await scan(page, "not found");
    await page.goto("/approvals");
    await scan(page, "approvals (not an approver)");
    await page.goto("/qa");
    await scan(page, "no permission");
  });

  test("approver page with a lock-out request and a group request", async ({ page }) => {
    await createAdminAction("admin@acme.test", { action_type: "disable_account", target_email: "paula@acme.test" });
    await createTicket("acme", "emma@acme.test", "Forgot my password, please help");
    await signIn(page, "boss@acme.test", "/approvals");
    await expect(page.getByRole("listitem").first()).toBeVisible();
    await scan(page, "approvals with items");
    // approve the password reset (the lock-out request is deliberately left pending)
    await page.getByRole("listitem").filter({ hasText: "asks for a password reset" }).first().getByRole("button", { name: /Approve/ }).click();
    await expect(page.getByRole("status").filter({ hasText: "Approved." })).toBeVisible();
    await scan(page, "approvals after a decision");
  });

  test("admin pages: tickets with requester column, detail with audit trail, report, settings", async ({ page }) => {
    await runQaJob();
    const [anyId] = await ticketIds("acme", "emma@acme.test");
    await signIn(page, "admin@acme.test", "/tickets");
    await scan(page, "admin tickets");
    await page.goto(`/tickets/${anyId}`);
    await expect(page.getByRole("heading", { name: "Audit trail" })).toBeVisible();
    await scan(page, "admin ticket detail");
    await page.goto("/qa");
    await scan(page, "quality report");
    await page.goto("/settings");
    await scan(page, "settings");
    await page.goto("/settings?notice=reauth");
    await scan(page, "settings after re-authentication");
  });

  test("staff view and the 'account not set up' screen", async ({ page }) => {
    await signIn(page, "agent@it.example", "/tickets");
    await scan(page, "staff tickets (customer switcher)");
    await page.goto("/approvals");
    await scan(page, "staff approvals notice");
    await page.context().clearCookies();
    await signIn(page, "unknown@nowhere.test");
    await scan(page, "account not set up");
  });
});

test.describe("structure, titles, language, keyboard", () => {
  const PAGES: [string, string][] = [
    ["/tickets", "Tickets · EsyIT Manage"], ["/approvals", "Approvals · EsyIT Manage"],
  ];

  test("each page has a distinct title, exactly one h1 and a lang attribute", async ({ page }) => {
    await page.goto("/login");
    await expect(page).toHaveTitle("Log in · EsyShapes");
    expect(await page.locator("html").getAttribute("lang")).toBe("en");
    await expect(await headings(page)).toHaveCount(1);
    await signIn(page, "admin@acme.test", "/tickets");
    for (const [path, title] of [...PAGES, ["/qa", "Quality report · EsyIT Manage"], ["/settings", "Settings · EsyIT Manage"]]) {
      await page.goto(path);
      await expect(page).toHaveTitle(title);
      await expect(await headings(page)).toHaveCount(1);
    }
  });

  test("keyboard: the skip link is the first stop and moves focus to the content", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/tickets");
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to main content" });
    await expect(skip).toBeFocused();
    await expect(skip).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(page.locator("main")).toBeFocused();
  });

  test("keyboard: every interactive control shows a visible focus ring", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/tickets");
    const seen = new Set<string>();
    for (let i = 0; i < 12; i++) {
      await page.keyboard.press("Tab");
      const info = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return null;
        const cs = getComputedStyle(el);
        return { tag: el.tagName, text: (el.textContent ?? "").trim().slice(0, 30), outline: parseFloat(cs.outlineWidth), style: cs.outlineStyle };
      });
      if (!info) continue;
      seen.add(info.text);
      expect(info.style, `${info.tag} "${info.text}" has no focus outline`).not.toBe("none");
      expect(info.outline, `${info.tag} "${info.text}" outline too thin`).toBeGreaterThanOrEqual(2);
    }
    expect(seen.size).toBeGreaterThan(5);
  });

  test("keyboard: the filter form can be used without a mouse", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/tickets");
    await page.getByLabel("Search").focus();
    await page.keyboard.type("excel");
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/q=excel/);
  });

  test("content reflows at 320px wide without horizontal scrolling (WCAG 1.4.10)", async ({ page }) => {
    // user-written text with very long unbroken strings must wrap, not widen the page
    await createTicket("acme", "xena@acme.test", "A".repeat(160));
    await createTicket("acme", "xena@acme.test", `<img src=x onerror="window.__reflow=1"> https://example.com/${"path/".repeat(30)}`);
    await page.setViewportSize({ width: 320, height: 640 });
    await signIn(page, "admin@acme.test", "/tickets");
    const longOne = (await ticketIds("acme", "xena@acme.test")).slice(-2)[0];
    for (const path of ["/tickets", `/tickets/${longOne}`, "/approvals", "/qa", "/settings", "/login"]) {
      await page.goto(path);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      expect(overflow, `${path} scrolls sideways at 320px`).toBeLessThanOrEqual(0);
    }
  });
});

test.describe("axe scans: leaked password pages", () => {
  test("admin security page", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/security");
    await expect(page.getByRole("heading", { name: "Leaked password alerts" })).toBeVisible();
    await scan(page, "security");
  });

  test("public free-scan pages", async ({ page }) => {
    await page.goto("/free-scan");
    await expect(page.getByRole("heading", { name: /Free work-email/ })).toBeVisible();
    await scan(page, "free-scan");
    await page.goto("/free-scan/verify");
    await scan(page, "free-scan verify (no token)");
  });
});

test.describe("axe scans: cloud watchdog", () => {
  test("setup and findings tabs", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=connection,schedule");
    await expect(page.getByRole("heading", { name: "Cloud Watchdog" })).toBeVisible();
    await scan(page, "cloud setup (not connected, panels open)");
    await page.goto("/cloud?tab=findings");
    await expect(page.getByRole("heading", { name: "Nothing connected yet" })).toBeVisible();
    await scan(page, "cloud findings (nothing connected)");
    await page.goto("/cloud?tab=setup&open=connection");
    await page.getByLabel("AWS account number").fill("123456789012");
    await page.locator("details", { has: page.locator("summary", { hasText: "Advanced" }) }).last().evaluate((d) => ((d as HTMLDetailsElement).open = true));
    await page.getByLabel(/Role ARN/).fill("arn:aws:iam::123456789012:role/e2e-ok");
    await page.getByRole("button", { name: "Save connection" }).click();
    await page.getByRole("button", { name: "Check role now" }).click();
    await scan(page, "cloud setup (connected, connection open)");
    await page.goto("/cloud?tab=setup");
    await scan(page, "cloud setup (connected, panels closed)");
    await page.goto("/cloud?tab=setup&open=schedule");
    await scan(page, "cloud setup (schedule open)");
    await page.goto("/cloud?tab=findings");
    await page.getByRole("button", { name: "Scan now" }).click();
    await page.goto("/cloud?tab=cost");
    await expect(page.getByRole("heading", { name: "What this estimate leaves out" })).toBeVisible();
    await scan(page, "cloud cost tab");
    await page.goto("/cloud?tab=findings");
    await page.goto("/cloud?tab=findings");
    await expect(page.getByText("Why it matters").first()).toBeVisible();
    await scan(page, "cloud findings");
  });
});

test.describe("axe scans: readiness", () => {
  test("index and assessment pages", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/compliance");
    await expect(page.getByRole("heading", { name: "Readiness", exact: true })).toBeVisible();
    await scan(page, "readiness index");
    if ((await page.getByRole("link", { name: /Assessment #/ }).count()) === 0) {   // this spec can run before any assessment exists
      await page.locator("#fw-baseline").check();
      await page.getByRole("button", { name: "Save", exact: true }).click();
      await expect(page.getByText("Saved. New assessments")).toBeVisible();
      await page.getByRole("button", { name: "Start a new assessment" }).click();
    } else {
      await page.getByRole("link", { name: /Assessment #/ }).first().click();
    }
    await expect(page.getByRole("heading", { name: /Readiness assessment #/ })).toBeVisible();
    await scan(page, "readiness assessment");
  });
});

test.describe("axe scans: security overview", () => {
  test("overview page", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/overview");
    await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
    await scan(page, "overview");
  });
});
