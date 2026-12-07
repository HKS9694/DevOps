import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { signIn } from "./helpers";

const uniq = () => `${Date.now().toString(36)}${Math.floor(Math.random() * 1000)}`;

async function addSlack(page: import("@playwright/test").Page, name: string, hook = "https://hooks.slack.com/services/T0/B0/abc") {
  await page.goto("/alerts?add=slack");
  await page.locator("#new-name").fill(name);
  await page.locator("#new-webhook_url").fill(hook);
  await page.getByRole("button", { name: "Add destination" }).click();
}

test.describe("alert destinations (company admin)", () => {
  test("add a Slack channel, send a test, pause and resume, then remove it", async ({ page }) => {
    const name = `#sec-${uniq()}`;
    await signIn(page, "admin@acme.test", "/alerts");
    await expect(page.getByRole("heading", { name: "Alerts", level: 1 })).toBeVisible();
    await addSlack(page, name);
    await expect(page.getByText("Destination added.")).toBeVisible();
    const card = page.locator("li", { has: page.getByRole("heading", { name, level: 3 }) });
    await expect(card.getByText("Slack · Cloud Watchdog · High and above")).toBeVisible();
    await expect(card.locator("span", { hasText: /^Active$/ })).toBeVisible();
    await expect(page.getByText("hooks.slack.com")).toHaveCount(0);                    // the webhook address is a secret: never shown again
    await card.getByRole("button", { name: "Send test" }).click();
    await expect(page.getByText("Test sent.")).toBeVisible();
    await card.getByText("Recent deliveries").click();
    await expect(card.getByText(/Test · Delivered/)).toBeVisible();
    await card.getByRole("button", { name: "Pause" }).click();
    await expect(card.locator("span", { hasText: /^Paused$/ })).toBeVisible();
    await card.getByRole("button", { name: "Resume" }).click();
    await expect(card.locator("span", { hasText: /^Active$/ })).toBeVisible();
    await card.getByRole("button", { name: "Remove" }).click();
    await expect(page.getByText("Destination removed.")).toBeVisible();
    await expect(page.getByRole("heading", { name, level: 3 })).toHaveCount(0);
  });

  test("a failing destination says why in plain words, and a bad address is refused with the reason", async ({ page }) => {
    const name = `#fail-${uniq()}`;
    await signIn(page, "admin@acme.test", "/alerts");
    await addSlack(page, name, "https://hooks.slack.com/services/refuse/B0/abc");
    const card = page.locator("li", { has: page.getByRole("heading", { name, level: 3 }) });
    await card.getByRole("button", { name: "Send test" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "The test did not go through." })).toContainText("refused our login");
    await expect(card.getByText(/Last delivery failed: The tool refused our login/)).toBeVisible();
    await card.getByRole("button", { name: "Remove" }).click();
    await expect(page.getByText("Destination removed.")).toBeVisible();
    await addSlack(page, "bad", "http://hooks.slack.com/services/x");
    const bad = page.getByRole("alert").filter({ hasText: "Those values were not accepted." });
    await expect(bad).toContainText("Enter a valid https address");
  });

  test("choosing a ticketing tool shows only its fields, and a ticket reference comes back", async ({ page }) => {
    const name = `Board ${uniq()}`;
    await signIn(page, "admin@acme.test", "/alerts?add=jira");
    await expect(page.locator("#new-site_url")).toBeVisible();
    await expect(page.locator("#new-webhook_url")).toHaveCount(0);
    await page.locator("#add-kind").selectOption("servicenow");                       // the dropdown changes the fields by itself
    await expect(page.locator("#new-instance_url")).toBeVisible();
    await page.locator("#add-kind").selectOption("jira");
    await expect(page.locator("#new-project_key")).toBeVisible();
    await page.locator("#new-name").fill(name);
    await page.locator("#new-site_url").fill("https://acme.atlassian.net");
    await page.locator("#new-email").fill("bot@acme.test");
    await page.locator("#new-api_token").fill("never-shown-token-value");
    await page.locator("#new-project_key").fill("SEC");
    await page.getByRole("button", { name: "Add destination" }).click();
    const card = page.locator("li", { has: page.getByRole("heading", { name, level: 3 }) });
    await card.getByRole("button", { name: "Send test" }).click();
    await expect(page.getByText(/Reference: E2E-\d+/)).toBeVisible();
    await card.getByText("Change settings").click();
    await expect(card.getByLabel(/API token/)).toHaveValue("");                       // secrets are never filled back in
    await expect(page.getByText("never-shown-token-value")).toHaveCount(0);
    await card.getByRole("button", { name: "Remove" }).click();
    await expect(page.getByText("Destination removed.")).toBeVisible();
  });

  test("an employee cannot use the page, and the page passes the accessibility scan", async ({ page, browser }) => {
    const name = `#axe-${uniq()}`;
    await signIn(page, "admin@acme.test", "/alerts");
    await addSlack(page, name);
    const card = page.locator("li", { has: page.getByRole("heading", { name, level: 3 }) });
    await card.getByText("Change settings").click();
    await card.getByText("Recent deliveries").click();
    for (const url of ["/alerts", "/alerts?add=zoho_desk"]) {
      if (url !== "/alerts") await page.goto(url);
      await card.getByText("Change settings").click().catch(() => {});
      const res = await new AxeBuilder({ page }).analyze();
      expect(res.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? ""))).toEqual([]);
    }
    await page.goto("/alerts");
    await card.getByRole("button", { name: "Remove" }).click();
    await expect(page.getByText("Destination removed.")).toBeVisible();
    const emp = await browser.newPage();
    await signIn(emp, "emma@acme.test", "/alerts");
    await expect(emp.getByText("Alerts are available to company administrators.")).toBeVisible();
    await emp.close();
  });
});
