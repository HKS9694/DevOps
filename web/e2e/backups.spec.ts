import { AxeBuilder } from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });
const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };
const card = (page: import("@playwright/test").Page, name: string) => page.getByRole("listitem").filter({ hasText: name });

test.describe("Backup Restore Verifier", () => {
  test.beforeAll(async () => {
    const id = seed().acme.id;
    expect((await fetch(`${API}/admin/tenants/${id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "pro" }) })).ok).toBeTruthy();
    const h = { "X-API-Key": seed().acme.api_key, "X-User-Email": "admin@acme.test", "Content-Type": "application/json" };
    const c = await fetch(`${API}/security/aws`, { method: "PUT", headers: h, body: JSON.stringify({ account_id: "123456789012", role_arn: "arn:aws:iam::123456789012:role/e2e-ok" }) });
    expect(c.ok).toBeTruthy();
  });
  test.afterAll(async () => {
    await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: "free" }) });
  });

  test("check now lists resources, gaps in plain language, and the page is accessible", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/backups");
    await expect(page.getByRole("heading", { name: "Backup Restore Verifier" })).toBeVisible();
    await expect(page.getByText(/not a guarantee that data can be recovered/)).toBeVisible();
    await page.getByRole("button", { name: "Check now" }).click();
    await expect(page.getByRole("status").first()).toContainText("Nothing was changed in your cloud account");
    await expect(card(page, "vol-web")).toContainText("Not backed up");
    await expect(card(page, "orders-db")).toContainText("No gaps found");
    await expect(card(page, "scratch-bucket")).toContainText("Not checked (not critical)");
    await expect(page.getByTestId("summary")).toContainText("rough estimate, not measured");
    await expect(page.getByTestId("summary")).toContainText("50%");
    expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze()).violations).toEqual([]);
  });

  test("a second check right away is refused politely, and the PDF downloads", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/backups");
    await page.getByRole("button", { name: "Check now" }).click();
    await expect(page.getByText("A check ran a moment ago")).toBeVisible();
    const res = await page.request.get("/backups/report");
    expect(res.status()).toBe(200);
    expect(res.headers()["content-type"]).toBe("application/pdf");
    expect((await res.body()).subarray(0, 4).toString()).toBe("%PDF");
  });

  test("marking a resource critical or not recalculates, and freshness is validated", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/backups");
    await card(page, "scratch-bucket").getByLabel("Treat as critical?").selectOption("yes");
    await card(page, "scratch-bucket").getByRole("button", { name: /Save for/ }).click();
    await expect(page.getByRole("status").first()).toContainText("recalculated");
    await expect(card(page, "scratch-bucket")).toContainText("Not backed up");
    await card(page, "scratch-bucket").getByLabel("Treat as critical?").selectOption("");
    await card(page, "scratch-bucket").getByRole("button", { name: /Save for/ }).click();
    await page.getByLabel(/must be younger than/).fill("500");
    await page.getByRole("button", { name: "Save", exact: true }).first().click();                       // the browser refuses before anything is sent
    expect(await page.getByLabel(/must be younger than/).evaluate((el: HTMLInputElement) => el.validity.rangeOverflow)).toBe(true);
  });

  test("the sandbox is opt-in: wrong account refused, role checked, a test restore needs a second administrator", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/backups");
    await expect(page.getByTestId("sandbox-state")).toContainText("Test restores are not available");
    await expect(page.getByRole("button", { name: /Request a test restore/ })).toHaveCount(0);
    const fill = async (account: string, arn: string) => {
      await page.getByLabel("Sandbox account id").fill(account);
      await page.getByLabel("Sandbox role ARN").fill(arn);
      await page.getByLabel("Region").fill("ap-south-1");
      await page.getByRole("button", { name: "Save sandbox" }).click();
    };
    await fill("123456789012", "arn:aws:iam::123456789012:role/prod-copy");
    await expect(page.getByText("The sandbox must be a different AWS account from the one being checked.")).toBeVisible();
    await fill("999988887777", "arn:aws:iam::999988887777:role/e2e-sandbox");
    await expect(page.getByRole("status").first()).toContainText("Sandbox saved");
    await expect(page.getByTestId("sandbox-state")).toContainText("not usable yet");
    await page.getByRole("button", { name: "Check the sandbox role" }).click();
    await expect(page.getByTestId("sandbox-state")).toContainText("Sandbox connected: account 999988887777");
    await expect(page.getByText(/only after another administrator approves each run/)).toBeVisible();
    await page.getByRole("button", { name: "Check now" }).click().catch(() => {});
    await page.goto("/backups");
    await page.getByRole("button", { name: /Request a test restore of orders-db/ }).click();
    await expect(page.getByText(/A second administrator is needed to approve a test restore/)).toBeVisible();
    expect((await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze()).violations).toEqual([]);
    await page.getByRole("button", { name: "Disconnect the sandbox" }).click();
    await expect(page.getByText("Test restores are off.")).toBeVisible();
    await expect(page.getByTestId("sandbox-state")).toContainText("Test restores are not available");
  });

  test("an employee cannot open it", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/backups");
    await expect(page.getByText(/available to company administrators/)).toBeVisible();
    expect((await page.request.get("/backups/report")).status()).toBe(403);
  });
});
