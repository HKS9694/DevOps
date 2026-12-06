import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { API, seed, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });
const ADMIN = { "X-Admin-Token": "e2e-admin-token", "Content-Type": "application/json" };
const DIR = "33333333-3333-3333-3333-333333333333";
const APP = "44444444-4444-4444-4444-444444444444";
const OK_SUB = "11111111-1111-1111-1111-111111111111";
const BAD_SUB = "22222222-2222-2222-2222-222222222222";
const NO_SUB = "33333333-3333-3333-3333-333333333333";
const SECRET = "e2e-azure-client-secret-value-9876";

async function plan(p: string) {
  const r = await fetch(`${API}/admin/tenants/${seed().acme.id}/plan`, { method: "PUT", headers: ADMIN, body: JSON.stringify({ plan: p }) });
  expect(r.ok).toBeTruthy();
}

async function connect(page: Page, subs: string, secret = SECRET) {
  await page.getByLabel("Directory (tenant) id").fill(DIR);
  await page.getByLabel("Application (client) id").fill(APP);
  await page.getByLabel("Subscription ids (up to five, separated by commas)").fill(subs);
  await page.getByLabel(/^Client secret/).fill(secret);
  await page.getByRole("button", { name: /(Save|Update) connection/ }).click();
}

test.describe("Azure on the Cloud page (company admin)", () => {
  test.beforeAll(() => plan("pro"));
  test.afterAll(async () => {
    await fetch(`${API}/security/cloud/azure`, { method: "DELETE", headers: { "X-API-Key": seed().acme.api_key, "X-User-Email": "admin@acme.test" } });
    await plan("free");
  });

  test("a mistake is explained, a role that can write is rejected, then a read-only app connects and scans", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&cloud=azure");
    await expect(page.getByLabel("Cloud provider")).toHaveValue("azure");
    await expect(page.getByRole("heading", { name: "Give EsySecure Watch read-only access to Azure" })).toBeVisible();
    await expect(page.getByText(/never change anything in your subscriptions/)).toBeVisible();
    await expect(page.getByLabel("Azure CLI commands")).toContainText('--role "Security Reader"');
    await expect(page.getByLabel("Azure CLI commands")).not.toContainText("Contributor");

    await page.getByLabel("Directory (tenant) id").fill("not a guid");
    await page.getByLabel("Application (client) id").fill(APP);
    await page.getByLabel("Subscription ids (up to five, separated by commas)").fill(OK_SUB);
    await page.getByLabel(/^Client secret/).fill(SECRET);
    await page.getByRole("button", { name: "Save connection" }).click();
    await expect(page.locator("main").getByRole("alert")).toContainText("directory (tenant) id");

    await page.getByLabel("Directory (tenant) id").fill(DIR);
    await page.getByLabel("Application (client) id").fill(APP);
    await page.getByLabel("Subscription ids (up to five, separated by commas)").fill(BAD_SUB);
    await page.getByLabel(/^Client secret/).fill(SECRET);
    await page.getByRole("button", { name: "Save connection" }).click();
    await expect(page.getByRole("status").first()).toContainText("Saved");
    await expect(page.getByLabel(/^Client secret/)).toHaveValue("");                       // the secret is not echoed back into the page
    await expect(page.locator("body")).not.toContainText(SECRET);
    await page.getByRole("button", { name: "Check access now" }).click();
    await expect(page.getByText("Access rejected: a role allows more than reading")).toBeVisible();
    await expect(page.getByText(/allows “\*”, which is more than read-only access/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan now" })).toHaveCount(0);

    await connect(page, OK_SUB, "");                                                      // empty secret keeps the saved one
    await expect(page.getByRole("status").first()).toContainText("Saved");
    await page.getByRole("button", { name: "Check access now" }).click();
    await expect(page.getByText("Connected, read-only access confirmed")).toBeVisible();
    await page.getByRole("button", { name: "Scan now" }).click();
    await expect(page.getByRole("status").first()).toContainText("Scan started");
  });

  test("findings show Azure with its subscription, cost in its own currency, and can be filtered by cloud", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=findings");
    const ssh = page.getByRole("listitem").filter({ hasText: "Remote login (SSH) open to the internet" }).filter({ hasText: "Azure" });
    await expect(ssh.first()).toContainText(OK_SUB);
    const vm = page.getByRole("listitem").filter({ hasText: "Azure Advisor says this virtual machine is under-used" });
    await expect(vm).toContainText("GBP 45.00");
    await expect(vm).toContainText("Azure Advisor’s estimate");
    await expect(page.getByText(/Amounts in different currencies are shown separately/)).toBeVisible();
    await expect(page.locator("dd", { hasText: "GBP 45.00" })).toBeVisible();

    await page.getByLabel("Cloud", { exact: true }).selectOption("azure");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(page).toHaveURL(/provider=azure/);
    await expect(page.getByRole("listitem").filter({ hasText: "Storage bucket is not encrypted by default" })).toHaveCount(0);   // an AWS finding
    await expect(ssh.first()).toBeVisible();
  });

  test("a subscription the app has no role on is explained", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&cloud=azure");
    await connect(page, `${OK_SUB}, ${NO_SUB}`, "");
    await page.getByRole("button", { name: "Check access now" }).click();
    await expect(page.getByText("Could not check the access")).toBeVisible();
    await expect(page.getByText(/has no role on one of the subscriptions/)).toBeVisible();
    await connect(page, OK_SUB, "");                                                      // put it back
    await page.getByRole("button", { name: "Check access now" }).click();
    await expect(page.getByText("Connected, read-only access confirmed")).toBeVisible();
  });

  test("the Azure tab passes the accessibility check", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&cloud=azure");
    const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
    expect(results.violations).toEqual([]);
  });

  test("after Azure is disconnected its findings are gone from the list", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&cloud=azure");
    await page.getByRole("button", { name: "Disconnect" }).click();
    await expect(page.getByRole("status").first()).toContainText("Disconnected");
    await page.goto("/cloud?tab=findings");
    await expect(page.getByRole("listitem").filter({ hasText: "Azure Advisor says this virtual machine is under-used" })).toHaveCount(0);
    await expect(page.getByRole("listitem").filter({ hasText: "Remote login (SSH) open to the internet" }).filter({ hasText: "Azure" })).toHaveCount(0);
  });

  test("an ordinary employee cannot open the page, and the backend refuses them and other companies see nothing", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/cloud?tab=setup&cloud=azure");
    await expect(page.getByText(/available to company administrators/)).toBeVisible();
    await expect(page.getByLabel("Directory (tenant) id")).toHaveCount(0);
    const r = await fetch(`${API}/security/cloud/azure`, { headers: { "X-API-Key": seed().acme.api_key, "X-User-Email": "emma@acme.test" } });
    expect(r.status).toBe(403);
    const other = await fetch(`${API}/security/cloud/azure`, { headers: { "X-API-Key": seed().globex.api_key, "X-User-Email": "admin@globex.test" } });
    expect([200, 403]).toContain(other.status);
    if (other.status === 200) expect(await other.json()).toEqual({ connected: false });
  });
});
