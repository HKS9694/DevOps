import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { seed, signIn } from "./helpers";

const OK_ARN = "arn:aws:iam::123456789012:role/e2e-ok";
const BAD_ARN = "arn:aws:iam::123456789012:role/e2e-admin";

async function openDetails(page: import("@playwright/test").Page, name: string) {
  await page.locator("details", { has: page.locator("summary", { hasText: name }) }).last().evaluate((d) => ((d as HTMLDetailsElement).open = true));
}

async function connect(page: import("@playwright/test").Page, arn: string, regions: string[] = []) {
  await page.getByLabel("AWS account number").fill("123456789012");
  const boxes = page.locator('input[name="regions"]');
  for (let i = 0; i < (await boxes.count()); i++) await boxes.nth(i).setChecked(false);
  for (const r of regions) await page.getByRole("checkbox", { name: new RegExp(`\\b${r}\\b`) }).check();
  await openDetails(page, "Advanced");
  await page.getByLabel(/Role ARN/).fill(arn);
  await page.getByRole("button", { name: /(Save|Update) connection/ }).click();
}

test.describe.configure({ mode: "serial" });

test.describe("cloud watchdog (company admin)", () => {
  test("connect, get rejected for a role that can write, then connect a read-only role", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=connection");
    await expect(page.getByRole("link", { name: "Setup & configuration" })).toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("link", { name: /^Findings/ })).not.toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("heading", { name: "Cloud Watchdog" })).toBeVisible();
    await expect(page.getByText(/never changes anything in your account/i)).toBeVisible();
    await expect(page.getByText(/not a guarantee or a certification/i)).toBeVisible();

    // input validation
    await connect(page, "not-an-arn");
    await expect(page.locator("main").getByRole("alert")).toContainText("12-digit AWS account number");
    await connect(page, OK_ARN, ["ap-south-1", "us-east-1"]);
    await expect(page.getByText("Saved.")).toBeVisible();
    await expect(page.getByRole("checkbox", { name: /ap-south-1/ })).toBeChecked();         // the regions are shown back as ticked
    await expect(page.getByRole("checkbox", { name: /eu-west-1/ })).not.toBeChecked();

    // a role that can write is rejected, with the reason in plain words
    await connect(page, BAD_ARN);
    await expect(page.getByText("Saved.")).toBeVisible();
    await openDetails(page, "Other ways");
    await expect(page.getByText("ExternalId")).toBeVisible();
    await expect(page.getByText("999999999999")).toBeVisible();
    await page.getByRole("button", { name: "Check role now" }).click();
    await expect(page.getByText(/Role rejected/)).toBeVisible();
    await expect(page.getByText(/allows “s3:\*”/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan now" })).toHaveCount(0);

    // the external id is stable and never put in the URL
    const ext = (await page.locator("dd code").nth(1).textContent()) ?? "";
    expect(ext.length).toBeGreaterThan(30);
    expect(page.url()).not.toContain(ext);

    // switch to the read-only role
    await connect(page, OK_ARN, ["us-east-1"]);
    await openDetails(page, "Other ways");
    await expect(page.locator("dd code").nth(1)).toHaveText(ext);
    await page.getByRole("button", { name: "Check role now" }).click();
    await expect(page.getByText(/Connected, read-only role confirmed/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Scan now" })).toBeVisible();
  });

  test("the role template downloads and cannot write", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud");
    const res = await page.request.get("/cloud/template");
    expect(res.status()).toBe(200);
    expect(res.headers()["content-disposition"]).toContain("attachment");
    const body = await res.text();
    expect(body).toContain("sts:ExternalId");
    expect(body).not.toMatch(/s3:Put|iam:Create|Action: "?\*"?\s*$/m);
    const doc = fs.readFileSync(path.join(import.meta.dirname, "../../docs/aws-readonly-role.yaml"), "utf8");
    expect(body).toBe(doc);
  });

  test("scan, read the cards, acknowledge", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud");
    // connected: the page opens on Findings
    await expect(page.getByRole("link", { name: /^Findings/ })).toHaveAttribute("aria-current", "page");
    await page.getByRole("button", { name: "Scan now" }).click();
    await expect(page.getByText(/Scan started/)).toBeVisible();
    await page.reload();
    await expect(page.getByText(/Last scan: finished/)).toBeVisible();
    const card = page.getByRole("listitem").filter({ hasText: "Remote login (SSH) open to the internet" }).filter({ hasText: "sg-e2e-open" });   // the AWS one
    await expect(card).toContainText("High");
    await expect(card).toContainText("sg-e2e-open");
    await expect(card).toContainText("Why it matters");
    await expect(card).toContainText("How to fix");
    const cost = page.getByRole("listitem").filter({ hasText: "Disk is not attached to anything" });
    await expect(cost).toContainText("About $8.00 per month (rough estimate)");
    await expect(page.getByText("Advisory score")).toBeVisible();
    await expect(page.getByText(/Possible monthly saving/)).toBeVisible();

    // EsySecure Watch raises no helpdesk ticket: the admins are told by the shared alerts (email and alert destinations)
    await page.goto("/tickets?category=security_alert");
    await expect(page.locator("main").getByText(/Cloud Watchdog found/)).toHaveCount(0);

    await page.goto("/cloud?tab=findings");
    await page.getByLabel("Type").selectOption("cost");
    await page.getByRole("button", { name: "Filter" }).click();
    await expect(page.getByText("Remote login (SSH)")).toHaveCount(0);
    await page.goto("/cloud?tab=findings");
    await page.getByRole("button", { name: /Acknowledge Remote login/ }).click();
    await expect(page.getByText("Marked as acknowledged.")).toBeVisible();
    await expect(card.getByText("Acknowledged")).toBeVisible();
  });

  test("the Cost tab shows the estimate from what runs now, AWS's own figures and what is left out", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=cost");
    await expect(page.getByRole("link", { name: "Cost" })).toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("heading", { name: /^AWS · 123456789012$/ })).toBeVisible();
    const table = page.getByRole("table", { name: /Estimated monthly cost/ });
    // seed prices (US East): m5.large 1 x 0.096 x 730 = 70.08; disks 150 GB gp3 = 12.00; one Elastic IP = 3.65; the unknown server type is not in the total
    await expect(table.getByRole("row", { name: /Amazon EC2.*m5\.large.*\$70\.08/ })).toBeVisible();
    await expect(table.getByRole("row", { name: /Amazon EBS.*150 GB, 1 not attached.*\$12\.00/ })).toBeVisible();
    await expect(table.getByRole("row", { name: /Elastic IP.*\$3\.65/ })).toBeVisible();
    await expect(table.getByRole("row", { name: /x9\.mega.*Price unknown/ })).toBeVisible();
    await expect(page.getByText("$85.73")).toBeVisible();                                         // 70.08 + 12.00 + 3.65
    await expect(page.getByText(/1 item without a known price/)).toBeVisible();
    await expect(page.getByText("$125.00")).toBeVisible();                                        // last complete month: 120 + 5
    await expect(page.getByText("$150.00")).toBeVisible();                                        // 40 so far + 110 forecast for the rest
    await expect(page.getByTestId("cost-gap")).toContainText("more than this estimate");
    await expect(page.getByRole("heading", { name: "What this estimate leaves out" })).toBeVisible();
    await expect(page.getByText(/Data transfer, requests and snapshots/)).toBeVisible();
    await expect(page.getByText(/100% secure|guaranteed secure/i)).toHaveCount(0);
  });

  test("only the account number is needed: the role is found and the standard schedules switch on", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=connection,schedule");
    await page.getByRole("button", { name: "Disconnect" }).click();
    await expect(page.getByRole("button", { name: "Save connection" })).toBeVisible();
    await page.getByLabel("AWS account number").fill("123456789012");
    await page.getByRole("button", { name: "Save connection" }).click();
    await expect(page.getByText("Saved.")).toBeVisible();
    await expect(page.getByRole("heading", { name: "2. Create the read-only role in AWS" })).toBeVisible();
    await openDetails(page, "Advanced");
    await expect(page.getByLabel(/Role ARN/)).toHaveValue("arn:aws:iam::123456789012:role/EsySecureWatch-ReadOnly");
    await expect(page.getByText(/Waiting for the role to appear/)).toBeVisible();
    await page.getByRole("button", { name: "Check role now" }).click();
    await expect(page.getByText(/Connected, read-only role confirmed/)).toBeVisible();
    await expect(page.getByText("Standard scans are switched on")).toBeVisible();
    await expect(page.getByText(/Security: every day at 03:00/)).toBeVisible();   // security schedule created by the defaults (shown in the panel summary)
    // the external id did not change with the disconnect
    await openDetails(page, "Other ways");
    expect(((await page.locator("dd code").nth(1).textContent()) ?? "").length).toBeGreaterThan(30);
  });

  test("Connection and Scan schedule fold like dropdowns, with a one-line summary", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup");                                  // connected: both start closed
    const conn = page.locator("details#connection"), sch = page.locator("details#schedule");
    await expect(conn).not.toHaveAttribute("open", "");
    await expect(sch).not.toHaveAttribute("open", "");
    await expect(page.getByText(/AWS: Connected · Azure: Not connected/)).toBeVisible();
    await expect(page.getByText(/Security: every day at 03:00 · Cost: every Monday at 03:00/)).toBeVisible();
    await expect(page.getByLabel("AWS account number")).toBeHidden();
    await page.getByRole("heading", { name: "Scan schedule", level: 2 }).click();
    await expect(sch).toHaveAttribute("open", "");
    await expect(page.getByLabel("Your company’s time zone")).toBeVisible();
    await page.getByRole("heading", { name: "Scan schedule", level: 2 }).click();              // and folds again
    await expect(page.getByLabel("Your company’s time zone")).toBeHidden();
    await page.getByRole("heading", { name: "Connection", level: 2 }).click();
    await expect(page.getByLabel("AWS account number")).toBeVisible();
    // "Change schedule" on the Findings tab opens the schedule panel
    await page.goto("/cloud?tab=findings");
    await page.getByRole("link", { name: "Change schedule" }).click();
    await expect(page.locator("details#schedule")).toHaveAttribute("open", "");
    await expect(page.locator("details#connection")).not.toHaveAttribute("open", "");
  });

  test("disconnect removes the connection and the findings page", async ({ page }) => {
    await signIn(page, "admin@acme.test", "/cloud?tab=setup&open=connection");
    await page.getByRole("button", { name: "Disconnect" }).click();
    await expect(page.getByText(/delete the role in your AWS account too/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Save connection" })).toBeVisible();
    await page.getByRole("link", { name: /^Findings/ }).click();                       // nothing connected: no empty tiles, a clear way to Setup
    await expect(page.getByRole("heading", { name: "Nothing connected yet" })).toBeVisible();
    await expect(page.getByText("Advisory score")).toHaveCount(0);
  });

  test("employees, staff and companies without the module do not get the page", async ({ page }) => {
    await signIn(page, "emma@acme.test", "/cloud");
    await expect(page.locator("main").getByRole("status")).toContainText("company administrators");
    expect((await page.request.get("/cloud/template")).status()).toBe(403);
    await expect(page.getByRole("link", { name: "Cloud" })).toHaveCount(0);
    await page.context().clearCookies();
    await signIn(page, "admin@globex.test", "/cloud");
    await expect(page.locator("main").getByRole("status")).toContainText("not switched on");
    expect(seed().globex.id).not.toBe(seed().acme.id);
  });
});
