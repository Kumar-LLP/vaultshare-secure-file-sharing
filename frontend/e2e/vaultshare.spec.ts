import { readFile } from "node:fs/promises";
import type { Page } from "@playwright/test";
import { expect, test } from "@playwright/test";

const MAILPIT_URL = process.env.MAILPIT_URL || "http://127.0.0.1:8025";

async function getTokenFromMailpit(email: string, purpose = "Verification"): Promise<string> {
  for (let i = 0; i < 20; i++) {
    const res = await fetch(`${MAILPIT_URL}/api/v1/messages`);
    if (res.ok) {
      const data = await res.json();
      for (const msg of data.messages || []) {
        const recipients = (msg.To || []).map((r: { Address: string }) => r.Address.toLowerCase());
        if (recipients.includes(email.toLowerCase())) {
          const detailRes = await fetch(`${MAILPIT_URL}/api/v1/message/${msg.ID}`);
          const detail = await detailRes.json();
          const match = String(detail.Text || "").split(purpose + " token:")[1]?.match(/^\s*(\S+)/);
          if (match) return match[1];
        }
      }
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Verification email not found in Mailpit for ${email}`);
}

async function registerUser(page: Page) {
  const unique = Math.random().toString(36).slice(2, 10);
  const email = `e2e.${unique}@vaultshare-lab.org`;
  const password = "Playwright!StrongPass99";

  // 1. Register
  await page.goto("/register");
  await page.getByLabel("Full name").fill("E2E Tester");
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Password (min 12 chars)").fill(password);
  await page.getByRole("button", { name: "Create Account" }).click();
  await expect(page.getByText(/verification link has been sent/i)).toBeVisible();

  // 2. Verify email via Mailpit
  const token = await getTokenFromMailpit(email);
  await page.getByRole("link", {name: "Verify email", exact: true}).click();
  await page.getByLabel("Verification link or token").fill(new URL("/verify-email?token=" + token, page.url()).href);
  await page.getByRole("button", { name: "Verify Email" }).click();
  await expect(page.getByText(/Email verified successfully/i)).toBeVisible();

  // 3. Sign in
  await page.goto("/login");
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "My Files" })).toBeVisible();

  return { email, unique };
}

test("Full E2E: register → verify → login → upload → share → create link → download → revoke", async ({
  page,
  browser,
}) => {
  const {email, unique} = await registerUser(page);
  // 4. Upload a real file via hidden input
  const fileContent = `VaultShare E2E secret payload ${unique}`;
  await page.locator('input[type="file"]').setInputFiles({
    name: `e2e_report_${unique}.txt`,
    mimeType: "text/plain",
    buffer: Buffer.from(fileContent, "utf-8"),
  });
  await expect(page.getByText(`e2e_report_${unique}.txt`).first()).toBeVisible();

  // 5. Create temporary 1-time download link with QR code
  await page.getByTitle("Create temporary link").first().click();
  await page.getByRole("button", { name: /Generate Temporary Link/i }).click();
  const shareUrlInput = page.locator("input[readonly]");
  await expect(shareUrlInput).toBeVisible();
  const shareUrl = await shareUrlInput.inputValue();
  expect(shareUrl).toContain("/s/");

  // Close modal
  await page.getByRole("button", { name: "Close dialog" }).click();

  // 6. Open temporary link as unauthenticated guest in a separate context
  const guestCtx = await browser.newContext({ ignoreHTTPSErrors: true });
  const guestPage = await guestCtx.newPage();
  await guestPage.goto(shareUrl);
  await expect(guestPage.getByText(`e2e_report_${unique}.txt`)).toBeVisible();
  await expect(guestPage.getByText(/1 download\(s\) remaining/i)).toBeVisible();

  const [download] = await Promise.all([
    guestPage.waitForEvent("download"),
    guestPage.getByRole("button", { name: /Download Securely/i }).click(),
  ]);
  expect(download.suggestedFilename()).toBe(`e2e_report_${unique}.txt`);
  await expect(guestPage.getByText(/Integrity verified/i)).toBeVisible();

  // 7. Re-opening exhausted one-time link fails (410 Gone)
  await guestPage.reload();
  await expect(guestPage.getByText(/Download limit reached|expired|revoked/i)).toBeVisible();
  await guestCtx.close();

  // 8. Check My Links shows exhausted link
  await page.getByRole("link", { name: "My Links" }).click();
  await expect(page.getByText("Limit reached")).toBeVisible();
  await page.getByRole("button", { name: "Inactive" }).click();
  await page.getByRole("searchbox").fill(unique);
  await page.getByRole("button", {name: "Revoke", exact: true}).click();
  await page.getByRole("button", {name: "Revoke link", exact: true}).click();
  await expect(page.getByText("Revoked", {exact: true})).toBeVisible();

  await page.goto("/forgot-password");
  await page.getByPlaceholder("Account email").fill(email);
  await page.getByRole("button", {name: "Send Reset Link"}).click();
  await page.getByRole("link", {name: "Enter reset link or token"}).click();
  const reset = await getTokenFromMailpit(email, "Reset");
  await page.getByPlaceholder("Reset link or token").fill(reset);
  await page.getByPlaceholder(/New password/).fill("DifferentTest!Pass465");
  await page.getByRole("button", {name: "Reset Password"}).click();
  await expect(page.getByText(/Password has been reset/i)).toBeVisible();
  await page.goto("/files");
  await expect(page).toHaveURL(/login$/);
});

test("login rate limit disables submission only until retry time", async ({page}) => {
  await page.route("**/api/v1/auth/login", route => route.fulfill({
    status: 429, headers: {"Retry-After": "2"}, json: {detail: "Too many login attempts."},
  }));
  await page.goto("/login");
  await page.getByLabel("Email address").fill("limit@vaultshare-lab.org");
  await page.getByLabel("Password").fill("SampleTestPassword99!");
  await page.getByRole("button", {name: "Sign in"}).click();
  await expect(page.getByRole("button", {name: /Retry in/})).toBeDisabled();
  await expect(page.getByRole("button", {name: "Sign in"})).toBeEnabled();
  await page.getByRole("link", {name: /Verify email or request/}).click();
  await page.getByText("Need a new verification email?").click();
  await page.getByLabel("Account email").fill("limit@vaultshare-lab.org");
  await page.getByRole("button", {name: "Resend verification"}).click();
  await expect(page.getByRole("status")).toContainText("a new link has been sent");
});

test("browser encryption round trip, wrong key, folders and trash", async ({page}) => {
  const {unique} = await registerUser(page);
  const name = unique + ".txt";
  const content = Buffer.from("Confidential test file " + unique);
  await page.getByRole("button", {name: "New Folder"}).click();
  await page.getByPlaceholder("Folder name").fill("archive");
  await page.getByRole("button", {name: "Create", exact: true}).click();
  await page.getByText("archive", {exact: true}).click();
  await page.getByLabel(/Browser E2EE Mode/).check();
  await page.locator('input[type="file"]').setInputFiles({name, mimeType: "text/plain", buffer: content});
  const dialog = page.getByRole("dialog");
  const key = (await dialog.getByText("Key:", {exact:true}).locator("..").innerText()).split(":")[1].trim();
  const iv = (await dialog.getByText("IV:", {exact:true}).locator("..").innerText()).split(":")[1].trim();
  await dialog.getByText("I saved this key").click();
  const [encrypted] = await Promise.all([page.waitForEvent("download"), page.getByTitle("Download", {exact:true}).click()]);
  expect(encrypted.suggestedFilename()).toBe(name + ".enc");
  const bytes = await readFile(await encrypted.path());
  expect(bytes.equals(content)).toBe(false);
  await page.getByText("Decrypt .enc file").click();
  await page.getByLabel("Encrypted file").setInputFiles({name: name + ".enc", mimeType: "application/octet-stream", buffer: bytes});
  await page.getByLabel("Initialization vector (IV)").fill(iv);
  await page.getByLabel("Decryption key").fill("A".repeat(43));
  let downloads = 0;
  page.on("download", () => downloads++);
  await page.getByText("Decrypt and save").click();
  await expect(page.getByRole("status")).toContainText("Could not decrypt");
  expect(downloads).toBe(0);
  await page.getByLabel("Decryption key").fill(key);
  const [plain] = await Promise.all([page.waitForEvent("download"), page.getByText("Decrypt and save").click()]);
  expect(plain.suggestedFilename()).toBe(name);
  expect(await readFile(await plain.path())).toEqual(content);

  await page.goto("/files");
  await page.getByText("archive", {exact:true}).click();
  await page.getByTitle("Move to trash").click();
  await expect(page.getByTitle(name)).toHaveCount(0);
  await page.goto("/trash");
  await page.getByTitle("Restore", {exact: true}).click();
  await expect(page.getByTitle(name)).toHaveCount(0);
  await page.goto("/files");
  await page.getByText("archive", {exact:true}).click();
  await expect(page.getByTitle(name)).toBeVisible();
  await page.goto("/settings");
  await expect(page.getByRole("heading", {name:"Account & Security Settings"})).toBeVisible();
});

test("direct sharing across accounts, revocation and logout on a mobile viewport", async ({page, browser, baseURL}) => {
  const recipient = await browser.newPage({baseURL, ignoreHTTPSErrors: true, viewport: {width: 390, height: 844}});
  const {email} = await registerUser(recipient);
  const {unique} = await registerUser(page);
  const name = unique + ".txt";
  const buffer = Buffer.from("Shared test data " + unique);
  await page.locator('input[type="file"]').setInputFiles({name, mimeType: "text/plain", buffer});
  await page.getByTitle("Share with user/team").click();
  const modal = page.getByRole("dialog");
  const option = modal.locator("option").filter({hasText: email});
  await expect(option).toHaveCount(1);
  await modal.getByLabel("Recipient").selectOption((await option.getAttribute("value"))!);
  await modal.getByText("Grant Access").click();
  await expect(modal.getByRole("button", {name:"Revoke"})).toBeVisible();
  await recipient.goto("/shared");
  await expect(recipient.getByTitle(name)).toBeVisible();
  await expect(recipient.getByTitle("Move to trash")).toHaveCount(0);
  const [copy] = await Promise.all([recipient.waitForEvent("download"), recipient.getByTitle("Download", {exact:true}).click()]);
  expect(await readFile(await copy.path())).toEqual(buffer);
  await modal.getByRole("button", {name:"Revoke"}).click();
  await expect(modal.getByText(/Private/)).toBeVisible();
  const list = recipient.waitForResponse(r => r.url().includes("/files?scope=shared"));
  await recipient.reload();
  expect(await (await list).json()).toEqual([]);
  await recipient.goto("/settings");
  await recipient.getByRole("button", {name:"Log out all devices"}).click();
  await expect(recipient).toHaveURL(/login$/);
  await recipient.close();
});
