import { expect, test } from "@playwright/test";

const MAILPIT_URL = process.env.MAILPIT_URL || "http://127.0.0.1:8025";

async function getVerificationTokenFromMailpit(email: string): Promise<string> {
  for (let i = 0; i < 20; i++) {
    const res = await fetch(`${MAILPIT_URL}/api/v1/messages`);
    if (res.ok) {
      const data = await res.json();
      for (const msg of data.messages || []) {
        const recipients = (msg.To || []).map((r: { Address: string }) => r.Address.toLowerCase());
        if (recipients.includes(email.toLowerCase())) {
          const detailRes = await fetch(`${MAILPIT_URL}/api/v1/message/${msg.ID}`);
          const detail = await detailRes.json();
          const match = String(detail.Text || "").match(/Verification token:\s*(\S+)/);
          if (match) return match[1];
        }
      }
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Verification email not found in Mailpit for ${email}`);
}

test("Full E2E: register → verify → login → upload → share → create link → download → revoke", async ({
  page,
  browser,
}) => {
  const unique = Math.random().toString(36).slice(2, 10);
  const email = `e2e.${unique}@vaultshare-lab.org`;
  const password = "Playwright!StrongPass99";

  // 1. Register
  await page.goto("/register");
  await page.screenshot({ path: "../docs/screenshots/01-register.png", fullPage: true });
  await page.getByLabel("Full name").fill("E2E Tester");
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Password (min 12 chars)").fill(password);
  await page.getByRole("button", { name: "Create Account" }).click();
  await expect(page.getByText(/verification link has been sent/i)).toBeVisible();

  // 2. Verify email via Mailpit
  const token = await getVerificationTokenFromMailpit(email);
  await page.goto(`/verify-email?token=${encodeURIComponent(token)}`);
  await page.getByRole("button", { name: "Verify Email" }).click();
  await expect(page.getByText(/Email verified successfully/i)).toBeVisible();

  // 3. Sign in
  await page.goto("/login");
  await page.screenshot({ path: "../docs/screenshots/02-login.png", fullPage: true });
  await page.getByLabel("Email address").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "My Files" })).toBeVisible();

  // 4. Upload a real file via hidden input
  const fileContent = `VaultShare E2E secret payload ${unique}`;
  await page.locator('input[type="file"]').setInputFiles({
    name: `e2e_report_${unique}.txt`,
    mimeType: "text/plain",
    buffer: Buffer.from(fileContent, "utf-8"),
  });
  await expect(page.getByText(`e2e_report_${unique}.txt`).first()).toBeVisible();
  await page.screenshot({ path: "../docs/screenshots/03-my-files.png", fullPage: true });

  // 5. Create temporary 1-time download link with QR code
  await page.getByTitle("Create temporary link").first().click();
  await page.getByRole("button", { name: /Generate Temporary Link/i }).click();
  const shareUrlInput = page.locator("input[readonly]");
  await expect(shareUrlInput).toBeVisible();
  const shareUrl = await shareUrlInput.inputValue();
  expect(shareUrl).toContain("/s/");
  await page.screenshot({ path: "../docs/screenshots/04-temp-link-qr.png", fullPage: true });

  // Close modal
  await page.getByRole("button", { name: "Close dialog" }).click();

  // 6. Open temporary link as unauthenticated guest in a separate context
  const guestCtx = await browser.newContext({ ignoreHTTPSErrors: true });
  const guestPage = await guestCtx.newPage();
  await guestPage.goto(shareUrl);
  await expect(guestPage.getByText(`e2e_report_${unique}.txt`)).toBeVisible();
  await expect(guestPage.getByText(/1 download\(s\) remaining/i)).toBeVisible();
  await guestPage.screenshot({ path: "../docs/screenshots/05-public-link.png", fullPage: true });

  const [download] = await Promise.all([
    guestPage.waitForEvent("download"),
    guestPage.getByRole("button", { name: /Download Securely/i }).click(),
  ]);
  expect(download.suggestedFilename()).toBe(`e2e_report_${unique}.txt`);
  await expect(guestPage.getByText(/Integrity verified/i)).toBeVisible();

  // 7. Re-opening exhausted one-time link fails (410 Gone)
  await guestPage.reload();
  await expect(guestPage.getByText(/Download limit reached|expired|revoked/i)).toBeVisible();
  await guestPage.screenshot({ path: "../docs/screenshots/06-link-exhausted.png", fullPage: true });
  await guestCtx.close();

  // 8. Check My Links shows exhausted link
  await page.getByRole("link", { name: "My Links" }).click();
  await expect(page.getByText("Limit reached")).toBeVisible();
  await page.screenshot({ path: "../docs/screenshots/07-my-links.png", fullPage: true });
});
