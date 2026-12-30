const { execFileSync, spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { join } = require("node:path");
const chrome = join(process.env.ProgramFiles, "Google/Chrome/Application/chrome.exe");
const url = process.argv.includes("--verify") ? "https://localhost/verify-email" : "https://localhost/login";
const ca = execFileSync("docker", ["compose", "exec", "-T", "caddy", "cat",
  "/data/caddy/pki/authorities/local/root.crt"], {cwd: join(__dirname, "..")});

// Verify the server locally before allowing its specific public key in a dedicated profile.
const socket = require("node:tls").connect({host:"127.0.0.1", port:443, servername:"localhost", ca}, async () => {
  const key = socket.getPeerX509Certificate().publicKey.export({format:"der", type:"spki"});
  socket.end();
  const pin = createHash("sha256").update(key).digest("base64");
  const args = ["--ignore-certificate-errors-spki-list=" + pin, "--no-first-run", "--no-default-browser-check"];
  if (process.argv.includes("--check")) {
    const { chromium } = require("../frontend/node_modules/@playwright/test");
    const browser = await chromium.launch({executablePath: chrome, args});
    try {
      const page = await browser.newPage();
      page.on("pageerror", e => console.error(e.message));
      await page.goto("https://localhost/login");
      console.log(await page.title());
      await page.getByRole("button", {name:"Sign in", exact:true}).waitFor({timeout:10000});
      console.log("Sign in button rendered", await page.locator("input").count(), "inputs");
      await page.getByRole("link", {name:/Verify email or request/}).click();
      await page.getByLabel("Verification link or token").waitFor({timeout:10000});
      const health = await page.evaluate(async () => (await fetch("/api/v1/health/deep")).json());
      console.log("Verification form rendered. Services:", health);
      if (health.status !== "ok") throw new Error("Service health check failed");
      await page.goto("https://localhost/decrypt");
      await page.getByRole("button", {name:"Decrypt and save"}).waitFor({timeout:10000});
      console.log("Local decryption form rendered");
    } finally { await browser.close(); }
    return;
  }
  spawn(chrome, [...args, "--user-data-dir=" + join(process.env.LOCALAPPDATA,"VaultShare","Chrome-"+pin.replace(/\W/g,"").slice(0,16)), "--app="+url],
    {detached:true, stdio:"ignore"}).unref();
});
