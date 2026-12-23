# 5-Minute Live Demo Script — VaultShare

**Goal:** Prove all 5 mandatory internship requirements plus key hardening controls live.

### Minute 0:00–0:45 — Architecture & Zero-Plaintext Health
1. Open `https://localhost` (HTTPS via Caddy) and mention all 6 isolated containers (`docker compose ps`).
2. Show `https://localhost/api/v1/health/deep` → `postgres`, `redis`, `master_key`, `storage`, `clamav` all `ok`.
3. Explain: *No DB or Redis ports are exposed to the host; the backend runs as non-root (`uid=10001`).*

### Minute 0:45–1:45 — Secure Authentication & Mandatory Admin 2FA
1. Register a new account with a weak password (`password1234`) → rejected immediately by Argon2id policy.
2. Register with a strong 12+ char passphrase → open Mailpit (`http://127.0.0.1:8025`), click verify link, sign in.
3. Briefly note that Admin accounts cannot hold a session without TOTP 2FA (QR code + recovery codes).

### Minute 1:45–3:00 — Streaming Encryption & ClamAV EICAR Block
1. Upload a normal file (e.g., `demo_secret.txt`) → show progress bar and success notice (`scan: clean`).
2. Try uploading the **EICAR** test antivirus file → **blocked live (`422`)**, alert created, zero file written to disk!
3. Run a quick command to prove the stored file on disk is unreadable gibberish:
   ```bash
   docker compose exec backend ls -la /data/encrypted
   ```
   *Show the filename is a random UUID `.enc` and plaintext words cannot be found inside it.*

### Minute 3:00–4:00 — RBAC & Anti-IDOR
1. Share the file with a `Viewer` account (`download` only).
2. Show the Viewer can download, **cannot** edit/share/delete/upload.
3. Revoke access → Viewer immediately gets `403`.
4. Point out: *Even an Admin cannot read another user's private file contents by default.*

### Minute 4:00–5:00 — Temporary One-Time Link, QR Code & Audit Chain
1. Click the link icon → create a **1-time download link** (max downloads = `1`, expiry = `10m`) → show **QR code** and copy button.
2. Open the link in an incognito window → download succeeds and shows `Integrity verified (SHA-256: ...)`.
3. Refresh the incognito tab → **Download limit reached (`410 Gone`)**.
4. Open **Audit Logs** (as Auditor/Admin) → click **Verify Hash Chain** → `VALID`! Show CSV export.
