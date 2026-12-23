# VaultShare — Secure File Sharing System

A production-style, zero-plaintext-on-disk, role-based encrypted file sharing system built for **Cyber Security Internship — Task 5**.

## Core Features (All Mandatory Requirements Met)

1. **Authenticated Uploads & Downloads** — Argon2id passwords, email verification (Mailpit in dev), single-use password reset, mandatory TOTP 2FA for Admins (QR + recovery codes), `HttpOnly` + `Secure` + `SameSite=Lax` cookie sessions with CSRF double-submit protection, session management, Redis rate limiting, and brute-force lockout.
2. **Streaming Envelope Encryption (Zero Plaintext on Disk)** — Every file gets its own random Tink Streaming AEAD (`AES256_GCM_HKDF_1MB`) Data Encryption Key (DEK), wrapped by a Master Key (KEK) loaded from Docker Secrets (never DB/Git). Associated Data (AAD) binds every DEK, filename, and ciphertext blob to its `file_id` and version. Full pre-send SHA-256 + AEAD integrity verification ensures **0 bytes** are released if a file is tampered with or truncated.
3. **In-Memory Malware Scanning & Content Validation** — Bypasses FastAPI's temp-file spooling completely; raw chunks stream straight through magic-byte validation, SHA-256 hashing, **ClamAV `INSTREAM`** scanning (tested with EICAR), and encryption.
4. **Role-Based Access Control (RBAC)** — Five roles (`Admin`, `Manager`, `User`, `Viewer`, `Auditor`), deny-by-default server checks, per-file ACLs (`view`, `download`, `edit`, `share`), user/team sharing, instant revocation, UUIDv4 anti-IDOR, Admins **cannot** read private file contents by default, and users can never change their own role.
5. **Temporary Download Links** — 32-byte cryptographically random tokens (only SHA-256 hash stored), expiry presets (`10m`, `1h`, `1d`, `7d`, custom up to 30 days), atomic race-safe `max_downloads` (including one-time links), optional password, optional recipient email OTP, QR code, copy button, and token log redaction.
6. **Hardening & Observability** — Caddy HTTPS (`tls internal` locally), strict CSP/HSTS/X-Frame-Options/Referrer-Policy headers, strict CORS, non-root containers, internal DB/Redis networks, SHA-256 hash-chained audit logs with CSV export (CWE-1236 safe), failed-login & mass-download security alerts, optional Browser E2EE mode (Web Crypto API), and encrypted backup/restore scripts.

## Quick Start (One Command After Secret Init)

```bash
# 1. Generate strong random .env values and Tink AES256_GCM master keyset
python scripts/init_secrets.py

# 2. Build and start all services (PostgreSQL, Redis, ClamAV, Mailpit, FastAPI, Caddy + React)
docker compose up --build -d

# 3. Create your first Admin account (NO default password exists)
docker compose exec backend python -m app.cli create-admin --email admin@vaultshare.local --name "VaultShare Admin"
```

Open:
- **App (HTTPS):** `https://localhost` *(accept the one-time local Caddy self-signed certificate warning)*
- **API OpenAPI Docs:** `https://localhost/api/docs`
- **Dev Mail Inbox (Mailpit, loopback only):** `http://127.0.0.1:8025`

## Useful CLI Commands

```bash
# Verify master key, storage dir, and database tables
docker compose exec backend python -m app.cli verify-setup

# Verify the SHA-256 hash chain of audit logs
docker compose exec backend python -m app.cli verify-audit-log

# Rotate the Master Key (KEK) and re-wrap all DEKs, filenames, folders, and TOTP secrets
docker compose exec backend python -m app.cli rotate-master-key --key-file /run/secrets/master_keyset --output /tmp/rotated_keyset.json
```

## Encrypted Backup & Restore

```bash
./scripts/backup.sh ./backups
# Store ./secrets/master_keyset.json SEPARATELY from the backup archive!

./scripts/restore.sh ./backups/vaultshare_YYYYMMDDTHHMMSSZ.tar.gz.enc
```

## Troubleshooting

| Issue | Fix |
|---|---|
| `clamav: starting_or_unavailable` | Wait ~30–60s on first boot while ClamAV loads virus signatures; check `docker compose logs clamav`. |
| Browser warns about certificate | Expected for local `tls internal` Caddy CA. Click Advanced → Proceed (or trust Caddy's root CA). |
| Cannot receive verification emails | Open Mailpit at `http://127.0.0.1:8025`. |
| Need to run tests | See [docs/PROJECT_REPORT.md](docs/PROJECT_REPORT.md) for the exact `pytest`, `Playwright`, `bandit`, and `pip-audit` commands. |
| PowerShell blocks `npm` | Use `npm.cmd` instead of `npm`. |
