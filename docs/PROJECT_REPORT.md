# Project Report — VaultShare Secure File Sharing System (Task 5)

## 1. Executive Summary
VaultShare is a full-stack secure file sharing system built for **Cyber Security Internship — Task 5**. All five mandatory requirements and the extended security hardening controls were implemented, deployed inside isolated Linux Docker containers behind Caddy HTTPS, and verified with live automated tests and security scanners.

| Requirement | Status | Proof |
|---|---|---|
| Python or Node.js secure file-sharing app | Done | FastAPI (Python 3.12) + React 19 / Vite 8 / TypeScript / Tailwind v4 |
| Only authenticated users upload/download | Done | Argon2id + email verify + TOTP 2FA (mandatory for Admin) + `HttpOnly`/`Secure`/`SameSite=Lax` cookie sessions + CSRF double-submit |
| Encrypt files before storing on server | Done | Tink Streaming AEAD (`AES256_GCM_HKDF_1MB`), unique DEK per file, Master Key envelope encryption, zero plaintext on disk (`grep` verified) |
| RBAC to restrict file access | Done | 5 roles (`Admin`, `Manager`, `User`, `Viewer`, `Auditor`), deny-by-default server checks, per-file ACLs, team sharing, anti-IDOR UUIDv4 |
| Temporary download links with expiry | Done | 32-byte random token (SHA-256 hash stored), presets + custom cap, atomic race-safe `max_downloads`, password, email OTP, QR code |

## 2. Live Verification Results

### A. Container Stack (`docker compose ps`)
- `vaultshare-backend-1` — **healthy** (non-root `uid=10001`, `cap_drop: [ALL]`, no host port)
- `vaultshare-caddy-1` — **Up** (HTTPS `:443`, HTTP `:80` → `301` redirect to HTTPS)
- `vaultshare-clamav-1` — **healthy** (TCP `3310` `PING`/`PONG`, isolated, no host port)
- `vaultshare-mailpit-1` — **healthy** (dev SMTP, UI bound strictly to `127.0.0.1:8025`)
- `vaultshare-postgres-1` — **healthy** (PostgreSQL 18, internal `db_net` only)
- `vaultshare-redis-1` — **healthy** (Redis 8, password-protected, internal `db_net` only)

Deep health endpoint (`https://localhost/api/v1/health/deep`):
```json
{"status":"ok","checks":{"postgres":"ok","redis":"ok","master_key":"ok","storage":"ok","clamav":"ok"}}
```

### B. Automated Backend Tests (`pytest`)
Command executed against live PostgreSQL, Redis, ClamAV, Mailpit, and Tink AEAD:
```text
7 passed in 6.19s
- test_auth.py::test_register_weak_and_common_passwords_rejected PASSED
- test_auth.py::test_register_verify_login_csrf_sessions_logout_lifecycle PASSED
- test_auth.py::test_admin_requires_mandatory_2fa_and_cannot_disable PASSED
- test_auth.py::test_forgot_reset_password_and_lockout_and_audit_chain PASSED
- test_security_suite.py::test_rbac_permission_matrix_and_anti_idor PASSED
- test_security_suite.py::test_encryption_streaming_tamper_truncation_and_eicar PASSED
- test_security_suite.py::test_temporary_links_expiry_password_otp_revoke_and_race_condition PASSED
```

Key verified proofs:
- **Zero plaintext on disk:** `grep` across `/data/encrypted` confirmed neither the secret marker nor original filename appears anywhere on disk.
- **Malware scanning:** EICAR test upload blocked live (`422`), zero `.enc` file left behind.
- **Tamper & truncation:** Flipping 1 byte or removing the last 16 bytes caused HTTP `500` with **0 bytes** of file data released.
- **Concurrency safety:** 20 simultaneous requests to a one-time link returned **exactly 1 HTTP `200`** and **19 HTTP `410 Gone`**.
- **Master key rotation:** Tink keyset rotation promoted a new primary key and re-wrapped DEKs & filenames cleanly.
- **Tamper-evident audit chain:** `verify-audit-log` returned `{'valid': True, 'checked': 168}`.

### C. Browser End-to-End Test (`Playwright` over HTTPS)
```text
1 passed (4.2s)
Full E2E: register → verify (Mailpit) → login → upload → create 1-time QR link → guest download (SHA-256 verified) → reload exhausted (410 Gone) → My Links shows "Limit reached"
```

### D. Security & Dependency Scans
| Scanner | Scope | Result |
|---|---|---|
| **Bandit** (`bandit -r app/ -ll`) | 5,381 lines of Python backend | **0 Medium, 0 High** (4 Low, 0 skipped) |
| **pip-audit** (`pip-audit -r requirements.txt`) | Pinned Python runtime dependencies | **No known vulnerabilities found** |
| **npm audit** (`npm audit --audit-level=moderate`) | Frontend packages (incl. Playwright) | **found 0 vulnerabilities** |

## 3. Screenshots

| Step | Screenshot |
|---|---|
| Register Page | ![Register](screenshots/01-register.png) |
| Login Page | ![Login](screenshots/02-login.png) |
| My Files & Storage Chart | ![My Files](screenshots/03-my-files.png) |
| Temporary Link & QR Code | ![Temp Link QR](screenshots/04-temp-link-qr.png) |
| Guest Download Page | ![Public Link](screenshots/05-public-link.png) |
| Exhausted One-Time Link | ![Exhausted Link](screenshots/06-link-exhausted.png) |
| My Links Management | ![My Links](screenshots/07-my-links.png) |

## 4. OpenAPI Documentation
Exported from the live FastAPI server to [`docs/openapi.json`](openapi.json) (42.6 KB). Interactive Swagger UI is available locally at `https://localhost/api/docs`.

## 5. LinkedIn Post Draft
> Just wrapped up Task 5 of my Cybersecurity Internship: **VaultShare** — a full-stack secure file sharing system designed around zero-plaintext-on-disk encryption and defense in depth.
>
> Key security highlights:
> - **Streaming Envelope Encryption:** Google Tink (`AES256_GCM_HKDF_1MB`) with a unique data key per file wrapped by a secret-mounted master key, AAD-bound to each `file_id`, plus full pre-send SHA-256 checks (0 bytes released if tampered or truncated).
> - **Zero Disk Spooling + Antivirus:** Raw upload chunks stream in memory straight through magic-byte validation, ClamAV `INSTREAM` (EICAR-verified), and encryption.
> - **Strict Auth & RBAC:** Argon2id, mandatory TOTP 2FA for Admins, `HttpOnly`/`Secure`/`SameSite=Lax` cookie sessions + CSRF protection, 5 roles with deny-by-default server checks (even Admins can't read private user files by default).
> - **Race-Safe Temporary Links:** 32-byte tokens stored only as SHA-256 hashes, atomic PostgreSQL counters (verified with 20 simultaneous requests on a 1-time link!), optional passwords, email OTP, and QR codes.
> - **Hardening & Verification:** Hash-chained tamper-evident audit logs, Caddy HTTPS, non-root Docker containers, `pytest` (7/7), `Playwright` E2E, `Bandit` (0 medium/high), `pip-audit` (0 vulns), and `npm audit` (0 vulns).
>
> Built with Python/FastAPI, PostgreSQL, Redis, ClamAV, React/TypeScript/Tailwind, Caddy, and Docker Compose. Always happy to connect and talk AppSec!
>
> #CyberSecurity #AppSec #Encryption #FastAPI #Docker #Internship
