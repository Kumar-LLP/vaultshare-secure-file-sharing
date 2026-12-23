<div align="center">

# VaultShare

### Zero-Plaintext-on-Disk, RBAC-Enforced, Encrypted File Sharing System

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Google Tink](https://img.shields.io/badge/Crypto-Tink%20AES--256--GCM-4285F4?logo=google&logoColor=white)](https://developers.google.com/tink)
[![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-7.1-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![PostgreSQL 18](https://img.shields.io/badge/PostgreSQL-18-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Redis 8](https://img.shields.io/badge/Redis-8-DC382D?logo=redis&logoColor=white)](https://redis.io/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![Bandit](https://img.shields.io/badge/Bandit-0%20Med%2FHigh-success)](docs/PROJECT_REPORT.md)
[![Vulnerabilities](https://img.shields.io/badge/pip--audit%20%7C%20npm%20audit-0%20vulns-brightgreen)](docs/PROJECT_REPORT.md)

**Built for Cyber Security Internship — Task 5**  
*Security-first engineering with simple, readable design: streaming envelope encryption, in-memory ClamAV malware scanning, strict 5-role RBAC, race-safe temporary download links, tamper-evident audit logs, and full HTTPS via Caddy.*

[Quick Start](#-quick-start) · [Architecture](#-architecture) · [Security Controls](#-security-highlights) · [Screenshots](#-screenshots) · [Test Results](#-verified-test--security-scan-results) · [Docs](#-documentation)

</div>

---

## Why VaultShare?

Most demo file-sharing apps save uploaded files directly to disk, trust file extensions, keep tokens in `localStorage`, and let admins read everyone's private files. **VaultShare is engineered like a real security product**:

- **Zero plaintext ever touches disk** — bypasses FastAPI/Starlette's default `UploadFile` temp spooling by streaming raw bytes from `request.stream()` in RAM directly through magic-byte validation, **ClamAV `INSTREAM`** scanning, SHA-256 hashing, and **Google Tink Streaming AEAD (`AES256_GCM_HKDF_1MB`)**.
- **Zero bytes leaked on tamper or truncation** — every download runs a full in-memory AEAD + SHA-256 pre-verification pass before sending byte #1. Flip 1 bit or truncate 16 bytes, and the download aborts with HTTP `500` and **0 file bytes** released.
- **Privacy-by-design RBAC** — five roles (`Admin`, `Manager`, `User`, `Viewer`, `Auditor`) with deny-by-default server checks. **Even Admins cannot read private user files by default**, and users can never change their own role.
- **Race-safe one-time download links** — 32-byte cryptographically random tokens stored only as SHA-256 hashes. Download limits are enforced with an atomic PostgreSQL conditional `UPDATE` (verified with **20 simultaneous requests** on a 1-time link → exactly **1 succeeds, 19 get `410 Gone`**).
- **Tamper-evident audit trail** — every security event is linked in a SHA-256 hash chain under a PostgreSQL advisory lock.

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/03-my-files.png" alt="My Files dashboard with drag-and-drop encrypted upload and browser E2EE option" />
      <br /><sub><b>My Files Dashboard</b> — drag-and-drop upload, E2EE toggle, folders, search/sort/filter</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/04-temp-link-qr.png" alt="Temporary download link modal with QR code and one-time URL" />
      <br /><sub><b>Temporary Link &amp; QR Code</b> — 256-bit token shown once, hash-only storage</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/05-public-link.png" alt="Public temporary download page showing expiry and remaining downloads" />
      <br /><sub><b>Guest Download Page</b> — expiry, remaining count, optional password / email OTP</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/06-link-exhausted.png" alt="Exhausted one-time download link blocked with 410 Gone" />
      <br /><sub><b>One-Time Link Enforced</b> — immediate 410 Gone after single download</sub>
    </td>
  </tr>
</table>

<details>
<summary><b>More screenshots (Register, Login, My Links)</b></summary>
<br />
<table>
  <tr>
    <td width="33%" align="center"><img src="docs/screenshots/01-register.png" alt="Register page" /><br /><sub>Register</sub></td>
    <td width="33%" align="center"><img src="docs/screenshots/02-login.png" alt="Login page" /><br /><sub>Login + 2FA Flow</sub></td>
    <td width="33%" align="center"><img src="docs/screenshots/07-my-links.png" alt="My Links management page" /><br /><sub>My Links Status</sub></td>
  </tr>
</table>
</details>

---

## Architecture

```mermaid
flowchart LR
    U["Browser\nReact 19 + Vite 8 + TS"] -->|"HTTPS :443"| C["Caddy Reverse Proxy\nTLS, Security Headers,\nToken Log Redaction"]
    C -->|"/api/*"| API["FastAPI Backend\nPython 3.12 · non-root uid 10001\nAuth, RBAC, Streaming Crypto"]
    C -->|"/*"| SPA["Static React SPA"]
    API --> PG[("PostgreSQL 18\ninternal db_net only\nUsers, ACLs, Wrapped DEKs,\nAudit Hash Chain")]
    API --> RD[("Redis 8\ninternal db_net only\nRate Limits, Lockouts,\nUpload Sessions, Alerts")]
    API -->|"TCP 3310 INSTREAM"| CL["ClamAV 1.5\nisolated · no host port"]
    API -->|"SMTP 1025"| MP["Mailpit (dev)\n127.0.0.1:8025 only"]
    API -->|"Ciphertext Only"| FS[("Encrypted Volume\n/data/encrypted/<uuid>.enc")]
    SEC["Docker Secret\nmaster_keyset.json"] -.->|"read-only mount"| API
```

> Full sequence diagrams for **Upload**, **Download**, **Temporary Links**, **Envelope Encryption Hierarchy**, and the **Database ER Schema** are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Security Highlights

### Authentication & Session Security
- **Argon2id** password hashing (`m=64 MiB, t=2, p=1`), 12-char minimum, common-password rejection, uniform timing with dummy verification on unknown users
- **Email verification** & **single-use expiring password reset** (via Mailpit locally)
- **TOTP 2FA** with authenticator QR code + 10 single-use hashed recovery codes (**mandatory for Admins**)
- **Opaque cookie sessions** (`HttpOnly`, `Secure`, `SameSite=Lax`) paired with **CSRF double-submit** (`X-CSRF-Token`) — zero tokens stored in `localStorage`
- **Active sessions viewer**, single-device revoke, **"Log out all devices"**, Redis sliding-window rate limits, and temporary brute-force lockout
- **No default admin password** — first admin is created explicitly via CLI

### Role-Based Access Control (RBAC)

| Role | Users, Roles & Settings | Teams | Private Files | Shares & Links | Audit Logs |
|---|:---:|:---:|:---:|:---:|:---:|
| **Admin** | Manage | View / Manage | **Denied by default** | Metadata + disable any | Read + CSV |
| **Manager** | View own team | Manage own team | Own + team files | Own + team | — |
| **User** | Self only | View own | Own + shared per ACL | Own | — |
| **Viewer** | Self only | View own | Download/view shared only | — | — |
| **Auditor** | Self only | — | — | — | **Read + CSV only** |

- Per-file ACL permissions (`view`, `download`, `edit`, `share`) shared with a **user or team**, revocable immediately
- Random **UUIDv4** identifiers + strict server-side ACL checks prevent **IDOR**
- Self-role modification is blocked for every role (including Admins)

### Cryptography & File Upload/Download Defense
- **Envelope encryption** via **Google Tink**: unique `AES256_GCM_HKDF_1MB` DEK per file, wrapped by the secret-mounted Master Key (`KEK`)
- **AAD binding** ties every wrapped DEK (`file-dek:<id>:v<n>`), ciphertext blob (`file-blob:<id>:v<n>`), filename (`file-name:<id>`), folder name, and TOTP secret to its exact entity ID
- **Master key rotation CLI** (`rotate-master-key`) re-wraps keys & encrypted metadata without re-encrypting file blobs
- **Magic-byte verification** + extension allowlist + path traversal/reserved-name blocking + HTML/script smuggling checks
- **ClamAV `INSTREAM`** in-memory malware scanning (fail-closed; verified with EICAR test string)
- Downloads always send `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`
- **Optional Browser E2EE Mode** (Web Crypto `AES-256-GCM`) with clear UI warnings about its tradeoffs (no server-side virus scan, unrecoverable if key is lost)

### Temporary Download Links & Hardening
- `secrets.token_urlsafe(32)` (256-bit entropy) — only SHA-256 hash stored; raw token redacted from both FastAPI and Caddy logs
- Expiry presets (`10m`, `1h`, `1d`, `7d`, custom up to `30d`), optional Argon2id link password, optional recipient **email OTP**, QR code + copy button
- Instantly invalidated if revoked, expired, file trashed/deleted, or owner disabled
- Strict security headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `nosniff`), strict CORS, non-root containers, `cap_drop: [ALL]`, `no-new-privileges`, CSV formula-injection protection (`CWE-1236`), and automated alerts for repeated failed logins, malware uploads, tampering, and mass downloads

---

## Tech Stack

| Layer | Technologies |
|---|---|
| **Backend** | Python 3.12, FastAPI, SQLAlchemy (async), psycopg 3, Alembic, Pydantic v2 |
| **Crypto & Auth** | Google Tink (`AES256_GCM_HKDF_1MB` / `AES256_GCM`), `cryptography`, `argon2-cffi`, `pyotp`, `qrcode` |
| **Data & Services** | PostgreSQL 18, Redis 8, ClamAV 1.5, Mailpit (dev SMTP), Caddy 2.11 (HTTPS) |
| **Frontend** | React 19, Vite 8, TypeScript 7, Tailwind CSS 4, Recharts, Lucide Icons |
| **Testing & Security** | pytest, pytest-asyncio, Playwright, Bandit, pip-audit, npm audit |

---

## Quick Start

### Prerequisites
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (with Compose v2+)
- Python 3.10+ (only to run the 1-time secret generator script; falls back to Docker automatically if Tink isn't installed locally)

### 1. Clone & generate secrets
```bash
git clone https://github.com/Kumar-LLP/vaultshare-secure-file-sharing.git
cd vaultshare-secure-file-sharing
python scripts/init_secrets.py
```
> Creates `.env` and `secrets/master_keyset.json` with strong random values. Both are git-ignored — **never commit them**.

### 2. Start the entire stack
```bash
docker compose up --build -d
```

### 3. Create your first Admin account
```bash
docker compose exec backend python -m app.cli create-admin \
  --email admin@vaultshare.local \
  --name "VaultShare Admin"
```
> No default password exists. On first Admin login, mandatory TOTP 2FA setup is enforced with a QR code and 10 recovery codes.

### 4. Open VaultShare
| Service | URL | Notes |
|---|---|---|
| **Web App (HTTPS)** | `https://localhost` | Accept the one-time local Caddy CA warning |
| **OpenAPI / Swagger** | `https://localhost/api/docs` | Disabled automatically when `ENVIRONMENT=production` |
| **Deep Health Check** | `https://localhost/api/v1/health/deep` | Checks Postgres, Redis, Master Key, Storage, ClamAV |
| **Mailpit Dev Inbox** | `http://127.0.0.1:8025` | Loopback only — verification, reset & OTP emails |

---

## Useful Commands

```bash
# Verify master key, storage directory, and PostgreSQL schema
docker compose exec backend python -m app.cli verify-setup

# Verify the SHA-256 hash chain integrity of all audit logs
docker compose exec backend python -m app.cli verify-audit-log

# Rotate the Master Key (KEK) and re-wrap DEKs, filenames, folders & TOTP secrets
docker compose exec backend python -m app.cli rotate-master-key \
  --key-file /run/secrets/master_keyset \
  --output /tmp/rotated_keyset.json

# Run encrypted backup (store secrets/master_keyset.json SEPARATELY!)
./scripts/backup.sh ./backups

# Restore from encrypted backup
./scripts/restore.sh ./backups/vaultshare_YYYYMMDDTHHMMSSZ.tar.gz.enc
```

---

## Verified Test & Security Scan Results

All checks below were executed against the live Docker Compose stack:

| Check | Command / Scope | Result |
|---|---|---|
| **Backend Pytest Suite** | Auth, CSRF, 2FA, Lockout, RBAC matrix, Anti-IDOR, Streaming Crypto, EICAR, Tamper/Truncation, Key Rotation, 20-thread Link Race | **7 / 7 PASSED** (`6.19s`) |
| **Playwright E2E (HTTPS)** | Register → Mailpit Verify → Login → Upload → 1-Time QR Link → Guest Download (SHA-256 verified) → Exhausted `410` | **1 / 1 PASSED** (`4.2s`) |
| **Zero Plaintext on Disk** | `grep` across `/data/encrypted` for secret markers & original filenames | **PASS** (0 matches) |
| **Audit Log Hash Chain** | `python -m app.cli verify-audit-log` | **VALID** (`168` entries verified) |
| **Bandit SAST** | `bandit -r app/ -ll` (5,381 lines of Python) | **0 Medium, 0 High** (4 Low) |
| **pip-audit** | `pip-audit -r requirements.txt` | **No known vulnerabilities** |
| **npm audit** | `npm audit --audit-level=moderate` | **0 vulnerabilities** |

---

## Project Structure

```text
vaultshare-secure-file-sharing/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # auth, admin, teams, files, links, audit, notifications
│   │   ├── core/            # config, crypto (Tink), security (Argon2id), clamav, magic_bytes, rate_limit, mail
│   │   ├── db/              # async SQLAlchemy engine & sessions
│   │   ├── models/          # 15 PostgreSQL tables (UUIDv4 PKs)
│   │   ├── services/        # rbac, file_pipeline, audit hash chain, alerts
│   │   ├── cli.py           # create-admin, verify-setup, verify-audit-log, rotate-master-key
│   │   └── main.py          # FastAPI app, security headers, redacted logs, trash auto-purge
│   ├── alembic/             # Database migrations
│   └── tests/               # pytest auth & security suites
├── frontend/
│   ├── src/
│   │   ├── api/             # Typed fetch/XHR client with CSRF header
│   │   ├── components/      # AppShell, accessible native <dialog> Modal, ThemeToggle
│   │   ├── crypto/          # Optional browser E2EE (Web Crypto AES-256-GCM)
│   │   └── pages/           # Auth, Files/Folders/Trash, Links, Teams, Admin, Audit, Settings, PublicLink
│   └── e2e/                 # Playwright end-to-end tests
├── caddy/                   # Caddyfile (HTTPS, CSP/HSTS headers, token log redaction) + Dockerfile
├── clamav/                  # Isolated clamd configuration
├── scripts/                 # init_secrets.py, backup.sh, restore.sh
├── docs/                    # Architecture, Security, Report, Demo Script, Viva Q&A, OpenAPI, Screenshots
└── docker-compose.yml       # Full 6-service isolated stack
```

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Mermaid diagrams (topology, upload, download, links, envelope encryption, ER diagram)
- [`docs/SECURITY.md`](docs/SECURITY.md) — OWASP Top 10 mapping, STRIDE threat model, and known limitations
- [`docs/PROJECT_REPORT.md`](docs/PROJECT_REPORT.md) — Detailed test results, screenshots, and project summary
- [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) — 5-minute live presentation script
- [`docs/VIVA.md`](docs/VIVA.md) — 20 cybersecurity interview questions with simple answers
- [`docs/openapi.json`](docs/openapi.json) — Exported OpenAPI 3 specification

---

## Troubleshooting

| Issue | Solution |
|---|---|
| `clamav` takes ~30–60s on first start | Normal while loading virus signatures. Check `docker compose logs clamav`. |
| Browser shows certificate warning | Expected for local Caddy `tls internal` CA. Proceed once or trust Caddy's local root CA. |
| Verification / OTP emails not arriving | Check the Mailpit inbox at `http://127.0.0.1:8025`. |
| `npm.ps1` blocked on Windows PowerShell | Run `npm.cmd` instead (or build inside Docker). |
| Running tests twice quickly hits `429` | Expected — Redis brute-force rate limiting is working! Wait 5 min or clear `rl:*` keys in Redis. |

---

## License

Built for educational and cybersecurity portfolio purposes. Contributions and feedback are welcome!
