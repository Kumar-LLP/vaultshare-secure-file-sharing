# VaultShare Security Architecture & Threat Model

## 1. Security Controls Mapped to OWASP Top 10 (2021)

| Risk | Controls Implemented in VaultShare |
|---|---|
| **A01: Broken Access Control** | Deny-by-default server RBAC (`require_roles`, `resolve_file_access`), UUIDv4 IDs, per-file ACLs, team-scoped Managers, Admins blocked from private file contents by default, self-role edits forbidden, instant revocation. |
| **A02: Cryptographic Failures** | Google Tink Streaming AEAD (`AES256_GCM_HKDF_1MB`), unique DEK per file, KEK envelope encryption from Docker Secrets, AAD binding, encrypted filenames/folders/TOTP secrets, SHA-256 pre-send verification, Argon2id passwords, Caddy TLS. |
| **A03: Injection** | Parameterized SQLAlchemy queries, strict Pydantic v2 validation, filename sanitization & path traversal rejection, React auto-escaping + strict CSP, CSV formula-injection neutralization (`CWE-1236`). |
| **A04: Insecure Design** | Zero-plaintext-on-disk streaming upload (bypassing FastAPI `UploadFile` disk spooling), fail-closed ClamAV scanning, atomic conditional SQL updates for link download limits, uniform auth error messages. |
| **A05: Security Misconfiguration** | Non-root backend container (`uid=10001`), `cap_drop: [ALL]`, `no-new-privileges`, DB/Redis/ClamAV on internal networks only, HSTS/CSP/X-Frame-Options/nosniff/Referrer-Policy headers, strict CORS, no default admin password. |
| **A06: Vulnerable Components** | Exact pinned versions in `requirements.txt` and `package.json`; scanned with `pip-audit` and `npm audit`. |
| **A07: Auth & Identification Failures** | Argon2id (`m=64MiB, t=2`), 12-char + common-password policy, email verification, single-use reset tokens, TOTP 2FA (mandatory for Admin) + hashed recovery codes, `HttpOnly`/`Secure`/`SameSite=Lax` sessions, CSRF double-submit, Redis rate limiting + lockout. |
| **A08: Software & Data Integrity** | AEAD authentication tags + truncation check + SHA-256 digest match before releasing 1 byte; hash-chained audit logs with advisory locking & CLI/UI verification. |
| **A09: Logging & Monitoring Failures** | Hash-chained audit log recording who/what/when/IP/result, token redaction in both Caddy and FastAPI logs, automated alerts for repeated failed logins, malware uploads, file tampering, and mass downloads. |
| **A10: SSRF** | Application performs no user-supplied outbound HTTP fetches; ClamAV/SMTP/DB/Redis targets are static admin-configured internal hostnames. |

## 2. STRIDE Threat Model

| Threat | Example Attack | Mitigation |
|---|---|---|
| **Spoofing** | Credential stuffing, stolen cookie, account enumeration | Argon2id, TOTP 2FA, Redis rate limits & lockout, uniform error messages, `HttpOnly`+`Secure`+`SameSite=Lax` cookies. |
| **Tampering** | Flip 1 bit or truncate `.enc` blob, swap DEK across DB rows, alter audit row | Tink AEAD + AAD binding (`file_id`, version), full SHA-256 pre-send pass, hash-chained audit logs. |
| **Repudiation** | User denies downloading/sharing/deleting a file | Append-only hash-chained `audit_logs` with `verify-audit-log` verification tool. |
| **Information Disclosure** | Disk theft, DB dump, IDOR, admin snooping, token in logs | Ciphertext-only disk, encrypted filenames, UUIDv4 + server ACLs, admin privacy wall, hashed tokens + log redaction. |
| **Denial of Service** | Oversized upload, quota fill, brute-force link guessing, mass downloads | 50 MB hard cap, user quota enforcement, ClamAV `StreamMaxLength`, Redis rate limits, mass-download alerts. |
| **Elevation of Privilege** | Viewer uploads, user changes own role, Manager edits other team, malicious file upload | Strict RBAC guards, self-role change blocked, team scoping, magic bytes + ClamAV `INSTREAM` (EICAR verified), `attachment` + `nosniff`. |

## 3. Known Limitations & Honest Tradeoffs

1. **Server-side KEK in RAM:** For standard (non-E2EE) uploads, the server holds the Master Key in memory so it can virus-scan, preview metadata, and verify integrity. Users who require zero-trust against a compromised server can toggle **Browser E2EE Mode** (Web Crypto AES-256-GCM).
2. **Browser E2EE Limits:** Because ClamAV only sees ciphertext on E2EE uploads, malware scanning is skipped for E2EE files. Losing the browser-generated key means permanent, unrecoverable data loss.
3. **Local Self-Signed TLS:** Caddy uses `tls internal` for local Docker demos (browsers show a one-time warning until the local CA is trusted). For internet deployment, set a real domain in `Caddyfile` so Caddy automatically provisions Let's Encrypt certificates.
4. **Database Root vs Hash Chain:** The SHA-256 audit hash chain makes silent single-row tampering immediately detectable. Against an attacker with full PostgreSQL superuser access who rewrites the entire table from `seq=1`, periodically export the `head_hash` to an external immutable store.
5. **Dual-Read Download Pass:** Pre-verifying the ciphertext stream before sending byte #1 guarantees 0-byte release on tamper/truncation, at the cost of reading the encrypted file twice (fast for our 50 MB cap).
6. **Master Key Backup:** Encrypted backups (`scripts/backup.sh`) intentionally exclude `secrets/master_keyset.json`. Store the master key in a separate KMS, HSM, or offline password manager.

## Temporary link controls

Creating and using a public download link requires both sharing and download
rights for its creator. Public requests recheck these rights. Restoring rights
may reactivate a suspended link until expiry. Revoke the link to permanently
disable it. The My Temporary Links filters reflect the last refresh.

In addition to IP limits, each link allows three code requests and ten code
submissions per ten minutes, plus fifteen password submissions per five
minutes. Successful submissions count too. Recipients sharing a link share
these limits. A code can authorize only one committed download.

Both download screens require a secure browser context and compare the
received bytes with X-File-SHA256 before saving. Preserve that header through
any proxy. This check detects transfer mismatches and relies on the server
for the expected digest. A slot can already be consumed if transfer fails.

Run the browser helper tests with Node 24 from frontend using
`node --test tests/download.test.mjs`. Run integration tests against disposable
storage with fresh Redis counters. Include ClamAV for the full security suite.

## Browser-encrypted downloads

Save both the key and the initialization vector (IV) from the one-time
upload dialog. Deliver them privately, separately from the download link.
Download the .enc copy first. Select **Decrypt .enc file** in My Files or
go to /decrypt, choose the downloaded copy and enter the matching key and
IV. Decryption runs in the browser. A wrong key, wrong IV or damaged file
prevents saving plaintext. The downloaded encrypted copy can be retried
even after a one-time link expires. The server cannot scan these files
for malware or recover lost keys. Keep each encrypted revision as a
separate file with its own key and IV.

## Quota accounting

Storage usage includes every retained version, including files in Trash.
New versions count against the owner's quota even when a collaborator
uploads them. Standard revisions must retain the original MIME type.
Permanent deletion releases the stored bytes. Concurrent uploads that
cannot reserve their final size receive HTTP 413.
