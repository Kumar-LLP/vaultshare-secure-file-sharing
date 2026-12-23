# VaultShare Architecture

## 1. System Topology

```mermaid
flowchart LR
    U["Browser (React + Vite + TS)"] -->|"HTTPS :443"| C["Caddy Reverse Proxy\nTLS, Security Headers, Log Redaction"]
    C -->|"/api/*"| API["FastAPI Backend\n(non-root, Python 3.12)"]
    C -->|"/*"| SPA["Static React SPA"]
    API --> PG[("PostgreSQL 18\nMetadata, ACLs, Wrapped DEKs,\nAudit Hash Chain")]
    API --> RD[("Redis 8\nRate Limits, Lockouts,\nUpload Sessions, Alert Counters")]
    API -->|"TCP 3310 INSTREAM"| CL["ClamAV 1.5\n(isolated, no public port)"]
    API -->|"SMTP 1025"| MP["Mailpit (dev)\nLoopback UI :8025"]
    API -->|"Ciphertext Only"| FS[("Encrypted Volume\n/data/encrypted/<uuid>.enc")]
    SEC["Docker Secret\nmaster_keyset.json"] -.->|"read-only mount"| API
```

## 2. Streaming Encrypted Upload Flow (Zero Plaintext on Disk)

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as FastAPI
    participant R as Redis
    participant C as ClamAV (INSTREAM)
    participant D as Encrypted Disk
    participant P as PostgreSQL

    B->>A: POST /api/v1/files/init (filename, size, folder)
    A->>A: Auth + RBAC + Quota + Sanitize + Extension Allowlist
    A->>R: Store short-lived upload session
    A-->>B: 201 { upload_id, stream_url }

    B->>A: PUT /api/v1/files/{id}/stream (raw binary chunks)
    A->>A: Generate unique Tink Streaming AEAD DEK (AES256_GCM_HKDF_1MB)
    loop Every 64 KB chunk in RAM
        A->>A: Check size limit & quota
        A->>A: Validate magic bytes (first bytes)
        A->>A: Update running SHA-256
        A->>C: Stream chunk via zINSTREAM
        A->>D: Stream ciphertext + AEAD tags to <uuid>.enc
    end
    A->>C: Send 0-length terminator
    alt Malware FOUND (e.g. EICAR)
        C-->>A: FOUND Eicar-Test-Signature
        A->>D: Delete .enc immediately
        A->>P: Audit log + Critical Security Alert
        A-->>B: 422 Blocked
    else Clean
        C-->>A: OK
        A->>A: Wrap DEK & encrypt filename with Master Key (AAD bound)
        A->>P: Save FileRecord + FileVersion + update quota + Audit
        A-->>B: 201 Created (sha256_digest, version)
    end
```

## 3. Authenticated Download Flow (Zero-Byte Tamper Guarantee)

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as FastAPI
    participant P as PostgreSQL
    participant D as Encrypted Disk

    B->>A: GET /api/v1/files/{file_id}/download
    A->>P: Check session, RBAC/ACL, not trashed/deleted
    A->>A: Unwrap DEK with Master Key (AAD: file-dek:<id>:v<n>)
    A->>D: Pass 1: Decrypt stream in memory to SHA-256 sink
    alt Bit flipped / Truncated / Checksum mismatch
        A->>P: Audit error + Critical Security Alert
        A-->>B: 500 Integrity check failed (0 file bytes sent)
    else Fully Authenticated & Checksum Matches
        A->>P: Audit success + owner notification + mass-DL check
        A->>D: Pass 2: Stream verified plaintext chunks
        A-->>B: 200 (Content-Disposition: attachment, nosniff, no-store)
    end
```

## 4. Temporary Download Link Flow (Race-Safe Atomic Counter)

```mermaid
sequenceDiagram
    participant O as Owner
    participant G as Guest
    participant A as FastAPI
    participant P as PostgreSQL

    O->>A: POST /api/v1/links (preset, max_downloads, password?, allowed_email?)
    A->>A: raw = secrets.token_urlsafe(32)
    A->>P: Store ONLY SHA-256(raw), Argon2id password hash, expiry
    A-->>O: Return URL /s/<raw> + QR SVG (shown once)

    G->>A: POST /api/v1/public/links/[REDACTED]/download
    A->>P: Lookup by SHA-256(token) + check revoked/expiry/limit/owner active
    A->>A: Verify optional password & email OTP
    A->>A: Full Tink AEAD + SHA-256 pre-verification
    A->>P: ATOMIC UPDATE share_links SET download_count = download_count + 1 WHERE ... AND download_count < max_downloads RETURNING id
    alt Row returned
        A-->>G: 200 Stream decrypted file
    else Concurrent limit exhausted
        A-->>G: 410 Gone
    end
```

## 5. Envelope Encryption Hierarchy

```mermaid
flowchart TD
    KEK["Master Key (KEK)\nTink AES256_GCM Keyset\n(/run/secrets/master_keyset)"]
    DEK1["File 1 DEK\nTink AES256_GCM_HKDF_1MB"]
    DEK2["File 2 DEK\nTink AES256_GCM_HKDF_1MB"]
    NAME["Encrypted Filenames & Folders\nAAD: file-name:<uuid>"]
    TOTP["Encrypted TOTP Secrets\nAAD: totp-secret:<uuid>"]
    BLOB1["/data/encrypted/<uuid1>.enc\nAAD: file-blob:<id>:v1"]
    BLOB2["/data/encrypted/<uuid2>.enc\nAAD: file-blob:<id>:v1"]

    KEK -->|"wraps (AAD: file-dek:<id>:v1)"| DEK1
    KEK -->|"wraps (AAD: file-dek:<id>:v1)"| DEK2
    KEK --> NAME
    KEK --> TOTP
    DEK1 --> BLOB1
    DEK2 --> BLOB2
```

## 6. Database Entity Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : has
    USERS ||--o{ RECOVERY_CODES : has
    USERS ||--o{ AUTH_TOKENS : receives
    USERS ||--o{ FOLDERS : owns
    USERS ||--o{ FILES : owns
    USERS ||--o{ TEAM_MEMBERS : joins
    TEAMS ||--o{ TEAM_MEMBERS : contains
    FOLDERS ||--o{ FILES : organizes
    FILES ||--o{ FILE_VERSIONS : versions
    FILES ||--o{ FILE_PERMISSIONS : grants
    FILES ||--o{ SHARE_LINKS : exposes
    USERS ||--o{ NOTIFICATIONS : gets
```
