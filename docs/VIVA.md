# VaultShare Viva / Interview Q&A (20 Questions in Simple English)

1. **What problem does VaultShare solve?**  
   It lets teams share files safely so that only authorized people can open them, files cannot be read even if the hard drive is stolen, viruses are blocked before storage, and shared links expire automatically.

2. **Why did you use Argon2id instead of SHA-256 or bcrypt for passwords?**  
   SHA-256 is way too fast, so attackers can guess billions of passwords per second. Argon2id is intentionally slow and memory-hard, making offline brute-force cracking very expensive.

3. **What is envelope encryption?**  
   Every file gets its own random Data Encryption Key (DEK). That DEK is then encrypted ("wrapped") using one Master Key (KEK) stored outside the database. It is fast, limits blast radius, and makes key rotation easy.

4. **Why use Google Tink Streaming AEAD instead of loading the whole file into memory?**  
   Streaming AEAD (`AES256_GCM_HKDF_1MB`) encrypts files in 1 MB authenticated segments, so large files don't crash the server with high RAM usage, and attackers can't reorder, modify, or truncate segments.

5. **How do you make sure plaintext never touches disk during upload?**  
   FastAPI's default `UploadFile` silently writes files over 1 MB into `/tmp`. We bypassed it and read raw bytes from `request.stream()` in RAM directly into ClamAV `INSTREAM` and Tink's encrypting stream.

6. **What is Associated Data (AAD) and why did you bind it to `file_id`?**  
   AAD is extra context verified by AES-GCM without being encrypting-hidden. Binding `file-dek:<file_id>:v<n>` stops an attacker who tampers with the DB from swapping one file's key or ciphertext onto another file.

7. **How do you reject tampered or truncated files with zero bytes leaked?**  
   Before sending byte #1 of a download, the server runs a full in-memory decryption pass checking Tink's AEAD tags, the final-segment marker (catches truncation), and the SHA-256 digest. If anything fails, it returns HTTP 500 with 0 file bytes.

8. **Why encrypt filenames too?**  
   Even without file contents, filenames like `Salary_2026_Layoffs.xlsx` leak sensitive information if someone dumps PostgreSQL.

9. **How does Master Key rotation work without re-encrypting every file?**  
   We add a new primary key to the Tink keyset, then re-wrap only the tiny encrypted DEKs, filenames, folders, and TOTP secrets with the new primary key. The multi-gigabyte file blobs stay untouched.

10. **Why store sessions in `HttpOnly`, `Secure`, `SameSite=Lax` cookies instead of `localStorage`?**  
    JavaScript (and therefore XSS attacks) cannot read `HttpOnly` cookies. `Secure` forces HTTPS, and `SameSite=Lax` helps block cross-site requests.

11. **If you use cookies, how do you stop CSRF attacks?**  
    We pair the `HttpOnly` session cookie with a CSRF double-submit cookie and require the frontend to echo it in an `X-CSRF-Token` header on every `POST/PUT/PATCH/DELETE`, which the server checks against its hashed DB copy.

12. **How do you prevent account enumeration on login and forgot-password?**  
    Whether an account exists or is locked, login returns the exact same `Invalid email or password.` message and runs a dummy Argon2id check so response timing stays similar.

13. **What is IDOR and how did you prevent it?**  
    Insecure Direct Object Reference is changing an ID in a URL (like `/files/101` → `/files/102`) to steal another user's data. We use random UUIDv4 IDs **and** enforce ownership/ACL checks on the server for every single request.

14. **Why can't Admins read private user files by default?**  
    Least privilege and privacy by design: an admin manages users, quotas, and abuse links, so their compromised account shouldn't automatically expose every employee's confidential documents.

15. **How do you check real file types instead of trusting extensions?**  
    We read the file's **magic bytes** (header signature, e.g. `%PDF-` for PDFs, `\x89PNG` for PNGs) and reject mismatches plus HTML/script smuggling inside text files.

16. **How did you test malware scanning safely?**  
    We streamed the harmless industry-standard **EICAR** test string to ClamAV over its in-memory `INSTREAM` TCP protocol; ClamAV returned `Eicar-Test-Signature FOUND`, the upload returned `422`, and the partial `.enc` file was deleted immediately.

17. **How do you stop race conditions on a one-time download link?**  
    If 20 people hit a 1-time link at the exact same millisecond, a normal "SELECT then UPDATE" fails and lets multiple people download. We use a single atomic PostgreSQL conditional `UPDATE ... WHERE download_count < max_downloads RETURNING id` so row locking guarantees **exactly 1** succeeds.

18. **Why store only the SHA-256 hash of share tokens and redact URLs in logs?**  
    If someone steals a database backup or reads server logs, they cannot reconstruct live download URLs to steal shared files.

19. **How does the tamper-evident audit log work?**  
    Each row hashes `prev_hash + canonical_json(row)` with SHA-256 (linearized by a PostgreSQL advisory lock). Editing or deleting any row breaks every hash after it, which `verify-audit-log` detects immediately.

20. **What is the difference between server-side encryption and optional Browser E2EE?**  
    Server-side encryption lets ClamAV scan files and lets the server verify integrity, while protecting disks and DB dumps. Browser E2EE encrypts in the browser before upload so the server never sees plaintext or the key — stronger privacy, but no virus scan and no recovery if the key is lost.
