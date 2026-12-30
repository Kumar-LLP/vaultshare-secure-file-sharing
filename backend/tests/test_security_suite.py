"""Comprehensive Phase 4/5/6/11 Security Test Suite.

Tests live PostgreSQL, Redis, ClamAV (including EICAR), Mailpit, and Tink AEAD.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pyotp
import pytest
import pytest_asyncio
from sqlalchemy import select, update

from app.core.config import get_settings
from app.core.crypto import MasterKeyManager, hash_token, rotate_keyset_json
from app.core.security import hash_password
from app.db.session import async_session_maker
from app.models import FileRecord, FileVersion, ShareLink, User, UserRole
from app.services.audit import verify_audit_chain

BASE_URL = os.getenv("TEST_BASE_URL", "http://backend:8000")
MAILPIT_API = "http://mailpit:8025/api/v1"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _email(prefix: str) -> str:
    return f"{prefix}.{uuid.uuid4().hex[:10]}@vaultshare-lab.org"


async def _create_and_login(
    role: UserRole,
    prefix: str = "u",
) -> tuple[User, dict[str, str], str]:
    """Create a verified user directly (with 2FA for Admin), log in via API, return (user, cookies, csrf)."""
    settings = get_settings()
    pw = "StrongTest!Password99"
    email = _email(prefix)
    now = datetime.now(timezone.utc)
    uid = uuid.uuid4()

    async with async_session_maker() as db:
        user = User(
            id=uid,
            email=email,
            full_name=f"Test {prefix}",
            password_hash=hash_password(pw),
            role=role,
            is_active=True,
            email_verified_at=now,
            storage_quota_bytes=50 * 1024 * 1024,
            totp_enabled=False,
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=30.0) as ac:
        r = await ac.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert r.status_code == 200, r.text
        body = r.json()
        if body["status"] == "mfa_setup_required":
            ch = body["challenge_token"]
            rs = await ac.post("/api/v1/auth/2fa/setup", json={"challenge_token": ch})
            assert rs.status_code == 200
            secret = rs.json()["secret"]
            rc = await ac.post(
                "/api/v1/auth/2fa/confirm",
                json={"challenge_token": ch, "code": pyotp.TOTP(secret).now()},
            )
            assert rc.status_code == 200
            csrf = rc.json()["csrf_token"]
            cookies = {
                settings.session_cookie_name: rc.cookies.get(settings.session_cookie_name),
                settings.csrf_cookie_name: rc.cookies.get(settings.csrf_cookie_name),
            }
        else:
            csrf = body["csrf_token"]
            cookies = {
                settings.session_cookie_name: r.cookies.get(settings.session_cookie_name),
                settings.csrf_cookie_name: r.cookies.get(settings.csrf_cookie_name),
            }

    return user, cookies, csrf


async def _upload_file(
    ac: httpx.AsyncClient,
    cookies: dict[str, str],
    csrf: str,
    filename: str,
    content: bytes,
    *,
    team_id: str | None = None,
) -> tuple[httpx.Response, str | None]:
    headers = {"X-CSRF-Token": csrf}
    init_r = await ac.post(
        "/api/v1/files/init",
        json={"filename": filename, "declared_size": len(content), "team_id": team_id},
        cookies=cookies,
        headers=headers,
    )
    if init_r.status_code != 201:
        return init_r, None
    upload_id = init_r.json()["upload_id"]
    stream_r = await ac.put(
        f"/api/v1/files/{upload_id}/stream",
        content=content,
        cookies=cookies,
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    fid = stream_r.json().get("id") if stream_r.status_code == 201 else None
    return stream_r, fid


async def _fetch_mail_otp(to_email: str) -> str:
    async with httpx.AsyncClient(timeout=10.0) as client:
        for _ in range(15):
            r = await client.get(f"{MAILPIT_API}/messages")
            r.raise_for_status()
            for msg in r.json().get("messages", []):
                recips = [rcpt["Address"].lower() for rcpt in msg.get("To", [])]
                if to_email.lower() in recips:
                    detail = await client.get(f"{MAILPIT_API}/message/{msg['ID']}")
                    detail.raise_for_status()
                    text = detail.json().get("Text", "")
                    m = re.search(r"code to download the shared file is:\s*(\d{6})", text)
                    if m:
                        return m.group(1)
            time.sleep(0.2)
    raise AssertionError(f"OTP email not found for {to_email}")


@pytest_asyncio.fixture
async def cleanup_users():
    ids: list[uuid.UUID] = []
    yield ids
    async with async_session_maker() as db:
        for uid in ids:
            u = (await db.execute(select(User).where(User.id == uid))).scalar_one_or_none()
            if u:
                await db.delete(u)
        await db.commit()


@pytest.mark.asyncio
async def test_rbac_permission_matrix_and_anti_idor(cleanup_users: list[uuid.UUID]):
    admin, admin_c, admin_csrf = await _create_and_login(UserRole.ADMIN, "adm")
    mgr1, mgr1_c, mgr1_csrf = await _create_and_login(UserRole.MANAGER, "mgr1")
    mgr2, mgr2_c, mgr2_csrf = await _create_and_login(UserRole.MANAGER, "mgr2")
    alice, alice_c, alice_csrf = await _create_and_login(UserRole.USER, "alice")
    viewer, viewer_c, viewer_csrf = await _create_and_login(UserRole.VIEWER, "viewer")
    auditor, auditor_c, auditor_csrf = await _create_and_login(UserRole.AUDITOR, "auditor")
    cleanup_users.extend([admin.id, mgr1.id, mgr2.id, alice.id, viewer.id, auditor.id])

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=30.0) as ac:
        # Alice uploads a private file
        up_r, alice_file_id = await _upload_file(
            ac, alice_c, alice_csrf, "alice_private.txt", b"Strictly private data for Alice only."
        )
        assert up_r.status_code == 201, up_r.text

        # ---- 1. Admin endpoint matrix ----
        for role_name, c, expected in [
            ("admin", admin_c, 200),
            ("mgr1", mgr1_c, 403),
            ("alice", alice_c, 403),
            ("viewer", viewer_c, 403),
            ("auditor", auditor_c, 403),
        ]:
            r = await ac.get("/api/v1/admin/dashboard", cookies=c)
            assert r.status_code == expected, f"admin/dashboard for {role_name}: {r.status_code}"

        # ---- 2. Audit log matrix (Admin & Auditor ONLY) ----
        for role_name, c, expected in [
            ("admin", admin_c, 200),
            ("auditor", auditor_c, 200),
            ("mgr1", mgr1_c, 403),
            ("alice", alice_c, 403),
            ("viewer", viewer_c, 403),
        ]:
            r = await ac.get("/api/v1/audit/logs", cookies=c)
            assert r.status_code == expected, f"audit/logs for {role_name}: {r.status_code}"

        # ---- 3. Upload matrix (Viewer & Auditor DENIED) ----
        for role_name, c, csrf in [("viewer", viewer_c, viewer_csrf), ("auditor", auditor_c, auditor_csrf)]:
            r_init, _ = await _upload_file(ac, c, csrf, "blocked.txt", b"nope")
            assert r_init.status_code == 403, f"upload for {role_name}: {r_init.status_code}"

        # ---- 4. Private file download matrix (Admins CANNOT read Alice's private file!) ----
        for role_name, c, expected in [
            ("alice_owner", alice_c, 200),
            ("admin_no_default_read", admin_c, 403),
            ("mgr1_other", mgr1_c, 403),
            ("viewer_unshared", viewer_c, 403),
            ("auditor", auditor_c, 403),
        ]:
            r_dl = await ac.get(f"/api/v1/files/{alice_file_id}/download", cookies=c)
            assert r_dl.status_code == expected, f"download private file as {role_name}: {r_dl.status_code}"

        # ---- 5. Self-role change ALWAYS blocked (even for Admin!) ----
        r_self = await ac.patch("/api/v1/users/me/role", cookies=alice_c, headers={"X-CSRF-Token": alice_csrf})
        assert r_self.status_code == 403
        r_adm_self = await ac.patch(
            f"/api/v1/admin/users/{admin.id}",
            json={"role": "user"},
            cookies=admin_c,
            headers={"X-CSRF-Token": admin_csrf},
        )
        assert r_adm_self.status_code == 403

        # ---- 6. Manager scoping: mgr2 CANNOT add members to mgr1's team ----
        t1 = await ac.post(
            "/api/v1/teams",
            json={"name": f"Team-{uuid.uuid4().hex[:8]}"},
            cookies=mgr1_c,
            headers={"X-CSRF-Token": mgr1_csrf},
        )
        assert t1.status_code == 201
        team1_id = t1.json()["id"]
        r_cross = await ac.post(
            f"/api/v1/teams/{team1_id}/members",
            json={"user_id": str(alice.id), "member_role": "member"},
            cookies=mgr2_c,
            headers={"X-CSRF-Token": mgr2_csrf},
        )
        assert r_cross.status_code == 403

        # ---- 7. Share with Viewer -> Viewer can download, CANNOT edit/share/delete; revoke -> 403 ----
        r_share = await ac.post(
            f"/api/v1/files/{alice_file_id}/shares",
            json={
                "subject_type": "user",
                "subject_id": str(viewer.id),
                "can_view": True,
                "can_download": True,
                "can_edit": True,  # Server caps Viewer to view/download only!
                "can_share": True,
            },
            cookies=alice_c,
            headers={"X-CSRF-Token": alice_csrf},
        )
        assert r_share.status_code == 201
        perm_id = r_share.json()["id"]

        assert (await ac.get(f"/api/v1/files/{alice_file_id}/download", cookies=viewer_c)).status_code == 200
        assert (
            await ac.patch(
                f"/api/v1/files/{alice_file_id}",
                json={"filename": "hacked.txt"},
                cookies=viewer_c,
                headers={"X-CSRF-Token": viewer_csrf},
            )
        ).status_code == 403
        assert (
            await ac.post(
                "/api/v1/links",
                json={"file_id": alice_file_id, "preset": "10m"},
                cookies=viewer_c,
                headers={"X-CSRF-Token": viewer_csrf},
            )
        ).status_code == 403

        # Revoke instantly blocks Viewer
        r_rev = await ac.delete(
            f"/api/v1/files/{alice_file_id}/shares/{perm_id}",
            cookies=alice_c,
            headers={"X-CSRF-Token": alice_csrf},
        )
        assert r_rev.status_code == 200
        assert (await ac.get(f"/api/v1/files/{alice_file_id}/download", cookies=viewer_c)).status_code == 403

        # Delegated links follow the creator's current file permissions.
        shares = f"/api/v1/files/{alice_file_id}/shares"
        grant = await ac.post(
            shares, cookies=alice_c, headers={"X-CSRF-Token": alice_csrf},
            json={"subject_type": "user", "subject_id": str(mgr1.id), "can_share": True},
        )
        assert grant.status_code == 201
        manager_headers = {"X-CSRF-Token": mgr1_csrf}
        excess = await ac.post(
            shares, cookies=mgr1_c, headers=manager_headers,
            json={"subject_type": "user", "subject_id": str(mgr2.id), "can_edit": True},
        )
        assert excess.status_code == 403
        delegated = await ac.post(
            "/api/v1/links", cookies=mgr1_c, headers=manager_headers, json={"file_id": alice_file_id},
        )
        assert delegated.status_code == 201
        public = f"/api/v1/public/links/{delegated.json()['token']}"
        assert (await ac.get(public)).status_code == 200
        revoked = await ac.delete(
            f"{shares}/{grant.json()['id']}", cookies=alice_c, headers={"X-CSRF-Token": alice_csrf},
        )
        assert revoked.status_code == 200
        assert (await ac.get(public)).status_code == 410
        assert (await ac.post(f"{public}/download", json={})).status_code == 410
        listing = await ac.get("/api/v1/links", cookies=mgr1_c)
        assert listing.json()[0]["is_unavailable"] is True

        # ---- 8. SQL injection harmless in search + CSV export headers ----
        r_sqli = await ac.get(
            "/api/v1/files?scope=mine&q=' OR 1=1 --", cookies=alice_c
        )
        assert r_sqli.status_code == 200
        r_csv = await ac.get("/api/v1/audit/export", cookies=auditor_c)
        assert r_csv.status_code == 200
        assert "attachment" in r_csv.headers["content-disposition"].lower()
        assert r_csv.headers["x-content-type-options"] == "nosniff"


@pytest.mark.asyncio
async def test_encryption_streaming_tamper_truncation_and_eicar(cleanup_users: list[uuid.UUID]):
    alice, alice_c, alice_csrf = await _create_and_login(UserRole.USER, "crypto")
    cleanup_users.append(alice.id)
    settings = get_settings()

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=60.0) as ac:
        # 1. Path traversal, blocked extensions, magic-byte spoofing
        for bad_name in ["../../etc/passwd.txt", "..\\windows\\win.ini.txt", "shell.sh", "xss.svg", "page.html", "malware.exe"]:
            r_bad, _ = await _upload_file(ac, alice_c, alice_csrf, bad_name, b"hello")
            assert r_bad.status_code == 400, f"Expected 400 for {bad_name}, got {r_bad.status_code}"

        # Fake PDF containing plain text -> blocked by magic bytes
        r_spoof, _ = await _upload_file(ac, alice_c, alice_csrf, "fake.pdf", b"not really a pdf at all!")
        assert r_spoof.status_code == 400

        # Fake TXT containing HTML/script smuggling -> blocked
        r_html, _ = await _upload_file(ac, alice_c, alice_csrf, "notes.txt", b"<script>alert(1)</script>")
        assert r_html.status_code == 400

        # 2. Live ClamAV EICAR test -> MUST be blocked (422) and leave no ciphertext on disk
        before_files = set(settings.encrypted_storage_dir.glob("*.enc"))
        r_eicar, eicar_id = await _upload_file(ac, alice_c, alice_csrf, "eicar.txt", EICAR)
        assert r_eicar.status_code == 422, f"Expected 422 EICAR block, got {r_eicar.status_code}: {r_eicar.text}"
        assert eicar_id is None
        after_files = set(settings.encrypted_storage_dir.glob("*.enc"))
        assert before_files == after_files, "EICAR upload left a file behind on disk!"

        # 3. Valid multi-megabyte file (2.5 MB -> crosses multiple 1MB Tink streaming AEAD segments!)
        marker = b"TOP_SECRET_MARKER_XYZ_987654321"
        payload = marker + (b"A" * (2 * 1024 * 1024 + 512 * 1024))
        expected_sha = hashlib.sha256(payload).hexdigest()
        filename = "Quarterly_Secret_Report.txt"

        r_up, fid = await _upload_file(ac, alice_c, alice_csrf, filename, payload)
        assert r_up.status_code == 201, r_up.text
        assert r_up.json()["sha256_digest"] == expected_sha
        assert r_up.json()["scan_status"] == "clean"

        # Inspect DB and raw encrypted file on disk
        async with async_session_maker() as db:
            frec = (await db.execute(select(FileRecord).where(FileRecord.id == uuid.UUID(fid)))).scalar_one()
            ver = (await db.execute(select(FileVersion).where(FileVersion.id == frec.current_version_id))).scalar_one()
            assert filename not in frec.encrypted_filename
            blob_path = settings.encrypted_storage_dir / ver.storage_key
            raw_disk = blob_path.read_bytes()
            assert marker not in raw_disk, "PLAINTEXT FOUND ON DISK!"
            assert filename.encode() not in raw_disk, "FILENAME FOUND ON DISK!"
            assert len(raw_disk) > len(payload), "Ciphertext missing AEAD header/tags!"

        # 4. Download returns exact SHA-256 + safe headers
        r_dl = await ac.get(f"/api/v1/files/{fid}/download", cookies=alice_c)
        assert r_dl.status_code == 200
        assert hashlib.sha256(r_dl.content).hexdigest() == expected_sha
        assert "attachment" in r_dl.headers["content-disposition"].lower()
        assert r_dl.headers["x-content-type-options"] == "nosniff"

        # 5. Tamper test: flip 1 byte in encrypted blob -> MUST reject with 0 bytes of file released
        original_blob = blob_path.read_bytes()
        tampered = bytearray(original_blob)
        tampered[len(tampered) // 2] ^= 0xFF
        blob_path.write_bytes(bytes(tampered))

        r_tamp = await ac.get(f"/api/v1/files/{fid}/download", cookies=alice_c)
        assert r_tamp.status_code == 500
        assert marker not in r_tamp.content
        assert b"AAAA" not in r_tamp.content

        # 6. Truncation test: chop off last 16 bytes -> MUST reject with 0 bytes of file released
        blob_path.write_bytes(original_blob[:-16])
        r_trunc = await ac.get(f"/api/v1/files/{fid}/download", cookies=alice_c)
        assert r_trunc.status_code == 500
        assert marker not in r_trunc.content

        # Restore original blob -> download works again!
        blob_path.write_bytes(original_blob)
        r_ok = await ac.get(f"/api/v1/files/{fid}/download", cookies=alice_c)
        assert r_ok.status_code == 200
        assert hashlib.sha256(r_ok.content).hexdigest() == expected_sha

        # 7. Master key rotation dry verification (re-wrap DEK & filename with new primary key)
        old_json = Path("/run/secrets/master_keyset").read_text(encoding="utf-8")
        rotated_json, new_kid = rotate_keyset_json(old_json)
        new_mk = MasterKeyManager(rotated_json)
        rewrapped_dek = new_mk.rewrap_bytes(ver.encrypted_dek, f"file-dek:{frec.id}:v{ver.version_number}".encode())
        rewrapped_name = new_mk.rewrap_bytes(frec.encrypted_filename, f"file-name:{frec.id}".encode())
        assert new_mk.decrypt_text(rewrapped_name, f"file-name:{frec.id}".encode()) == filename
        assert new_mk.primary_key_id == new_kid
        assert rewrapped_dek != ver.encrypted_dek


@pytest.mark.asyncio
async def test_temporary_links_expiry_password_otp_revoke_and_race_condition(
    cleanup_users: list[uuid.UUID],
):
    alice, alice_c, alice_csrf = await _create_and_login(UserRole.USER, "links")
    cleanup_users.append(alice.id)
    headers = {"X-CSRF-Token": alice_csrf}
    content = b"Temporary link protected payload 123456!"
    expected_sha = hashlib.sha256(content).hexdigest()

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=30.0) as ac:
        r_up, fid = await _upload_file(ac, alice_c, alice_csrf, "shared_doc.txt", content)
        assert r_up.status_code == 201

        # 1. Custom expiry exceeding max (30 days) rejected
        r_too_long = await ac.post(
            "/api/v1/links",
            json={"file_id": fid, "preset": "custom", "expires_in_minutes": 45 * 24 * 60},
            cookies=alice_c,
            headers=headers,
        )
        assert r_too_long.status_code == 400

        # 2. One-time link concurrency race test (20 simultaneous POSTs -> EXACTLY 1 succeeds!)
        r_ot = await ac.post(
            "/api/v1/links",
            json={"file_id": fid, "preset": "10m", "max_downloads": 1, "label": "One-time"},
            cookies=alice_c,
            headers=headers,
        )
        assert r_ot.status_code == 201
        ot_token = r_ot.json()["token"]
        assert len(ot_token) >= 40  # >= 32 random bytes base64url encoded
        assert "<svg" in r_ot.json()["qr_svg"]

        # Verify raw token is NOT stored in DB (only SHA-256 hash)
        async with async_session_maker() as db:
            link_row = (
                await db.execute(select(ShareLink).where(ShareLink.id == uuid.UUID(r_ot.json()["id"])))
            ).scalar_one()
            assert link_row.token_hash == hash_token(ot_token)
            assert link_row.token_hash != ot_token

        async def _hit_link():
            return await ac.post(f"/api/v1/public/links/{ot_token}/download", json={})

        results = await asyncio.gather(*[_hit_link() for _ in range(20)])
        statuses = [res.status_code for res in results]
        assert statuses.count(200) == 1, f"Race condition! Expected exactly 1 success, got {statuses}"
        assert statuses.count(410) == 19, f"Expected 19 HTTP 410s, got {statuses}"
        winner = next(res for res in results if res.status_code == 200)
        assert hashlib.sha256(winner.content).hexdigest() == expected_sha

        # 3. Password-protected link
        r_pw = await ac.post(
            "/api/v1/links",
            json={"file_id": fid, "preset": "1h", "password": "LinkPassword!77"},
            cookies=alice_c,
            headers=headers,
        )
        pw_tok = r_pw.json()["token"]
        assert (await ac.post(f"/api/v1/public/links/{pw_tok}/download", json={"password": "wrong"})).status_code == 401
        ok_pw = await ac.post(f"/api/v1/public/links/{pw_tok}/download", json={"password": "LinkPassword!77"})
        assert ok_pw.status_code == 200
        assert hashlib.sha256(ok_pw.content).hexdigest() == expected_sha

        # 4. Allowed recipient email OTP link
        recip_email = _email("guest")
        r_em = await ac.post(
            "/api/v1/links",
            json={"file_id": fid, "preset": "1h", "allowed_email": recip_email},
            cookies=alice_c,
            headers=headers,
        )
        em_tok = r_em.json()["token"]
        await ac.post(f"/api/v1/public/links/{em_tok}/request-otp", json={"email": recip_email})
        otp = await _fetch_mail_otp(recip_email)
        assert (await ac.post(f"/api/v1/public/links/{em_tok}/download", json={"email_otp": "invalid"})).status_code == 401
        attempts = await asyncio.gather(*[
            ac.post(f"/api/v1/public/links/{em_tok}/download", json={"email_otp": otp})
            for _ in range(3)
        ])
        assert sorted(r.status_code for r in attempts) == [200, 401, 401]

        # 5. Revoked link fails immediately
        r_rev_l = await ac.post(
            "/api/v1/links",
            json={"file_id": fid, "preset": "1h"},
            cookies=alice_c,
            headers=headers,
        )
        rev_tok = r_rev_l.json()["token"]
        await ac.delete(f"/api/v1/links/{r_rev_l.json()['id']}", cookies=alice_c, headers=headers)
        assert (await ac.get(f"/api/v1/public/links/{rev_tok}")).status_code == 410

        # 6. Expired link fails immediately
        r_exp = await ac.post(
            "/api/v1/links",
            json={"file_id": fid, "preset": "10m"},
            cookies=alice_c,
            headers=headers,
        )
        exp_tok = r_exp.json()["token"]
        async with async_session_maker() as db:
            await db.execute(
                update(ShareLink)
                .where(ShareLink.id == uuid.UUID(r_exp.json()["id"]))
                .values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
            )
            await db.commit()
        assert (await ac.get(f"/api/v1/public/links/{exp_tok}")).status_code == 410

        # 7. Audit chain remains 100% valid across all operations
        async with async_session_maker() as db:
            chain = await verify_audit_chain(db)
            assert chain["valid"] is True, f"Audit chain broken: {chain}"


@pytest.mark.asyncio
async def test_versions_quota_and_trash_lifecycle(cleanup_users):
    owner, cookies, csrf = await _create_and_login(UserRole.USER, "versions")
    cleanup_users.append(owner.id)
    headers = {"X-CSRF-Token": csrf}
    async with httpx.AsyncClient(base_url=BASE_URL, cookies=cookies, headers=headers) as ac:
        first = b"original text document"
        second = b"second version of this document"
        result, fid = await _upload_file(ac, cookies, csrf, "versions.txt", first)
        assert result.status_code == 201
        path = f"/api/v1/files/{fid}"
        init = await ac.post("/api/v1/files/init", json={
            "filename": "versions.txt", "declared_size": len(second), "replace_file_id": fid,
        })
        assert init.status_code == 201
        stream = init.json()["stream_url"]
        assert (await ac.put(stream, content=second)).status_code == 201
        assert (await ac.put(stream, content=second)).status_code == 404
        assert (await ac.get(path + "/download?version=1")).content == first
        assert (await ac.get(path + "/download")).content == second
        usage = (await ac.get("/api/v1/files/storage-usage")).json()
        assert usage["used_bytes"] == len(first) + len(second)
        assert sum(c["bytes"] for c in usage["categories"]) == usage["used_bytes"]
        assert (await ac.delete(path)).status_code == 200
        assert (await ac.get(path + "/download")).status_code in (403, 404)
        assert (await ac.post(path + "/restore")).status_code == 200
        assert (await ac.get(path + "/download")).content == second
        assert (await ac.delete(path)).status_code == 200
        assert (await ac.delete("/api/v1/files/trash/empty")).status_code == 200
        assert (await ac.get("/api/v1/files/storage-usage")).json()["used_bytes"] == 0


@pytest.mark.asyncio
async def test_parallel_uploads_respect_quota(cleanup_users):
    user, cookies, csrf = await _create_and_login(UserRole.USER, "parallel")
    cleanup_users.append(user.id)
    body = b"only one upload should fit"
    async with async_session_maker() as db:
        await db.execute(update(User).where(User.id == user.id).values(storage_quota_bytes=len(body)))
        await db.commit()
    async with httpx.AsyncClient(base_url=BASE_URL, cookies=cookies, headers={"X-CSRF-Token": csrf}) as ac:
        urls = []
        for i in range(3):
            init = await ac.post("/api/v1/files/init", json={"filename": f"parallel{i}.txt", "declared_size": len(body)})
            assert init.status_code == 201
            urls.append(init.json()["stream_url"])
        responses = await asyncio.gather(*(ac.put(url, content=body) for url in urls))
        assert sorted(r.status_code for r in responses) == [201, 413, 413]
        assert len((await ac.get("/api/v1/files")).json()) == 1
