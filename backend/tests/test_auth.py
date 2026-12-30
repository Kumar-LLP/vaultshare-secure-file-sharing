"""Phase 3 Authentication, CSRF, TOTP 2FA, Lockout & Audit Chain tests.

Run inside the backend container against live PostgreSQL, Redis, and Mailpit:
    docker compose exec backend pytest tests/test_auth.py -v
"""

from __future__ import annotations

import os
import re
import time
import uuid

import httpx
import pyotp
import pytest
import pytest_asyncio
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import hash_password
from app.db.session import async_session_maker
from app.models import User, UserRole
from app.services.audit import verify_audit_chain

BASE_URL = os.getenv("TEST_BASE_URL", "http://backend:8000")
MAILPIT_API = "http://mailpit:8025/api/v1"


def _unique_email(prefix: str = "user") -> str:
    return f"{prefix}.{uuid.uuid4().hex[:10]}@vaultshare-lab.org"


async def _find_latest_mail_token(to_email: str, label: str) -> str:
    """Fetch verification or reset token from Mailpit API for a test email."""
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
                    m = re.search(rf"{re.escape(label)}:\s*(\S+)", text)
                    if m:
                        return m.group(1)
            time.sleep(0.2)
    raise AssertionError(f"Email with '{label}' not found in Mailpit for {to_email}")


@pytest_asyncio.fixture
async def client():
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=15.0) as ac:
        yield ac


@pytest_asyncio.fixture
async def csrf_clear_test_user():
    created_emails: list[str] = []
    yield created_emails
    async with async_session_maker() as db:
        for email in created_emails:
            u = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
            if u:
                await db.delete(u)
        await db.commit()


@pytest.mark.asyncio
async def test_register_weak_and_common_passwords_rejected(client: httpx.AsyncClient):
    email = _unique_email("weak")
    for bad_pw in ["short1!", "password1234", "aaaaaaaaaaaa", f"My{email.split('@')[0]}Pass!99"]:
        r = await client.post(
            "/api/v1/auth/register",
            json={"email": email, "full_name": "Weak Tester", "password": bad_pw},
        )
        assert r.status_code == 400, f"Expected 400 for {bad_pw}, got {r.status_code}"


@pytest.mark.asyncio
async def test_register_verify_login_csrf_sessions_logout_lifecycle(
    client: httpx.AsyncClient, csrf_clear_test_user: list[str]
):
    email = _unique_email("alice")
    pw = "Correct!HorseBattery99"
    csrf_clear_test_user.append(email)

    # 1. Register (202 Accepted)
    r = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Alice Learner", "password": pw},
    )
    assert r.status_code == 202
    reg_msg = r.json()["message"]

    # 2. Duplicate register returns IDENTICAL 202 response (anti-enumeration)
    r_dup = await client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Alice Again", "password": "AnotherStrongPassword!42"},
    )
    assert r_dup.status_code == 202
    assert r_dup.json()["message"] == reg_msg

    # 3. Login before email verification blocked
    r_unv = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r_unv.status_code == 403

    # 4. Wrong password vs unknown account return IDENTICAL 401 message
    r_wrong = await client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword!999"})
    r_ghost = await client.post(
        "/api/v1/auth/login", json={"email": _unique_email("ghost"), "password": "WrongPassword!999"}
    )
    assert r_wrong.status_code == 401 and r_ghost.status_code == 401
    assert r_wrong.json()["detail"] == r_ghost.json()["detail"]

    # 5. Fetch real verification email from Mailpit & verify
    verify_tok = await _find_latest_mail_token(email, "Verification token")
    r_v = await client.post("/api/v1/auth/verify-email", json={"token": verify_tok})
    assert r_v.status_code == 200

    # 6. Single-use token rejected on replay
    r_v2 = await client.post("/api/v1/auth/verify-email", json={"token": verify_tok})
    assert r_v2.status_code == 400

    # 7. Login succeeds and sets HttpOnly session cookie + CSRF cookie
    r_login = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r_login.status_code == 200
    data = r_login.json()
    assert data["status"] == "authenticated"
    assert data["user"]["role"] == "user"
    csrf = data["csrf_token"]

    settings = get_settings()
    # Check raw Set-Cookie header includes HttpOnly & SameSite=lax
    set_cookies = r_login.headers.get_list("set-cookie")
    session_cookie_hdr = next(c for c in set_cookies if c.startswith(f"{settings.session_cookie_name}="))
    assert "httponly" in session_cookie_hdr.lower()
    assert "samesite=lax" in session_cookie_hdr.lower()

    # Over HTTP inside container test client, manually attach cookies for subsequent requests
    cookies = {
        settings.session_cookie_name: r_login.cookies.get(settings.session_cookie_name),
        settings.csrf_cookie_name: r_login.cookies.get(settings.csrf_cookie_name),
    }

    # 8. Authenticated GET /me works
    r_me = await client.get("/api/v1/auth/me", cookies=cookies)
    assert r_me.status_code == 200
    assert r_me.json()["email"] == email

    # 9. Mutating request WITHOUT CSRF header is rejected (403)
    r_no_csrf = await client.post("/api/v1/auth/logout", cookies=cookies)
    assert r_no_csrf.status_code == 403

    # 10. View active sessions
    r_sess = await client.get("/api/v1/auth/sessions", cookies=cookies)
    assert r_sess.status_code == 200
    assert len(r_sess.json()) == 1
    assert r_sess.json()[0]["is_current"] is True

    # 11. Enable TOTP 2FA + verify recovery codes
    r_setup = await client.post(
        "/api/v1/auth/2fa/setup", json={}, cookies=cookies, headers={"X-CSRF-Token": csrf}
    )
    assert r_setup.status_code == 200
    secret = r_setup.json()["secret"]
    assert "<svg" in r_setup.json()["qr_svg"]

    code = pyotp.TOTP(secret).now()
    r_conf = await client.post(
        "/api/v1/auth/2fa/confirm",
        json={"code": code},
        cookies=cookies,
        headers={"X-CSRF-Token": csrf},
    )
    assert r_conf.status_code == 200
    recovery_codes = r_conf.json()["recovery_codes"]
    assert len(recovery_codes) == 10

    # 12. Logout all devices invalidates session
    r_lo = await client.post(
        "/api/v1/auth/logout-all", cookies=cookies, headers={"X-CSRF-Token": csrf}
    )
    assert r_lo.status_code == 200
    r_me_after = await client.get("/api/v1/auth/me", cookies=cookies)
    assert r_me_after.status_code == 401

    # 13. Login again requires MFA, recovery code works ONCE only
    r_mfa = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r_mfa.status_code == 200
    assert r_mfa.json()["status"] == "mfa_required"
    challenge = r_mfa.json()["challenge_token"]

    r_rec = await client.post(
        "/api/v1/auth/2fa/verify", json={"challenge_token": challenge, "code": recovery_codes[0]}
    )
    assert r_rec.status_code == 200
    assert r_rec.json()["status"] == "authenticated"

    # Reusing the same recovery code fails
    r_mfa2 = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    ch2 = r_mfa2.json()["challenge_token"]
    r_rec_replay = await client.post(
        "/api/v1/auth/2fa/verify", json={"challenge_token": ch2, "code": recovery_codes[0]}
    )
    assert r_rec_replay.status_code == 401


@pytest.mark.asyncio
async def test_admin_requires_mandatory_2fa_and_cannot_disable(
    client: httpx.AsyncClient, csrf_clear_test_user: list[str]
):
    email = _unique_email("admin")
    pw = "SuperAdmin!SecureKey99"
    csrf_clear_test_user.append(email)

    async with async_session_maker() as db:
        from datetime import datetime, timezone

        db.add(
            User(
                id=uuid.uuid4(),
                email=email,
                full_name="Root Admin",
                password_hash=hash_password(pw),
                role=UserRole.ADMIN,
                is_active=True,
                email_verified_at=datetime.now(timezone.utc),
                totp_enabled=False,
            )
        )
        await db.commit()

    # Admin login does NOT grant a session — returns mfa_setup_required
    r_login = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r_login.status_code == 200
    body = r_login.json()
    assert body["status"] == "mfa_setup_required"
    settings = get_settings()
    assert settings.session_cookie_name not in r_login.cookies

    challenge = body["challenge_token"]
    r_setup = await client.post("/api/v1/auth/2fa/setup", json={"challenge_token": challenge})
    assert r_setup.status_code == 200
    secret = r_setup.json()["secret"]

    r_conf = await client.post(
        "/api/v1/auth/2fa/confirm",
        json={"challenge_token": challenge, "code": pyotp.TOTP(secret).now()},
    )
    assert r_conf.status_code == 200
    csrf = r_conf.json()["csrf_token"]
    cookies = {
        settings.session_cookie_name: r_conf.cookies.get(settings.session_cookie_name),
        settings.csrf_cookie_name: r_conf.cookies.get(settings.csrf_cookie_name),
    }

    # Admin is blocked from disabling 2FA
    r_dis = await client.post(
        "/api/v1/auth/2fa/disable",
        json={"current_password": pw, "code": pyotp.TOTP(secret).now()},
        cookies=cookies,
        headers={"X-CSRF-Token": csrf},
    )
    assert r_dis.status_code == 403


@pytest.mark.asyncio
async def test_forgot_reset_password_and_lockout_and_audit_chain(
    client: httpx.AsyncClient, csrf_clear_test_user: list[str]
):
    email = _unique_email("locktest")
    pw = "InitialStrong!Pass42"
    new_pw = "RotatedStrong!Pass88"
    csrf_clear_test_user.append(email)

    async with async_session_maker() as db:
        from datetime import datetime, timezone

        db.add(
            User(
                id=uuid.uuid4(),
                email=email,
                full_name="Lockout Tester",
                password_hash=hash_password(pw),
                role=UserRole.USER,
                is_active=True,
                email_verified_at=datetime.now(timezone.utc),
            )
        )
        await db.commit()

    # Brute-force 5 wrong attempts -> triggers temporary lockout + security alert
    for _ in range(5):
        r = await client.post("/api/v1/auth/login", json={"email": email, "password": "BadPassword!123"})
        assert r.status_code == 401

    # Even the RIGHT password now fails while locked (same generic error)
    r_locked = await client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert r_locked.status_code == 401
    assert r_locked.json()["detail"] == "Invalid email or password."

    # Password reset sends single-use token via Mailpit and clears lockout
    r_fp = await client.post("/api/v1/auth/forgot-password", json={"email": email})
    assert r_fp.status_code == 202
    r_fp_ghost = await client.post("/api/v1/auth/forgot-password", json={"email": _unique_email("none")})
    assert r_fp_ghost.status_code == 202
    assert r_fp.json()["message"] == r_fp_ghost.json()["message"]

    reset_tok = await _find_latest_mail_token(email, "Reset token")
    r_rst = await client.post("/api/v1/auth/reset-password", json={"token": reset_tok, "new_password": new_pw})
    assert r_rst.status_code == 200

    # Single-use replay blocked
    r_rst2 = await client.post("/api/v1/auth/reset-password", json={"token": reset_tok, "new_password": new_pw})
    assert r_rst2.status_code == 400

    # Login with new password succeeds
    r_ok = await client.post("/api/v1/auth/login", json={"email": email, "password": new_pw})
    assert r_ok.status_code == 200

    # Audit log hash chain is strictly valid!
    async with async_session_maker() as db:
        chain = await verify_audit_chain(db)
        assert chain["valid"] is True, f"Audit chain broken: {chain}"
        assert chain["checked"] >= 5


@pytest.mark.asyncio
async def test_rate_limit_rejections_do_not_extend_window():
    from fastapi import HTTPException
    from redis.asyncio import from_url
    from app.core.rate_limit import check_rate_limit

    bucket = f"test:{uuid.uuid4()}"
    key = f"rl:{bucket}"
    async with from_url(get_settings().redis_url) as redis:
        seconds, _ = await redis.time()
        await redis.zadd(key, {"previous": seconds - 45})
        try:
            for _ in range(3):
                with pytest.raises(HTTPException) as blocked:
                    await check_rate_limit(redis, bucket, limit=1, window_seconds=60)
                assert blocked.value.status_code == 429
                assert 1 <= int(blocked.value.headers["Retry-After"]) <= 15
            assert await redis.zcard(key) == 1
            await redis.zadd(key, {"previous": seconds - 61})
            await check_rate_limit(redis, bucket, limit=1, window_seconds=60)
        finally:
            await redis.delete(key)
