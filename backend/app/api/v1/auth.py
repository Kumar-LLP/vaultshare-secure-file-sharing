"""Authentication, session, email verification, password reset, and TOTP 2FA endpoints."""

from __future__ import annotations

import io
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pyotp
import qrcode
import qrcode.image.svg
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_client_ip, get_current_auth, get_master_key, get_redis
from app.core.config import get_settings
from app.core.crypto import MasterKeyManager, generate_opaque_token, hash_token
from app.core.mail import send_email
from app.core.rate_limit import check_rate_limit, increment_window_counter, reset_counter
from app.core.security import (
    dummy_verify,
    hash_password,
    validate_password_policy,
    verify_password,
)
from app.db.session import get_db
from app.models import AuthToken, AuthTokenPurpose, RecoveryCode, SessionRecord, User, UserRole
from app.schemas.auth import (
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    MessageResponse,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SessionOut,
    TwoFAConfirmRequest,
    TwoFAConfirmResponse,
    TwoFADisableRequest,
    TwoFASetupRequest,
    TwoFASetupResponse,
    TwoFAVerifyRequest,
    UserOut,
    VerifyEmailRequest,
)
from app.services.alerts import raise_security_alert
from app.services.audit import record_audit

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

INVALID_LOGIN_MSG = "Invalid email or password."
MFA_CHALLENGE_TTL_SECONDS = 300


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _render_qr_svg(data: str) -> str:
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def _generate_recovery_codes(count: int = 10) -> list[str]:
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(5).upper()  # 10 hex chars -> XXXXX-XXXXX
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def _normalize_recovery_code(code: str) -> str:
    return code.strip().upper().replace(" ", "").replace("-", "")


def _hash_recovery_code(code: str) -> str:
    return hash_token(_normalize_recovery_code(code))


def _set_session_cookies(response: Response, raw_session: str, raw_csrf: str) -> None:
    settings = get_settings()
    max_age = settings.session_ttl_hours * 3600
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_session,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=raw_csrf,
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=max_age,
        path="/",
    )


def _clear_session_cookies(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    response.delete_cookie(key=settings.csrf_cookie_name, path="/")


async def _create_session(
    db: AsyncSession,
    user: User,
    request: Request,
    response: Response,
) -> str:
    settings = get_settings()
    now = _utcnow()
    raw_session = generate_opaque_token(32)
    raw_csrf = generate_opaque_token(32)
    sess = SessionRecord(
        id=uuid.uuid4(),
        user_id=user.id,
        token_hash=hash_token(raw_session),
        csrf_token_hash=hash_token(raw_csrf),
        user_agent=(request.headers.get("User-Agent") or "")[:500],
        ip_address=get_client_ip(request),
        expires_at=now + timedelta(hours=settings.session_ttl_hours),
        last_active_at=now,
    )
    db.add(sess)
    _set_session_cookies(response, raw_session, raw_csrf)
    return raw_csrf


async def _create_auth_token(
    db: AsyncSession,
    user_id: uuid.UUID,
    purpose: AuthTokenPurpose,
    ttl: timedelta,
    target_email: str | None = None,
) -> str:
    # Invalidate older unused tokens of the same purpose for this user
    await db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user_id,
            AuthToken.purpose == purpose,
            AuthToken.used_at.is_(None),
        )
        .values(used_at=_utcnow())
    )
    raw = generate_opaque_token(32)
    db.add(
        AuthToken(
            id=uuid.uuid4(),
            user_id=user_id,
            purpose=purpose,
            token_hash=hash_token(raw),
            target_email=target_email,
            expires_at=_utcnow() + ttl,
        )
    )
    return raw


async def _issue_mfa_challenge(redis: Redis, user_id: uuid.UUID, mode: str) -> str:
    raw = generate_opaque_token(32)
    payload = json.dumps({"user_id": str(user_id), "mode": mode})
    await redis.set(f"mfa:{hash_token(raw)}", payload, ex=MFA_CHALLENGE_TTL_SECONDS)
    return raw


async def _read_mfa_challenge(redis: Redis, raw_token: str) -> dict | None:
    data = await redis.get(f"mfa:{hash_token(raw_token)}")
    if not data:
        return None
    return json.loads(data)


async def _consume_mfa_challenge(redis: Redis, raw_token: str) -> None:
    await redis.delete(f"mfa:{hash_token(raw_token)}")


async def _send_verification_email(email: str, full_name: str, raw_token: str) -> None:
    settings = get_settings()
    link = f"{settings.public_base_url}/verify-email?token={raw_token}"
    await send_email(
        email,
        "Verify your VaultShare email address",
        (
            f"Hello {full_name},\n\n"
            f"Please verify your VaultShare account by opening the link below (valid for 24 hours):\n"
            f"{link}\n\n"
            f"Verification token: {raw_token}\n\n"
            f"If you did not create this account, you can safely ignore this email."
        ),
    )


async def _send_reset_email(email: str, full_name: str, raw_token: str) -> None:
    settings = get_settings()
    link = f"{settings.public_base_url}/reset-password?token={raw_token}"
    await send_email(
        email,
        "Reset your VaultShare password",
        (
            f"Hello {full_name},\n\n"
            f"A password reset was requested for your VaultShare account. "
            f"This single-use link expires in 30 minutes:\n"
            f"{link}\n\n"
            f"Reset token: {raw_token}\n\n"
            f"If you did not request this, ignore this email."
        ),
    )


@router.post("/register", response_model=MessageResponse, status_code=status.HTTP_202_ACCEPTED)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"register:ip:{ip}", limit=10, window_seconds=3600)

    email = _normalize_email(payload.email)
    pw_errors = validate_password_policy(payload.password, email=email, full_name=payload.full_name)
    if pw_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pw_errors))

    settings = get_settings()
    existing = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is None:
        user = User(
            id=uuid.uuid4(),
            email=email,
            full_name=payload.full_name.strip(),
            password_hash=hash_password(payload.password),
            role=UserRole.USER,  # Self-registration is always standard USER
            is_active=True,
            storage_quota_bytes=settings.default_user_quota_bytes,
            password_changed_at=_utcnow(),
        )
        db.add(user)
        await db.flush()
        raw_token = await _create_auth_token(
            db, user.id, AuthTokenPurpose.VERIFY_EMAIL, timedelta(hours=24), target_email=email
        )
        await record_audit(
            db,
            action="auth.register",
            result="success",
            actor_id=user.id,
            actor_email=email,
            resource_type="user",
            resource_id=str(user.id),
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        await _send_verification_email(email, user.full_name, raw_token)
    else:
        # Equalize Argon2id work and avoid disclosing account existence
        dummy_verify(payload.password)
        await record_audit(
            db,
            action="auth.register",
            result="denied",
            actor_email=email,
            resource_type="user",
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": "duplicate_email_suppressed"},
        )
        await db.commit()

    return MessageResponse(
        message="If the email is eligible, a verification link has been sent."
    )


@router.post("/verify-email", response_model=MessageResponse)
async def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"verify:ip:{ip}", limit=20, window_seconds=900)

    token_h = hash_token(payload.token)
    tok = (
        await db.execute(
            select(AuthToken).where(
                AuthToken.token_hash == token_h,
                AuthToken.purpose == AuthTokenPurpose.VERIFY_EMAIL,
            ).with_for_update()
        )
    ).scalar_one_or_none()

    now = _utcnow()
    if tok is None or tok.used_at is not None or tok.expires_at <= now or tok.user_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification token is invalid or expired.",
        )

    user = (await db.execute(select(User).where(User.id == tok.user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification token is invalid or expired.",
        )

    tok.used_at = now
    user.email_verified_at = now
    await record_audit(
        db,
        action="auth.email_verified",
        result="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Email verified successfully. You can now sign in.")


@router.post("/resend-verification", response_model=MessageResponse, status_code=status.HTTP_202_ACCEPTED)
async def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    ip = get_client_ip(request)
    email = _normalize_email(payload.email)
    await check_rate_limit(redis, f"resend:ip:{ip}", limit=10, window_seconds=900)
    await check_rate_limit(redis, f"resend:email:{email}", limit=3, window_seconds=900)

    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user and user.is_active and user.email_verified_at is None:
        raw_token = await _create_auth_token(
            db, user.id, AuthTokenPurpose.VERIFY_EMAIL, timedelta(hours=24), target_email=email
        )
        await db.commit()
        await _send_verification_email(email, user.full_name, raw_token)

    return MessageResponse(
        message="If an unverified account exists for that email, a new link has been sent."
    )


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    settings = get_settings()
    ip = get_client_ip(request)
    email = _normalize_email(payload.email)

    await check_rate_limit(
        redis,
        f"login:ip:{ip}",
        limit=25,
        window_seconds=300,
        error_detail="Too many login attempts. Please wait and try again.",
    )
    await check_rate_limit(
        redis,
        f"login:email:{email}",
        limit=10,
        window_seconds=300,
        error_detail="Too many login attempts. Please wait and try again.",
    )

    user = (await db.execute(select(User).where(User.email == email).with_for_update())).scalar_one_or_none()
    now = _utcnow()

    if user is None:
        dummy_verify(payload.password)
        await record_audit(
            db,
            action="auth.login",
            result="denied",
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": "invalid_credentials"},
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_LOGIN_MSG)

    if user.locked_until and user.locked_until <= now:
        user.failed_login_count = 0
        user.locked_until = None

    if user.locked_until and user.locked_until > now:
        dummy_verify(payload.password)
        await record_audit(
            db,
            action="auth.login",
            result="denied",
            actor_id=user.id,
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": "account_locked"},
        )
        await db.commit()
        # Same generic error message to prevent account/lockout enumeration
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_LOGIN_MSG)

    valid_pw, needs_rehash = verify_password(user.password_hash, payload.password)
    if not valid_pw or not user.is_active:
        user.failed_login_count += 1
        ip_fails = await increment_window_counter(redis, f"fail_login:ip:{ip}", 300)
        locked_now = False
        if user.failed_login_count >= settings.login_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            locked_now = True

        await record_audit(
            db,
            action="auth.login",
            result="denied",
            actor_id=user.id,
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": "invalid_credentials", "locked": locked_now},
        )
        if locked_now or ip_fails == settings.login_max_attempts:
            await raise_security_alert(
                db,
                severity="high" if locked_now else "medium",
                kind="repeated_failed_logins",
                summary=(
                    f"Account temporarily locked after {user.failed_login_count} failed logins: {email}"
                    if locked_now
                    else f"Repeated failed login attempts detected from IP {ip}"
                ),
                details={"email": email, "ip": ip, "failed_count": user.failed_login_count},
            )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=INVALID_LOGIN_MSG)

    if user.email_verified_at is None:
        await record_audit(
            db,
            action="auth.login",
            result="denied",
            actor_id=user.id,
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": "email_not_verified"},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Please verify your email address before signing in.",
        )

    # Reset failed counters on valid credentials
    user.failed_login_count = 0
    user.locked_until = None
    if needs_rehash:
        user.password_hash = hash_password(payload.password)
    await reset_counter(redis, f"fail_login:ip:{ip}")

    # Enforce 2FA challenge if enabled OR mandatory for Admin
    if user.totp_enabled:
        challenge = await _issue_mfa_challenge(redis, user.id, mode="verify")
        await record_audit(
            db,
            action="auth.login_mfa_challenge",
            result="success",
            actor_id=user.id,
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        return LoginResponse(
            status="mfa_required",
            challenge_token=challenge,
            message="Enter your 6-digit authenticator code or a recovery code.",
        )

    if user.role == UserRole.ADMIN and not user.totp_enabled:
        challenge = await _issue_mfa_challenge(redis, user.id, mode="setup")
        await record_audit(
            db,
            action="auth.admin_mfa_setup_required",
            result="success",
            actor_id=user.id,
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        return LoginResponse(
            status="mfa_setup_required",
            challenge_token=challenge,
            message="Two-factor authentication is required for administrators. Complete setup to continue.",
        )

    raw_csrf = await _create_session(db, user, request, response)
    await record_audit(
        db,
        action="auth.login",
        result="success",
        actor_id=user.id,
        actor_email=email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return LoginResponse(
        status="authenticated",
        user=UserOut.model_validate(user),
        csrf_token=raw_csrf,
    )


async def _resolve_user_for_2fa_setup(
    request: Request,
    challenge_token: str | None,
    db: AsyncSession,
    redis: Redis,
) -> tuple[User, bool]:
    """Return (user, from_challenge)."""
    if challenge_token:
        data = await _read_mfa_challenge(redis, challenge_token)
        if not data or data.get("mode") != "setup":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired 2FA setup challenge.",
            )
        user = (
            await db.execute(select(User).where(User.id == uuid.UUID(data["user_id"])))
        ).scalar_one_or_none()
        if not user or not user.is_active:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account unavailable.")
        return user, True

    auth = await get_current_auth(request, db)
    return auth.user, False


@router.post("/2fa/setup", response_model=TwoFASetupResponse)
async def setup_2fa(
    payload: TwoFASetupRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    user, _ = await _resolve_user_for_2fa_setup(request, payload.challenge_token, db, redis)
    if user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Two-factor authentication is already enabled.",
        )

    secret = pyotp.random_base32()
    user.totp_secret_encrypted = mk.encrypt_text(secret, f"totp-secret:{user.id}".encode())
    otpauth_uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="VaultShare")
    qr_svg = _render_qr_svg(otpauth_uri)
    await db.commit()
    return TwoFASetupResponse(secret=secret, otpauth_uri=otpauth_uri, qr_svg=qr_svg)


@router.post("/2fa/confirm", response_model=TwoFAConfirmResponse)
async def confirm_2fa(
    payload: TwoFAConfirmRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    user, from_challenge = await _resolve_user_for_2fa_setup(
        request, payload.challenge_token, db, redis
    )
    if not user.totp_secret_encrypted:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Start 2FA setup before confirming.",
        )

    secret = mk.decrypt_text(user.totp_secret_encrypted, f"totp-secret:{user.id}".encode())
    totp = pyotp.TOTP(secret)
    if not totp.verify(payload.code.strip().replace(" ", ""), valid_window=1):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid authenticator code.")

    user.totp_enabled = True

    # Replace recovery codes with 10 fresh single-use codes
    existing_codes = (
        await db.execute(select(RecoveryCode).where(RecoveryCode.user_id == user.id))
    ).scalars().all()
    for rc in existing_codes:
        await db.delete(rc)

    plain_codes = _generate_recovery_codes(10)
    for code in plain_codes:
        db.add(RecoveryCode(id=uuid.uuid4(), user_id=user.id, code_hash=_hash_recovery_code(code)))

    csrf_token = None
    if from_challenge and payload.challenge_token:
        await _consume_mfa_challenge(redis, payload.challenge_token)
        csrf_token = await _create_session(db, user, request, response)

    await record_audit(
        db,
        action="auth.2fa_enabled",
        result="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return TwoFAConfirmResponse(
        status="enabled",
        recovery_codes=plain_codes,
        user=UserOut.model_validate(user),
        csrf_token=csrf_token,
    )


@router.post("/2fa/verify", response_model=LoginResponse)
async def verify_2fa(
    payload: TwoFAVerifyRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"2fa:ip:{ip}", limit=15, window_seconds=300)

    data = await _read_mfa_challenge(redis, payload.challenge_token)
    if not data or data.get("mode") != "verify":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired 2FA challenge.",
        )

    user = (
        await db.execute(select(User).where(User.id == uuid.UUID(data["user_id"])))
    ).scalar_one_or_none()
    if not user or not user.is_active or not user.totp_enabled or not user.totp_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid 2FA challenge.")

    submitted = payload.code.strip()
    verified = False
    used_recovery = False

    secret = mk.decrypt_text(user.totp_secret_encrypted, f"totp-secret:{user.id}".encode())
    totp = pyotp.TOTP(secret)
    if totp.verify(submitted.replace(" ", ""), valid_window=1):
        verified = True
    else:
        rc_hash = _hash_recovery_code(submitted)
        rc = (
            await db.execute(
                select(RecoveryCode).where(
                    RecoveryCode.user_id == user.id,
                    RecoveryCode.code_hash == rc_hash,
                    RecoveryCode.used_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if rc is not None:
            rc.used_at = _utcnow()
            verified = True
            used_recovery = True

    if not verified:
        await record_audit(
            db,
            action="auth.2fa_verify",
            result="denied",
            actor_id=user.id,
            actor_email=user.email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid verification code.")

    await _consume_mfa_challenge(redis, payload.challenge_token)
    raw_csrf = await _create_session(db, user, request, response)
    await record_audit(
        db,
        action="auth.login",
        result="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
        details={"mfa": "recovery_code" if used_recovery else "totp"},
    )
    await db.commit()
    return LoginResponse(
        status="authenticated",
        user=UserOut.model_validate(user),
        csrf_token=raw_csrf,
    )


@router.post("/2fa/disable", response_model=MessageResponse)
async def disable_2fa(
    payload: TwoFADisableRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    user = auth.user
    if user.role == UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Two-factor authentication is mandatory for administrators.",
        )
    if not user.totp_enabled or not user.totp_secret_encrypted:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="2FA is not enabled.")

    valid_pw, _ = verify_password(user.password_hash, payload.current_password)
    secret = mk.decrypt_text(user.totp_secret_encrypted, f"totp-secret:{user.id}".encode())
    valid_code = pyotp.TOTP(secret).verify(payload.code.strip().replace(" ", ""), valid_window=1)
    if not valid_pw or not valid_code:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid password or code.")

    user.totp_enabled = False
    user.totp_secret_encrypted = None
    for rc in (
        await db.execute(select(RecoveryCode).where(RecoveryCode.user_id == user.id))
    ).scalars().all():
        await db.delete(rc)

    await record_audit(
        db,
        action="auth.2fa_disabled",
        result="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Two-factor authentication has been disabled.")


@router.get("/me", response_model=UserOut)
async def get_me(auth: AuthContext = Depends(get_current_auth)):
    return UserOut.model_validate(auth.user)


@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    now = _utcnow()
    rows = (
        await db.execute(
            select(SessionRecord)
            .where(
                SessionRecord.user_id == auth.user.id,
                SessionRecord.revoked_at.is_(None),
                SessionRecord.expires_at > now,
            )
            .order_by(SessionRecord.last_active_at.desc())
        )
    ).scalars().all()
    return [
        SessionOut(
            id=r.id,
            user_agent=r.user_agent,
            ip_address=r.ip_address,
            created_at=r.created_at,
            last_active_at=r.last_active_at,
            expires_at=r.expires_at,
            is_current=(r.id == auth.session.id),
        )
        for r in rows
    ]


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
async def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    sess = (
        await db.execute(
            select(SessionRecord).where(
                SessionRecord.id == session_id,
                SessionRecord.user_id == auth.user.id,  # anti-IDOR: strictly self-scoped
                SessionRecord.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if sess is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")

    sess.revoked_at = _utcnow()
    if sess.id == auth.session.id:
        _clear_session_cookies(response)
    await record_audit(
        db,
        action="auth.session_revoked",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="session",
        resource_id=str(session_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Session revoked.")


@router.post("/logout", response_model=MessageResponse)
async def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    auth.session.revoked_at = _utcnow()
    _clear_session_cookies(response)
    await record_audit(
        db,
        action="auth.logout",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="session",
        resource_id=str(auth.session.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Signed out successfully.")


@router.post("/logout-all", response_model=MessageResponse)
async def logout_all(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    now = _utcnow()
    await db.execute(
        update(SessionRecord)
        .where(SessionRecord.user_id == auth.user.id, SessionRecord.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    _clear_session_cookies(response)
    await record_audit(
        db,
        action="auth.logout_all",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="user",
        resource_id=str(auth.user.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="All sessions have been signed out.")


@router.post("/change-password", response_model=MessageResponse)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    user = auth.user
    valid_pw, _ = verify_password(user.password_hash, payload.current_password)
    if not valid_pw:
        await record_audit(
            db,
            action="auth.change_password",
            result="denied",
            actor_id=user.id,
            actor_email=user.email,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect.",
        )

    errs = validate_password_policy(
        payload.new_password, email=user.email, full_name=user.full_name
    )
    if errs:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(errs))

    now = _utcnow()
    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = now
    # Revoke all OTHER active sessions
    await db.execute(
        update(SessionRecord)
        .where(
            SessionRecord.user_id == user.id,
            SessionRecord.id != auth.session.id,
            SessionRecord.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    await record_audit(
        db,
        action="auth.change_password",
        result="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Password changed. Other devices have been signed out.")


@router.post("/forgot-password", response_model=MessageResponse, status_code=status.HTTP_202_ACCEPTED)
async def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    ip = get_client_ip(request)
    email = _normalize_email(payload.email)
    await check_rate_limit(redis, f"forgot:ip:{ip}", limit=10, window_seconds=900)
    await check_rate_limit(redis, f"forgot:email:{email}", limit=3, window_seconds=900)

    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user and user.is_active:
        raw_token = await _create_auth_token(
            db, user.id, AuthTokenPurpose.RESET_PASSWORD, timedelta(minutes=30), target_email=email
        )
        await record_audit(
            db,
            action="auth.forgot_password_requested",
            result="success",
            actor_id=user.id,
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        await _send_reset_email(email, user.full_name, raw_token)
    else:
        await record_audit(
            db,
            action="auth.forgot_password_requested",
            result="denied",
            actor_email=email,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": "unknown_or_inactive_suppressed"},
        )
        await db.commit()

    return MessageResponse(
        message="If an account exists for that email, a password reset link has been sent."
    )


@router.post("/reset-password", response_model=MessageResponse)
async def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"reset:ip:{ip}", limit=15, window_seconds=900)

    tok = (
        await db.execute(
            select(AuthToken).where(
                AuthToken.token_hash == hash_token(payload.token),
                AuthToken.purpose == AuthTokenPurpose.RESET_PASSWORD,
            ).with_for_update()
        )
    ).scalar_one_or_none()

    now = _utcnow()
    if tok is None or tok.used_at is not None or tok.expires_at <= now or tok.user_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token is invalid or expired.",
        )

    user = (await db.execute(select(User).where(User.id == tok.user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token is invalid or expired.",
        )

    errs = validate_password_policy(
        payload.new_password, email=user.email, full_name=user.full_name
    )
    if errs:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(errs))

    tok.used_at = now
    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = now
    user.failed_login_count = 0
    user.locked_until = None

    # Revoke ALL existing sessions on password reset
    await db.execute(
        update(SessionRecord)
        .where(SessionRecord.user_id == user.id, SessionRecord.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await record_audit(
        db,
        action="auth.reset_password",
        result="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Password has been reset. You can now sign in.")
