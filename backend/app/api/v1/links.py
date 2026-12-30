"""Temporary download links API (authenticated management + public token access).

Security guarantees:
- Token is 32 cryptographically random bytes (256-bit entropy); only SHA-256 hash stored.
- Raw token is NEVER logged (redacted by both FastAPI and Caddy middleware).
- max_downloads (including one-time links) is enforced atomically in PostgreSQL
  using a conditional UPDATE so simultaneous requests cannot exceed the limit.
- Optional Argon2id password + optional allowed recipient email OTP.
- Automatically stops working if revoked, expired, file trashed/deleted, or owner disabled.
"""

from __future__ import annotations

import hmac
import io
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import qrcode
import qrcode.image.svg
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, EmailStr, Field
from redis.asyncio import Redis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_client_ip, get_current_auth, get_master_key, get_redis
from app.core.config import get_settings
from app.core.crypto import MasterKeyManager, generate_opaque_token, hash_token
from app.core.mail import send_email
from app.core.rate_limit import check_rate_limit
from app.core.security import hash_password, verify_password
from app.db.session import get_db
from app.models import (
    AuthToken,
    AuthTokenPurpose,
    FileRecord,
    FileStatus,
    FileVersion,
    Notification,
    ShareLink,
    SystemSetting,
    User,
)
from app.schemas.auth import MessageResponse
from app.services.alerts import raise_security_alert
from app.services.audit import record_audit
from app.services.file_pipeline import (
    IntegrityFailureError,
    iter_decrypted_chunks,
    verify_encrypted_blob_integrity,
)
from app.services.rbac import resolve_file_access

router = APIRouter(prefix="/api/v1", tags=["Temporary Download Links"])

PRESET_MINUTES = {
    "10m": 10,
    "1h": 60,
    "1d": 24 * 60,
    "7d": 7 * 24 * 60,
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _content_disposition(filename: str) -> str:
    safe_ascii = filename.encode("ascii", errors="ignore").decode("ascii").replace('"', "_") or "download"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{safe_ascii}\"; filename*=UTF-8''{encoded}"


def _render_qr_svg(data: str) -> str:
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


async def _get_max_expiry_days(db: AsyncSession) -> int:
    s = get_settings()
    row = (
        await db.execute(select(SystemSetting).where(SystemSetting.key == "max_link_expiry_days"))
    ).scalar_one_or_none()
    if row and isinstance(row.value_json, dict) and "value" in row.value_json:
        return int(row.value_json["value"])
    return s.max_link_expiry_days


def _decrypt_filename(mk: MasterKeyManager, file_rec: FileRecord) -> str:
    try:
        return mk.decrypt_text(file_rec.encrypted_filename, f"file-name:{file_rec.id}".encode())
    except Exception:
        return "download"


class CreateLinkRequest(BaseModel):
    file_id: uuid.UUID
    label: str | None = Field(default=None, max_length=120)
    preset: str | None = Field(default=None, pattern="^(10m|1h|1d|7d|custom)$")
    expires_in_minutes: int | None = Field(default=None, ge=1)
    max_downloads: int | None = Field(default=None, ge=1, le=10000)
    password: str | None = Field(default=None, min_length=4, max_length=128)
    allowed_email: EmailStr | None = None


class PublicLinkAccessRequest(BaseModel):
    password: str | None = Field(default=None, max_length=128)
    email_otp: str | None = Field(default=None, max_length=16)


class PublicLinkOtpRequest(BaseModel):
    email: EmailStr


# ==================== OWNER LINK MANAGEMENT ====================


@router.get("/links")
async def list_my_links(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    rows = (
        await db.execute(
            select(ShareLink, FileRecord)
            .join(FileRecord, FileRecord.id == ShareLink.file_id)
            .where(ShareLink.created_by == auth.user.id)
            .order_by(ShareLink.created_at.desc())
        )
    ).all()
    unavailable = set()
    for file in {record.id: record for _, record in rows}.values():
        access = await resolve_file_access(db, auth.user, file)
        if not (access.can_share and access.can_download) or file.status != FileStatus.AVAILABLE:
            unavailable.add(file.id)
    now = _utcnow()
    return [
        {
            "id": str(link.id),
            "file_id": str(link.file_id),
            "filename": "Unavailable file" if frec.id in unavailable else _decrypt_filename(mk, frec),
            "is_unavailable": frec.id in unavailable,
            "label": link.label,
            "expires_at": link.expires_at.isoformat(),
            "is_expired": link.expires_at <= now,
            "is_revoked": link.revoked_at is not None,
            "is_exhausted": (
                link.max_downloads is not None and link.download_count >= link.max_downloads
            ),
            "download_count": link.download_count,
            "max_downloads": link.max_downloads,
            "has_password": link.password_hash is not None,
            "allowed_email": link.allowed_email,
            "last_accessed_at": link.last_accessed_at.isoformat() if link.last_accessed_at else None,
            "created_at": link.created_at.isoformat(),
        }
        for link, frec in rows
    ]


@router.post("/links", status_code=status.HTTP_201_CREATED)
async def create_link(
    payload: CreateLinkRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    file_rec = (
        await db.execute(select(FileRecord).where(FileRecord.id == payload.file_id))
    ).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE or file_rec.trashed_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    access = await resolve_file_access(db, auth.user, file_rec)
    if not (access.can_share and access.can_download):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to create links for this file.",
        )

    max_days = await _get_max_expiry_days(db)
    max_minutes = max_days * 24 * 60

    if payload.preset and payload.preset in PRESET_MINUTES:
        minutes = PRESET_MINUTES[payload.preset]
    elif payload.expires_in_minutes is not None:
        minutes = payload.expires_in_minutes
    else:
        minutes = 60  # default 1 hour

    if minutes > max_minutes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Expiry cannot exceed maximum of {max_days} days.",
        )

    now = _utcnow()
    expires_at = now + timedelta(minutes=minutes)
    raw_token = generate_opaque_token(32)  # 256-bit cryptographically random token
    settings = get_settings()
    share_url = f"{settings.public_base_url}/s/{raw_token}"

    link = ShareLink(
        id=uuid.uuid4(),
        file_id=file_rec.id,
        created_by=auth.user.id,
        token_hash=hash_token(raw_token),
        label=(payload.label.strip() if payload.label else None),
        expires_at=expires_at,
        max_downloads=payload.max_downloads,
        download_count=0,
        password_hash=(hash_password(payload.password) if payload.password else None),
        allowed_email=(str(payload.allowed_email).strip().lower() if payload.allowed_email else None),
    )
    db.add(link)

    await record_audit(
        db,
        action="link.created",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="share_link",
        resource_id=str(link.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={
            "file_id": str(file_rec.id),
            "expires_at": expires_at.isoformat(),
            "max_downloads": payload.max_downloads,
            "has_password": payload.password is not None,
            "has_allowed_email": payload.allowed_email is not None,
        },
    )
    await db.commit()

    return {
        "id": str(link.id),
        "token": raw_token,  # Returned ONLY once on creation! Never stored in plaintext.
        "url": share_url,
        "qr_svg": _render_qr_svg(share_url),
        "expires_at": expires_at.isoformat(),
        "max_downloads": payload.max_downloads,
        "has_password": link.password_hash is not None,
        "allowed_email": link.allowed_email,
    }


@router.delete("/links/{link_id}", response_model=MessageResponse)
async def revoke_link(
    link_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    link = (
        await db.execute(
            select(ShareLink).where(
                ShareLink.id == link_id,
                ShareLink.created_by == auth.user.id,
                ShareLink.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if link is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link not found.")

    link.revoked_at = _utcnow()
    await record_audit(
        db,
        action="link.revoked",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="share_link",
        resource_id=str(link_id),
        ip_address=get_client_ip(request),
    )
    await db.commit()
    return MessageResponse(message="Download link revoked.")


# ==================== PUBLIC TEMPORARY LINK ACCESS ====================


async def _load_active_link(
    db: AsyncSession, raw_token: str
) -> tuple[ShareLink, FileRecord, User]:
    tok_hash = hash_token(raw_token)
    row = (
        await db.execute(
            select(ShareLink, FileRecord, User)
            .join(FileRecord, FileRecord.id == ShareLink.file_id)
            .join(User, User.id == FileRecord.owner_id)
            .where(ShareLink.token_hash == tok_hash)
        )
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link is invalid or expired.")

    link, file_rec, owner = row
    now = _utcnow()
    if link.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="This link has been revoked.")
    if link.expires_at <= now:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="This link has expired.")
    if link.max_downloads is not None and link.download_count >= link.max_downloads:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Download limit reached.")
    if file_rec.status != FileStatus.AVAILABLE or file_rec.trashed_at is not None:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="This file is no longer available.")
    if not owner.is_active:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="This link is no longer active.")
    creator = owner if link.created_by == owner.id else await db.get(User, link.created_by)
    access = await resolve_file_access(db, creator, file_rec) if creator else None
    if not access or not (access.can_share and access.can_download):
        raise HTTPException(status_code=410, detail="This link is no longer active.")
    return link, file_rec, owner


@router.get("/public/links/{token}")
async def inspect_public_link(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"publink:ip:{ip}", limit=30, window_seconds=300)

    link, file_rec, _ = await _load_active_link(db, token)
    return {
        "filename": _decrypt_filename(mk, file_rec),
        "size_bytes": file_rec.size_bytes,
        "mime_type": file_rec.mime_type,
        "is_e2ee": file_rec.is_e2ee,
        "expires_at": link.expires_at.isoformat(),
        "remaining_downloads": (
            max(0, link.max_downloads - link.download_count)
            if link.max_downloads is not None
            else None
        ),
        "requires_password": link.password_hash is not None,
        "requires_email_otp": link.allowed_email is not None,
    }


@router.post("/public/links/{token}/request-otp", response_model=MessageResponse)
async def request_link_email_otp(
    token: str,
    payload: PublicLinkOtpRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"publink_otp:ip:{ip}", limit=10, window_seconds=300)

    link, _, _ = await _load_active_link(db, token)
    if not link.allowed_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email verification not required.")

    await check_rate_limit(redis, f"publink_send:{link.id}", limit=3, window_seconds=600)
    submitted = str(payload.email).strip().lower()
    if hmac.compare_digest(submitted.encode(), link.allowed_email.lower().encode()):
        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        db.add(
            AuthToken(
                id=uuid.uuid4(),
                user_id=None,
                purpose=AuthTokenPurpose.LINK_EMAIL_OTP,
                token_hash=hash_token(f"{link.id}:{otp_code}"),
                target_email=submitted,
                expires_at=_utcnow() + timedelta(minutes=10),
            )
        )
        await db.commit()
        await send_email(
            submitted,
            "VaultShare: Your one-time download code",
            f"Your one-time code to download the shared file is: {otp_code}\n\nThis code expires in 10 minutes.",
        )

    # Identical response to avoid leaking the configured allowed email
    return MessageResponse(message="If your email is authorized for this link, a 6-digit code has been sent.")


@router.post("/public/links/{token}/download")
async def download_via_public_link(
    token: str,
    payload: PublicLinkAccessRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    ip = get_client_ip(request)
    await check_rate_limit(redis, f"publink_dl:ip:{ip}", limit=30, window_seconds=300)

    link, file_rec, owner = await _load_active_link(db, token)

    # 1. Verify optional password BEFORE consuming download slot
    if link.password_hash:
        if not payload.password:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Link password required.")
        await check_rate_limit(redis, f"publink_password:{link.id}", limit=15, window_seconds=300)
        ok, _ = verify_password(link.password_hash, payload.password)
        if not ok:
            await record_audit(
                db,
                action="link.download",
                result="denied",
                resource_type="share_link",
                resource_id=str(link.id),
                ip_address=ip,
                details={"reason": "wrong_password"},
            )
            await db.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid link password.")

    # 2. Verify optional recipient email OTP BEFORE consuming download slot
    otp_row: AuthToken | None = None
    if link.allowed_email:
        if not payload.email_otp:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Email verification code required.")
        await check_rate_limit(redis, f"publink_code:{link.id}", limit=10, window_seconds=600)
        otp_hash = hash_token(f"{link.id}:{payload.email_otp.strip()}")
        otp_row = (
            await db.execute(
                select(AuthToken).where(
                    AuthToken.token_hash == otp_hash,
                    AuthToken.purpose == AuthTokenPurpose.LINK_EMAIL_OTP,
                    AuthToken.used_at.is_(None),
                    AuthToken.expires_at > _utcnow(),
                ).with_for_update()
            )
        ).scalar_one_or_none()
        if otp_row is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired email code.")

    # 3. Pre-verify encrypted file integrity (0-byte leak guarantee) BEFORE consuming download slot
    ver = (
        await db.execute(select(FileVersion).where(FileVersion.id == file_rec.current_version_id))
    ).scalar_one_or_none()
    if ver is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File version not found.")

    settings = get_settings()
    try:
        blob_path, dek_handle, blob_aad = verify_encrypted_blob_integrity(
            storage_dir=settings.encrypted_storage_dir,
            mk=mk,
            file_id=file_rec.id,
            version_number=ver.version_number,
            storage_key=ver.storage_key,
            encrypted_dek=ver.encrypted_dek,
            expected_sha256=ver.sha256_digest,
        )
    except IntegrityFailureError as exc:
        await record_audit(
            db,
            action="link.integrity_failed",
            result="error",
            resource_type="share_link",
            resource_id=str(link.id),
            ip_address=ip,
            details={"file_id": str(file_rec.id), "error": str(exc)},
        )
        await raise_security_alert(
            db,
            severity="critical",
            kind="file_integrity_tamper_detected",
            summary=f"Tampered file blocked on public link download (file_id={file_rec.id})",
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="File integrity verification failed.",
        )

    # 4. ATOMIC conditional increment — guarantees race safety even under simultaneous requests!
    now = _utcnow()
    updated_id = (
        await db.execute(
            update(ShareLink)
            .where(
                ShareLink.id == link.id,
                ShareLink.revoked_at.is_(None),
                ShareLink.expires_at > now,
                (ShareLink.max_downloads.is_(None))
                | (ShareLink.download_count < ShareLink.max_downloads),
            )
            .values(download_count=ShareLink.download_count + 1, last_accessed_at=now)
            .returning(ShareLink.id)
        )
    ).scalar_one_or_none()

    if updated_id is None:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Download limit reached or link expired.")

    if otp_row is not None:
        if otp_row.expires_at <= now:
            raise HTTPException(status_code=401, detail="Invalid or expired email code.")
        otp_row.used_at = now

    filename = _decrypt_filename(mk, file_rec)
    db.add(
        Notification(
            id=uuid.uuid4(),
            user_id=owner.id,
            kind="link_downloaded",
            title="Temporary link used",
            message=f"Someone downloaded '{filename}' using your temporary link (IP {ip}).",
        )
    )
    await record_audit(
        db,
        action="link.download",
        result="success",
        resource_type="share_link",
        resource_id=str(link.id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
        details={"file_id": str(file_rec.id), "size_bytes": ver.size_bytes},
    )
    await db.commit()

    await send_email(
        owner.email,
        "VaultShare: Your temporary link was used",
        f"Your temporary download link for '{filename}' was just used from IP {ip}.",
    )

    return StreamingResponse(
        iter_decrypted_chunks(blob_path, dek_handle, blob_aad),
        media_type=ver.mime_type or "application/octet-stream",
        headers={
            "Content-Disposition": _content_disposition(filename),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-File-SHA256": ver.sha256_digest,
        },
    )
