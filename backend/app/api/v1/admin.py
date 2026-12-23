"""Admin-only management endpoints (users, roles, quotas, settings, dashboard, links, alerts).

Privacy guarantee: Admins CANNOT read private file contents or decrypted filenames
of other users through any admin endpoint.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_client_ip, require_roles
from app.core.config import get_settings
from app.db.session import get_db
from app.models import (
    AuditLog,
    FileRecord,
    FileStatus,
    SecurityAlert,
    SessionRecord,
    ShareLink,
    SystemSetting,
    User,
    UserRole,
)
from app.schemas.auth import MessageResponse, UserOut
from app.services.audit import record_audit

router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])
admin_only = require_roles(UserRole.ADMIN)


class UpdateUserAdminRequest(BaseModel):
    role: UserRole | None = None
    is_active: bool | None = None
    storage_quota_bytes: int | None = Field(default=None, ge=0, le=100 * 1024 * 1024 * 1024)


class AdminSettingsRequest(BaseModel):
    max_upload_bytes: int | None = Field(default=None, ge=1024, le=100 * 1024 * 1024)
    default_user_quota_bytes: int | None = Field(default=None, ge=1024 * 1024, le=100 * 1024 * 1024 * 1024)
    max_link_expiry_days: int | None = Field(default=None, ge=1, le=90)
    trash_retention_days: int | None = Field(default=None, ge=1, le=365)


@router.get("/dashboard")
async def admin_dashboard(
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    since_24h = now - timedelta(hours=24)

    total_users = (await db.execute(select(func.count(User.id)))).scalar_one()
    active_users = (
        await db.execute(select(func.count(User.id)).where(User.is_active.is_(True)))
    ).scalar_one()
    total_files = (
        await db.execute(
            select(func.count(FileRecord.id)).where(FileRecord.status == FileStatus.AVAILABLE)
        )
    ).scalar_one()
    total_storage_bytes = (
        await db.execute(select(func.coalesce(func.sum(User.storage_used_bytes), 0)))
    ).scalar_one()
    active_links = (
        await db.execute(
            select(func.count(ShareLink.id)).where(
                ShareLink.revoked_at.is_(None), ShareLink.expires_at > now
            )
        )
    ).scalar_one()
    failed_logins_24h = (
        await db.execute(
            select(func.count(AuditLog.id)).where(
                AuditLog.action == "auth.login",
                AuditLog.result == "denied",
                AuditLog.created_at >= since_24h,
            )
        )
    ).scalar_one()
    downloads_24h = (
        await db.execute(
            select(func.count(AuditLog.id)).where(
                AuditLog.action.in_(["file.download", "link.download"]),
                AuditLog.result == "success",
                AuditLog.created_at >= since_24h,
            )
        )
    ).scalar_one()
    open_alerts = (
        await db.execute(
            select(func.count(SecurityAlert.id)).where(SecurityAlert.resolved_at.is_(None))
        )
    ).scalar_one()

    role_rows = (
        await db.execute(select(User.role, func.count(User.id)).group_by(User.role))
    ).all()
    roles_breakdown = {str(r.value if hasattr(r, "value") else r): int(c) for r, c in role_rows}

    return {
        "total_users": int(total_users),
        "active_users": int(active_users),
        "total_files": int(total_files),
        "total_storage_bytes": int(total_storage_bytes),
        "active_links": int(active_links),
        "failed_logins_24h": int(failed_logins_24h),
        "downloads_24h": int(downloads_24h),
        "open_alerts": int(open_alerts),
        "roles_breakdown": roles_breakdown,
    }


@router.get("/users", response_model=list[UserOut])
async def list_users(
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    users = (await db.execute(select(User).order_by(User.created_at.desc()))).scalars().all()
    return [UserOut.model_validate(u) for u in users]


@router.patch("/users/{user_id}", response_model=UserOut)
async def update_user(
    user_id: uuid.UUID,
    payload: UpdateUserAdminRequest,
    request: Request,
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    target = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    # Rule: Users (including Admins) can NEVER change their own role or disable themselves
    if target.id == auth.user.id:
        if payload.role is not None and payload.role != target.role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You cannot change your own role.",
            )
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You cannot disable your own account.",
            )

    # Prevent leaving the system with zero active admins
    demoting_or_disabling_admin = target.role == UserRole.ADMIN and (
        (payload.role is not None and payload.role != UserRole.ADMIN)
        or (payload.is_active is False)
    )
    if demoting_or_disabling_admin:
        active_admins = (
            await db.execute(
                select(func.count(User.id)).where(
                    User.role == UserRole.ADMIN, User.is_active.is_(True)
                )
            )
        ).scalar_one()
        if int(active_admins) <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot remove or disable the last active administrator.",
            )

    changes: dict = {}
    if payload.role is not None and payload.role != target.role:
        changes["role"] = {"from": target.role.value, "to": payload.role.value}
        target.role = payload.role
    if payload.is_active is not None and payload.is_active != target.is_active:
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
        target.is_active = payload.is_active
        if not payload.is_active:
            # Immediately revoke all sessions of disabled user
            await db.execute(
                update(SessionRecord)
                .where(SessionRecord.user_id == target.id, SessionRecord.revoked_at.is_(None))
                .values(revoked_at=datetime.now(timezone.utc))
            )
    if payload.storage_quota_bytes is not None:
        changes["storage_quota_bytes"] = {
            "from": target.storage_quota_bytes,
            "to": payload.storage_quota_bytes,
        }
        target.storage_quota_bytes = payload.storage_quota_bytes

    await record_audit(
        db,
        action="admin.user_updated",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="user",
        resource_id=str(target.id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details=changes,
    )
    await db.commit()
    await db.refresh(target)
    return UserOut.model_validate(target)


@router.get("/settings")
async def get_system_settings(
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    s = get_settings()
    defaults = {
        "max_upload_bytes": s.max_upload_bytes,
        "default_user_quota_bytes": s.default_user_quota_bytes,
        "max_link_expiry_days": s.max_link_expiry_days,
        "trash_retention_days": s.trash_retention_days,
    }
    rows = (await db.execute(select(SystemSetting))).scalars().all()
    for row in rows:
        if row.key in defaults and isinstance(row.value_json, dict) and "value" in row.value_json:
            defaults[row.key] = row.value_json["value"]
    return defaults


@router.patch("/settings")
async def update_system_settings(
    payload: AdminSettingsRequest,
    request: Request,
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    updates = payload.model_dump(exclude_none=True)
    now = datetime.now(timezone.utc)
    for k, v in updates.items():
        existing = (
            await db.execute(select(SystemSetting).where(SystemSetting.key == k))
        ).scalar_one_or_none()
        if existing:
            existing.value_json = {"value": v}
            existing.updated_at = now
            existing.updated_by = auth.user.id
        else:
            db.add(
                SystemSetting(
                    key=k, value_json={"value": v}, updated_at=now, updated_by=auth.user.id
                )
            )
    await record_audit(
        db,
        action="admin.settings_updated",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="settings",
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details=updates,
    )
    await db.commit()
    return await get_system_settings(auth, db)


@router.get("/links")
async def list_all_links_metadata(
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    """Metadata-only link list for Admins (no tokens, no decrypted filenames)."""
    rows = (
        await db.execute(
            select(ShareLink, User.email)
            .join(User, User.id == ShareLink.created_by)
            .order_by(ShareLink.created_at.desc())
            .limit(200)
        )
    ).all()
    now = datetime.now(timezone.utc)
    return [
        {
            "id": str(link.id),
            "file_id": str(link.file_id),
            "owner_email": owner_email,
            "label": link.label,
            "expires_at": link.expires_at.isoformat(),
            "is_expired": link.expires_at <= now,
            "is_revoked": link.revoked_at is not None,
            "download_count": link.download_count,
            "max_downloads": link.max_downloads,
            "has_password": link.password_hash is not None,
            "allowed_email": link.allowed_email,
            "created_at": link.created_at.isoformat(),
        }
        for link, owner_email in rows
    ]


@router.post("/links/{link_id}/disable", response_model=MessageResponse)
async def disable_link(
    link_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    link = (await db.execute(select(ShareLink).where(ShareLink.id == link_id))).scalar_one_or_none()
    if link is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link not found.")
    link.revoked_at = datetime.now(timezone.utc)
    await record_audit(
        db,
        action="admin.link_disabled",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="share_link",
        resource_id=str(link_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Share link disabled.")


@router.get("/alerts")
async def list_alerts(
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    alerts = (
        await db.execute(select(SecurityAlert).order_by(SecurityAlert.created_at.desc()).limit(100))
    ).scalars().all()
    return [
        {
            "id": str(a.id),
            "severity": a.severity,
            "kind": a.kind,
            "summary": a.summary,
            "details": a.details_json,
            "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None,
            "created_at": a.created_at.isoformat(),
        }
        for a in alerts
    ]


@router.post("/alerts/{alert_id}/resolve", response_model=MessageResponse)
async def resolve_alert(
    alert_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(admin_only),
    db: AsyncSession = Depends(get_db),
):
    alert = (
        await db.execute(select(SecurityAlert).where(SecurityAlert.id == alert_id))
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.resolved_at = datetime.now(timezone.utc)
    alert.resolved_by = auth.user.id
    await record_audit(
        db,
        action="admin.alert_resolved",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="security_alert",
        resource_id=str(alert_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message="Security alert resolved.")
