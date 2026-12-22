"""Security alert creation and admin email notification helper."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.mail import send_email
from app.models import Notification, SecurityAlert, User, UserRole


async def raise_security_alert(
    db: AsyncSession,
    *,
    severity: str,
    kind: str,
    summary: str,
    details: dict[str, Any] | None = None,
) -> SecurityAlert:
    alert = SecurityAlert(
        id=uuid.uuid4(),
        severity=severity,
        kind=kind,
        summary=summary[:300],
        details_json=details,
    )
    db.add(alert)

    admins = (
        await db.execute(
            select(User).where(User.role == UserRole.ADMIN, User.is_active.is_(True))
        )
    ).scalars().all()

    for admin in admins:
        db.add(
            Notification(
                id=uuid.uuid4(),
                user_id=admin.id,
                kind="security_alert",
                title=f"[{severity.upper()}] {kind}",
                message=summary,
            )
        )

    await db.flush()

    for admin in admins:
        await send_email(
            admin.email,
            f"[VaultShare Security Alert - {severity.upper()}] {kind}",
            f"{summary}\n\nDetails: {details or {}}",
        )
    return alert
