"""Audit log viewer, live hash-chain verification, and safe CSV export (Admin & Auditor only)."""

from __future__ import annotations

import csv
import io
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, require_roles
from app.db.session import get_db
from app.models import AuditLog, UserRole
from app.services.audit import verify_audit_chain

router = APIRouter(prefix="/api/v1/audit", tags=["Audit Logs"])
audit_readers = require_roles(UserRole.ADMIN, UserRole.AUDITOR)


def _csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection (CWE-1236) on CSV export."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _apply_filters(stmt, action: str | None, result: str | None, actor_email: str | None, since: datetime | None, until: datetime | None):
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
    if result:
        stmt = stmt.where(AuditLog.result == result.strip())
    if actor_email:
        stmt = stmt.where(AuditLog.actor_email.ilike(f"%{actor_email.strip()}%"))
    if since:
        stmt = stmt.where(AuditLog.created_at >= since)
    if until:
        stmt = stmt.where(AuditLog.created_at <= until)
    return stmt


@router.get("/logs")
async def list_audit_logs(
    action: str | None = None,
    result: str | None = None,
    actor_email: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(audit_readers),
    db: AsyncSession = Depends(get_db),
):
    stmt = _apply_filters(select(AuditLog), action, result, actor_email, since, until)
    rows = (
        await db.execute(stmt.order_by(desc(AuditLog.seq)).limit(limit).offset(offset))
    ).scalars().all()
    return [
        {
            "seq": r.seq,
            "created_at": r.created_at.isoformat(),
            "actor_email": r.actor_email,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "ip_address": r.ip_address,
            "result": r.result,
            "details": r.details_json,
            "entry_hash": r.entry_hash,
            "prev_hash": r.prev_hash,
        }
        for r in rows
    ]


@router.get("/verify")
async def verify_chain_endpoint(
    auth: AuthContext = Depends(audit_readers),
    db: AsyncSession = Depends(get_db),
):
    return await verify_audit_chain(db)


@router.get("/export")
async def export_audit_csv(
    action: str | None = None,
    result: str | None = None,
    actor_email: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    auth: AuthContext = Depends(audit_readers),
    db: AsyncSession = Depends(get_db),
):
    stmt = _apply_filters(select(AuditLog), action, result, actor_email, since, until)
    rows = (await db.execute(stmt.order_by(desc(AuditLog.seq)).limit(5000))).scalars().all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["seq", "timestamp", "actor_email", "action", "resource_type", "resource_id", "ip_address", "result", "entry_hash"]
    )
    for r in rows:
        writer.writerow(
            [
                r.seq,
                r.created_at.isoformat(),
                _csv_safe(r.actor_email),
                _csv_safe(r.action),
                _csv_safe(r.resource_type),
                _csv_safe(r.resource_id),
                _csv_safe(r.ip_address),
                _csv_safe(r.result),
                r.entry_hash,
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="vaultshare-audit-logs.csv"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
