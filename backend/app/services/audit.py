"""Tamper-evident hash-chained audit logging.

Every audit row stores `prev_hash` (the previous entry's `entry_hash`) and
computes `entry_hash = SHA-256(prev_hash || canonical_json(row_fields))`.
A PostgreSQL transaction advisory lock guarantees strictly linear ordering
even when many requests write simultaneously.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AuditLog

GENESIS_HASH = "0" * 64
_AUDIT_LOCK_ID = 98421007  # Fixed constant for pg_advisory_xact_lock

# Keys stripped defensively from audit details before storage
_REDACTED_KEYS = frozenset(
    {
        "password",
        "current_password",
        "new_password",
        "token",
        "raw_token",
        "secret",
        "totp_secret",
        "code",
        "recovery_code",
        "cookie",
        "authorization",
    }
)


def sanitize_details(details: dict[str, Any] | None) -> dict[str, Any] | None:
    if not details:
        return None
    cleaned: dict[str, Any] = {}
    for k, v in details.items():
        if k.lower() in _REDACTED_KEYS:
            cleaned[k] = "[REDACTED]"
        elif isinstance(v, dict):
            cleaned[k] = sanitize_details(v)
        else:
            cleaned[k] = v
    return cleaned


def compute_entry_hash(
    prev_hash: str,
    seq: int,
    created_at_iso: str,
    actor_id: str | None,
    actor_email: str | None,
    action: str,
    resource_type: str | None,
    resource_id: str | None,
    ip_address: str | None,
    result: str,
    details_json: dict[str, Any] | None,
) -> str:
    payload = {
        "seq": seq,
        "created_at": created_at_iso,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "ip_address": ip_address,
        "result": result,
        "details_json": details_json,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{prev_hash}:{canonical}".encode("utf-8")).hexdigest()


async def record_audit(
    db: AsyncSession,
    *,
    action: str,
    result: str,
    actor_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a hash-chained audit entry in the caller's transaction."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:lid)"), {"lid": _AUDIT_LOCK_ID})

    last_row = (
        await db.execute(select(AuditLog.seq, AuditLog.entry_hash).order_by(desc(AuditLog.seq)).limit(1))
    ).first()

    if last_row is None:
        next_seq = 1
        prev_hash = GENESIS_HASH
    else:
        next_seq = int(last_row.seq) + 1
        prev_hash = str(last_row.entry_hash)

    created_at = datetime.now(timezone.utc).replace(microsecond=0)
    clean_details = sanitize_details(details)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        seq=next_seq,
        created_at_iso=created_at.isoformat(),
        actor_id=str(actor_id) if actor_id else None,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        result=result,
        details_json=clean_details,
    )

    row = AuditLog(
        id=uuid.uuid4(),
        seq=next_seq,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        ip_address=ip_address,
        user_agent=(user_agent[:500] if user_agent else None),
        result=result,
        details_json=clean_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(row)
    return row


async def verify_audit_chain(db: AsyncSession) -> dict[str, Any]:
    """Recompute every entry hash from seq=1 to verify tamper-evidence."""
    rows = (await db.execute(select(AuditLog).order_by(AuditLog.seq.asc()))).scalars().all()
    expected_prev = GENESIS_HASH
    expected_seq = 1

    for row in rows:
        if row.seq != expected_seq:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at_seq": row.seq,
                "reason": f"Sequence gap: expected {expected_seq}, got {row.seq}",
            }
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at_seq": row.seq,
                "reason": "prev_hash mismatch (previous row modified or removed)",
            }
        created_iso = row.created_at.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        recomputed = compute_entry_hash(
            prev_hash=row.prev_hash,
            seq=row.seq,
            created_at_iso=created_iso,
            actor_id=str(row.actor_id) if row.actor_id else None,
            actor_email=row.actor_email,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            ip_address=row.ip_address,
            result=row.result,
            details_json=row.details_json,
        )
        if recomputed != row.entry_hash:
            return {
                "valid": False,
                "checked": expected_seq - 1,
                "broken_at_seq": row.seq,
                "reason": "entry_hash mismatch (row content tampered)",
            }
        expected_prev = row.entry_hash
        expected_seq += 1

    return {
        "valid": True,
        "checked": len(rows),
        "head_hash": expected_prev if rows else GENESIS_HASH,
    }
