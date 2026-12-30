"""Deny-by-default RBAC & per-file ACL authorization service.

Simple English rules:
- Auditor: audit logs ONLY — never touches files or teams.
- Admin: manages users/roles/quotas/settings/links/logs — CANNOT read private
  file contents by default (only files explicitly shared with them, or their own).
- Manager: manages members and files of their OWN team(s).
- User: uploads, downloads, edits, shares, deletes own files (+ shared per ACL).
- Viewer: downloads/views ONLY files explicitly shared with them.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    FilePermission,
    FileRecord,
    FileStatus,
    PermissionSubjectType,
    TeamMember,
    TeamMemberRole,
    User,
    UserRole,
)


@dataclass(frozen=True)
class EffectiveFileAccess:
    can_view: bool = False
    can_download: bool = False
    can_edit: bool = False
    can_share: bool = False
    can_delete: bool = False

    @property
    def has_any(self) -> bool:
        return self.can_view or self.can_download or self.can_edit or self.can_share or self.can_delete


DENY_ALL = EffectiveFileAccess()
FULL_ACCESS = EffectiveFileAccess(
    can_view=True, can_download=True, can_edit=True, can_share=True, can_delete=True
)


def can_upload_files(user: User) -> bool:
    """Only User, Manager, and Admin can upload files (Viewer & Auditor cannot)."""
    return user.role in (UserRole.USER, UserRole.MANAGER, UserRole.ADMIN)


async def get_user_team_ids(db: AsyncSession, user_id: uuid.UUID) -> set[uuid.UUID]:
    rows = (
        await db.execute(select(TeamMember.team_id).where(TeamMember.user_id == user_id))
    ).scalars().all()
    return set(rows)


async def is_team_manager(db: AsyncSession, user: User, team_id: uuid.UUID) -> bool:
    if user.role == UserRole.ADMIN:
        return True
    if user.role != UserRole.MANAGER:
        return False
    row = (
        await db.execute(
            select(TeamMember.id).where(
                TeamMember.team_id == team_id,
                TeamMember.user_id == user.id,
                TeamMember.member_role == TeamMemberRole.MANAGER,
            )
        )
    ).scalar_one_or_none()
    return row is not None


async def resolve_file_access(
    db: AsyncSession,
    user: User,
    file_rec: FileRecord,
    *,
    allow_trashed_for_owner: bool = False,
) -> EffectiveFileAccess:
    """Compute effective permissions for `user` on `file_rec` (deny by default)."""
    if not user.is_active:
        return DENY_ALL
    if user.role == UserRole.AUDITOR:
        return DENY_ALL
    if file_rec.status == FileStatus.DELETED:
        return DENY_ALL
    if file_rec.trashed_at is not None and not (
        allow_trashed_for_owner and file_rec.owner_id == user.id
    ):
        return DENY_ALL

    if file_rec.owner_id == user.id and user.role == UserRole.VIEWER:
        return EffectiveFileAccess(can_view=True, can_download=True)

    # Owner has full control over their own file
    if file_rec.owner_id == user.id:
        return FULL_ACCESS

    # Manager of the team that owns the file gets full management of team files
    if file_rec.team_id is not None and user.role == UserRole.MANAGER:
        if await is_team_manager(db, user, file_rec.team_id):
            return FULL_ACCESS

    # Note: Admin intentionally has NO implicit content access to private files!
    team_ids = await get_user_team_ids(db, user.id)
    now = datetime.now(timezone.utc)

    clauses = [
        (FilePermission.subject_type == PermissionSubjectType.USER)
        & (FilePermission.subject_id == user.id)
    ]
    if team_ids:
        clauses.append(
            (FilePermission.subject_type == PermissionSubjectType.TEAM)
            & (FilePermission.subject_id.in_(team_ids))
        )

    perms = (
        await db.execute(
            select(FilePermission).where(
                FilePermission.file_id == file_rec.id,
                FilePermission.revoked_at.is_(None),
                or_(FilePermission.expires_at.is_(None), FilePermission.expires_at > now),
                or_(*clauses),
            )
        )
    ).scalars().all()

    if not perms:
        return DENY_ALL

    can_view = any(p.can_view for p in perms)
    can_download = any(p.can_download for p in perms)
    can_edit = any(p.can_edit for p in perms)
    can_share = any(p.can_share for p in perms)

    # Viewers can ONLY view/download shared files — never edit, share, or delete
    if user.role == UserRole.VIEWER:
        can_edit = False
        can_share = False

    return EffectiveFileAccess(
        can_view=can_view or can_download,
        can_download=can_download,
        can_edit=can_edit,
        can_share=can_share,
        can_delete=False,
    )
