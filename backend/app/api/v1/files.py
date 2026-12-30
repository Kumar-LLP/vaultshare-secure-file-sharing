"""Encrypted files, versions, folders, trash, storage usage, and sharing ACL APIs."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_client_ip, get_current_auth, get_master_key, get_redis, require_roles
from app.core.config import get_settings
from app.core.crypto import MasterKeyManager
from app.core.magic_bytes import UnsafeFileError, sanitize_filename, validate_extension
from app.core.mail import send_email
from app.core.rate_limit import increment_window_counter
from app.db.session import get_db
from app.models import (
    FilePermission,
    FileRecord,
    FileStatus,
    FileVersion,
    Folder,
    Notification,
    PermissionSubjectType,
    ShareLink,
    SystemSetting,
    Team,
    TeamMember,
    User,
    UserRole,
)
from app.schemas.auth import MessageResponse
from app.services.alerts import raise_security_alert
from app.services.audit import record_audit
from app.services.file_pipeline import (
    IntegrityFailureError,
    UploadRejectedError,
    _safe_unlink,
    iter_decrypted_chunks,
    resolve_storage_path,
    stream_encrypt_and_scan,
    verify_encrypted_blob_integrity,
)
from app.services.rbac import can_upload_files, get_user_team_ids, is_team_manager, resolve_file_access

router = APIRouter(prefix="/api/v1", tags=["Files & Sharing"])

PENDING_UPLOAD_TTL = 600  # 10 min window between /init and /stream


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _content_disposition(filename: str) -> str:
    safe_ascii = filename.encode("ascii", errors="ignore").decode("ascii").replace('"', "_") or "download"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{safe_ascii}\"; filename*=UTF-8''{encoded}"


async def _get_effective_setting(db: AsyncSession, key: str, default: int) -> int:
    row = (await db.execute(select(SystemSetting).where(SystemSetting.key == key))).scalar_one_or_none()
    if row and isinstance(row.value_json, dict) and "value" in row.value_json:
        return int(row.value_json["value"])
    return default


def _decrypt_filename(mk: MasterKeyManager, file_rec: FileRecord) -> str:
    try:
        return mk.decrypt_text(file_rec.encrypted_filename, f"file-name:{file_rec.id}".encode())
    except Exception:
        return "[encrypted-name]"


def _decrypt_folder_name(mk: MasterKeyManager, folder: Folder) -> str:
    try:
        return mk.decrypt_text(folder.name_encrypted, f"folder-name:{folder.id}".encode())
    except Exception:
        return "[encrypted-folder]"


class FolderCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    parent_id: uuid.UUID | None = None


class FileInitRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    declared_size: int = Field(gt=0)
    folder_id: uuid.UUID | None = None
    team_id: uuid.UUID | None = None
    replace_file_id: uuid.UUID | None = None  # Upload a new version of an existing file
    is_e2ee: bool = False
    e2ee_metadata: dict | None = None


class FileUpdateRequest(BaseModel):
    filename: str | None = Field(default=None, min_length=1, max_length=255)
    folder_id: uuid.UUID | None = None


class ShareCreateRequest(BaseModel):
    subject_type: PermissionSubjectType
    subject_id: uuid.UUID
    can_view: bool = True
    can_download: bool = True
    can_edit: bool = False
    can_share: bool = False
    expires_at: datetime | None = None


# ==================== FOLDERS ====================


@router.get("/folders")
async def list_folders(
    auth: AuthContext = Depends(
        require_roles(UserRole.USER, UserRole.MANAGER, UserRole.ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    rows = (
        await db.execute(
            select(Folder)
            .where(Folder.owner_id == auth.user.id, Folder.deleted_at.is_(None))
            .order_by(Folder.created_at.asc())
        )
    ).scalars().all()
    return [
        {
            "id": str(f.id),
            "name": _decrypt_folder_name(mk, f),
            "parent_id": str(f.parent_id) if f.parent_id else None,
            "created_at": f.created_at.isoformat(),
        }
        for f in rows
    ]


@router.post("/folders", status_code=status.HTTP_201_CREATED)
async def create_folder(
    payload: FolderCreateRequest,
    request: Request,
    auth: AuthContext = Depends(
        require_roles(UserRole.USER, UserRole.MANAGER, UserRole.ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    try:
        clean_name = sanitize_filename(payload.name)
    except UnsafeFileError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    if payload.parent_id:
        parent = (
            await db.execute(
                select(Folder).where(
                    Folder.id == payload.parent_id,
                    Folder.owner_id == auth.user.id,
                    Folder.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if parent is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent folder not found.")

    fid = uuid.uuid4()
    folder = Folder(
        id=fid,
        owner_id=auth.user.id,
        parent_id=payload.parent_id,
        name_encrypted=mk.encrypt_text(clean_name, f"folder-name:{fid}".encode()),
        kek_key_id=mk.primary_key_id,
    )
    db.add(folder)
    await record_audit(
        db,
        action="folder.created",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="folder",
        resource_id=str(fid),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return {
        "id": str(fid),
        "name": clean_name,
        "parent_id": str(payload.parent_id) if payload.parent_id else None,
        "created_at": folder.created_at.isoformat(),
    }


@router.delete("/folders/{folder_id}", response_model=MessageResponse)
async def delete_folder(
    folder_id: uuid.UUID,
    auth: AuthContext = Depends(
        require_roles(UserRole.USER, UserRole.MANAGER, UserRole.ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
):
    folder = (
        await db.execute(
            select(Folder).where(
                Folder.id == folder_id,
                Folder.owner_id == auth.user.id,
                Folder.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if folder is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Folder not found.")

    # Move files inside to root rather than silently losing them
    for f in (
        await db.execute(select(FileRecord).where(FileRecord.folder_id == folder_id))
    ).scalars().all():
        f.folder_id = None
    folder.deleted_at = _utcnow()
    await db.commit()
    return MessageResponse(message="Folder removed. Files inside were moved to root.")


# ==================== TWO-STEP ZERO-DISK-SPOOL STREAMING UPLOAD ====================


@router.post("/files/init", status_code=status.HTTP_201_CREATED)
async def init_upload(
    payload: FileInitRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
):
    if not can_upload_files(auth.user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your role does not permit uploading files.",
        )

    settings = get_settings()
    max_upload = await _get_effective_setting(db, "max_upload_bytes", settings.max_upload_bytes)
    if payload.declared_size > max_upload:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size ({max_upload // (1024 * 1024)} MB).",
        )

    try:
        clean_name = sanitize_filename(payload.filename)
        ext, mime_type = validate_extension(clean_name, is_e2ee=payload.is_e2ee)
    except UnsafeFileError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    quota_owner = auth.user
    if payload.replace_file_id:
        existing = (
            await db.execute(select(FileRecord).where(FileRecord.id == payload.replace_file_id))
        ).scalar_one_or_none()
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target file not found.")
        access = await resolve_file_access(db, auth.user, existing)
        if not access.can_edit:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to edit this file.")
        if existing.is_e2ee != payload.is_e2ee:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot mix E2EE and server-encrypted versions on the same file.",
            )

        quota_owner = await db.get(User, existing.owner_id)
        if not quota_owner or not quota_owner.is_active:
            raise HTTPException(status_code=403, detail="File owner is unavailable.")
        if existing.is_e2ee:
            raise HTTPException(status_code=400, detail="Upload browser-encrypted revisions as separate files.")
        if existing.mime_type != mime_type:
            raise HTTPException(status_code=400, detail="New versions must use the original file type.")

    quota_remaining = quota_owner.storage_quota_bytes - quota_owner.storage_used_bytes
    if payload.declared_size > quota_remaining:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Insufficient storage quota for this upload.",
        )

    if payload.folder_id:
        folder = (
            await db.execute(
                select(Folder).where(
                    Folder.id == payload.folder_id,
                    Folder.owner_id == auth.user.id,
                    Folder.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if folder is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Folder not found.")

    if payload.team_id:
        if not await is_team_manager(db, auth.user, payload.team_id):
            team_ids = await get_user_team_ids(db, auth.user.id)
            if payload.team_id not in team_ids:
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this team.")

    upload_id = str(uuid.uuid4())
    meta = {
        "user_id": str(auth.user.id),
        "filename": clean_name,
        "ext": ext,
        "mime_type": mime_type,
        "folder_id": str(payload.folder_id) if payload.folder_id else None,
        "team_id": str(payload.team_id) if payload.team_id else None,
        "replace_file_id": str(payload.replace_file_id) if payload.replace_file_id else None,
        "is_e2ee": payload.is_e2ee,
        "e2ee_metadata": payload.e2ee_metadata,
        "max_bytes": max_upload,
    }
    await redis.set(f"upload:{upload_id}", json.dumps(meta), ex=PENDING_UPLOAD_TTL)
    return {
        "upload_id": upload_id,
        "stream_url": f"/api/v1/files/{upload_id}/stream",
        "expires_in_seconds": PENDING_UPLOAD_TTL,
    }


@router.put("/files/{upload_id}/stream", status_code=status.HTTP_201_CREATED)
async def stream_upload(
    upload_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    if not can_upload_files(auth.user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Upload not permitted.")

    raw_meta = await redis.get(f"upload:{upload_id}")
    if not raw_meta:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload session expired or not found.")
    meta = json.loads(raw_meta)
    if meta["user_id"] != str(auth.user.id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Upload session belongs to another user.")

    # Consume upload session once
    if not await redis.delete(f"upload:{upload_id}"):
        raise HTTPException(status_code=404, detail="Upload session already consumed.")

    settings = get_settings()
    ip = get_client_ip(request)
    is_e2ee = bool(meta["is_e2ee"])
    replace_id = uuid.UUID(meta["replace_file_id"]) if meta["replace_file_id"] else None

    if replace_id:
        file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == replace_id).with_for_update())).scalar_one_or_none()
        if file_rec is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
        access = await resolve_file_access(db, auth.user, file_rec)
        if not access.can_edit:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to edit file.")
        max_ver = (
            await db.execute(
                select(func.coalesce(func.max(FileVersion.version_number), 0)).where(
                    FileVersion.file_id == file_rec.id
                )
            )
        ).scalar_one()
        next_version = int(max_ver) + 1
        target_file_id = file_rec.id
    else:
        file_rec = None
        next_version = 1
        target_file_id = uuid.uuid4()

    owner_id = file_rec.owner_id if file_rec else auth.user.id
    owner = await db.get(User, owner_id)
    if not owner or not owner.is_active:
        raise HTTPException(status_code=403, detail="File owner is unavailable.")
    quota_remaining = max(0, owner.storage_quota_bytes - owner.storage_used_bytes)

    try:
        enc_result = await stream_encrypt_and_scan(
            request,
            settings=settings,
            mk=mk,
            file_id=target_file_id,
            version_number=next_version,
            ext=meta["ext"],
            max_bytes=int(meta["max_bytes"]),
            quota_remaining_bytes=quota_remaining,
            is_e2ee=is_e2ee,
        )
    except UploadRejectedError as exc:
        await record_audit(
            db,
            action="file.upload",
            result="denied",
            actor_id=auth.user.id,
            actor_email=auth.user.email,
            resource_type="file",
            resource_id=str(target_file_id),
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"reason": exc.kind},
        )
        if exc.kind.startswith("malware:"):
            await raise_security_alert(
                db,
                severity="high",
                kind="malware_upload_blocked",
                summary=f"ClamAV blocked malicious upload from {auth.user.email}: {exc.kind}",
                details={"user_email": auth.user.email, "ip": ip, "signature": exc.kind},
            )
        await db.commit()
        raise HTTPException(status_code=exc.status_code, detail=exc.message)

    # Reserve the actual streamed bytes in the same transaction as the version.
    # Concurrent writers recheck the condition after the previous writer commits.
    reserved = await db.scalar(
        update(User)
        .where(
            User.id == owner_id, User.is_active.is_(True),
            User.storage_used_bytes + enc_result.size_bytes <= User.storage_quota_bytes,
        )
        .values(storage_used_bytes=User.storage_used_bytes + enc_result.size_bytes)
        .returning(User.id)
    )
    if reserved is None:
        if not _safe_unlink(resolve_storage_path(settings.encrypted_storage_dir, enc_result.storage_key)):
            raise BlobDeleteError()
        raise HTTPException(status_code=413, detail="Insufficient storage quota for this upload.")

    ver_id = uuid.uuid4()
    if file_rec is None:
        file_rec = FileRecord(
            id=target_file_id,
            owner_id=auth.user.id,
            team_id=uuid.UUID(meta["team_id"]) if meta["team_id"] else None,
            folder_id=uuid.UUID(meta["folder_id"]) if meta["folder_id"] else None,
            encrypted_filename=mk.encrypt_text(meta["filename"], f"file-name:{target_file_id}".encode()),
            kek_key_id=mk.primary_key_id,
            mime_type=meta["mime_type"],
            size_bytes=enc_result.size_bytes,
            is_e2ee=is_e2ee,
            e2ee_metadata=meta["e2ee_metadata"],
            status=FileStatus.AVAILABLE,
            current_version_id=ver_id,
        )
        db.add(file_rec)
        await db.flush()
    else:
        file_rec.size_bytes = enc_result.size_bytes
        file_rec.current_version_id = ver_id
        file_rec.updated_at = _utcnow()

    version = FileVersion(
        id=ver_id,
        file_id=target_file_id,
        version_number=next_version,
        storage_key=enc_result.storage_key,
        encrypted_dek=enc_result.encrypted_dek,
        kek_key_id=enc_result.kek_key_id,
        sha256_digest=enc_result.sha256_digest,
        size_bytes=enc_result.size_bytes,
        mime_type=meta["mime_type"],
        scan_status=enc_result.scan_status,
        uploaded_by=auth.user.id,
    )
    db.add(version)

    await record_audit(
        db,
        action="file.upload" if next_version == 1 else "file.version_uploaded",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(target_file_id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
        details={
            "version": next_version,
            "size_bytes": enc_result.size_bytes,
            "mime_type": meta["mime_type"],
            "scan_status": enc_result.scan_status,
            "is_e2ee": is_e2ee,
        },
    )
    await db.commit()

    return {
        "id": str(file_rec.id),
        "filename": meta["filename"],
        "mime_type": file_rec.mime_type,
        "size_bytes": enc_result.size_bytes,
        "sha256_digest": enc_result.sha256_digest,
        "version_number": next_version,
        "scan_status": enc_result.scan_status,
        "is_e2ee": is_e2ee,
    }


# ==================== LIST, METADATA, STORAGE CHART, DOWNLOAD ====================


@router.get("/files/storage-usage")
async def storage_usage(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(FileVersion.mime_type, func.sum(FileVersion.size_bytes), func.count(FileVersion.id))
            .join(FileRecord, FileRecord.id == FileVersion.file_id)
            .where(
                FileRecord.owner_id == auth.user.id,
                FileRecord.status == FileStatus.AVAILABLE,
            )
            .group_by(FileVersion.mime_type)
        )
    ).all()
    categories: dict[str, int] = {"Documents": 0, "Images": 0, "Media": 0, "Archives": 0, "Encrypted (E2EE)": 0, "Other": 0}
    for mime, total, _ in rows:
        t = int(total or 0)
        if mime == "application/octet-stream":
            categories["Encrypted (E2EE)"] += t
        elif mime.startswith("image/"):
            categories["Images"] += t
        elif mime.startswith(("audio/", "video/")):
            categories["Media"] += t
        elif "zip" in mime:
            categories["Archives"] += t
        elif mime in ("application/pdf", "text/plain", "text/csv", "text/markdown", "application/json") or "officedocument" in mime:
            categories["Documents"] += t
        else:
            categories["Other"] += t

    return {
        "used_bytes": auth.user.storage_used_bytes,
        "quota_bytes": auth.user.storage_quota_bytes,
        "categories": [{"name": k, "bytes": v} for k, v in categories.items() if v > 0],
    }


@router.get("/files")
async def list_files(
    scope: str = Query(default="mine", pattern="^(mine|shared|trash)$"),
    folder_id: uuid.UUID | None = None,
    q: str = "",
    mime_filter: str = "",
    sort: str = Query(default="updated_at", pattern="^(name|size|created_at|updated_at)$"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    if auth.user.role == UserRole.AUDITOR:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Auditors cannot access files.")

    now = _utcnow()
    if scope == "mine":
        stmt = select(FileRecord).where(
            FileRecord.owner_id == auth.user.id,
            FileRecord.status == FileStatus.AVAILABLE,
            FileRecord.trashed_at.is_(None),
        )
        if folder_id is not None:
            stmt = stmt.where(FileRecord.folder_id == folder_id)
    elif scope == "trash":
        stmt = select(FileRecord).where(
            FileRecord.owner_id == auth.user.id,
            FileRecord.status == FileStatus.AVAILABLE,
            FileRecord.trashed_at.is_not(None),
        )
    else:  # shared
        team_ids = await get_user_team_ids(db, auth.user.id)
        perm_clauses = [
            (FilePermission.subject_type == PermissionSubjectType.USER)
            & (FilePermission.subject_id == auth.user.id)
        ]
        if team_ids:
            perm_clauses.append(
                (FilePermission.subject_type == PermissionSubjectType.TEAM)
                & (FilePermission.subject_id.in_(team_ids))
            )
        shared_ids = select(FilePermission.file_id).where(
            FilePermission.revoked_at.is_(None),
            or_(FilePermission.expires_at.is_(None), FilePermission.expires_at > now),
            or_(*perm_clauses),
        )
        team_file_ids = (
            select(FileRecord.id).where(FileRecord.team_id.in_(team_ids))
            if team_ids
            else None
        )
        conds = [FileRecord.id.in_(shared_ids)]
        if team_file_ids is not None:
            conds.append(FileRecord.id.in_(team_file_ids))
        stmt = select(FileRecord).where(
            FileRecord.owner_id != auth.user.id,
            FileRecord.status == FileStatus.AVAILABLE,
            FileRecord.trashed_at.is_(None),
            or_(*conds),
        )

    if mime_filter.strip():
        stmt = stmt.where(FileRecord.mime_type.ilike(f"%{mime_filter.strip()}%"))

    rows = (await db.execute(stmt)).scalars().all()

    items = []
    owner_ids = {r.owner_id for r in rows}
    owner_map: dict[uuid.UUID, str] = {}
    if owner_ids:
        for uid, uemail in (
            await db.execute(select(User.id, User.email).where(User.id.in_(owner_ids)))
        ).all():
            owner_map[uid] = uemail

    query_lower = q.strip().lower()
    for r in rows:
        name = _decrypt_filename(mk, r)
        if query_lower and query_lower not in name.lower():
            continue
        access = await resolve_file_access(db, auth.user, r, allow_trashed_for_owner=(scope == "trash"))
        if not access.has_any:
            continue
        items.append(
            {
                "id": str(r.id),
                "filename": name,
                "owner_id": str(r.owner_id),
                "owner_email": owner_map.get(r.owner_id, ""),
                "folder_id": str(r.folder_id) if r.folder_id else None,
                "team_id": str(r.team_id) if r.team_id else None,
                "mime_type": r.mime_type,
                "size_bytes": r.size_bytes,
                "is_e2ee": r.is_e2ee,
                "e2ee_metadata": r.e2ee_metadata,
                "trashed_at": r.trashed_at.isoformat() if r.trashed_at else None,
                "purge_after": r.purge_after.isoformat() if r.purge_after else None,
                "created_at": r.created_at.isoformat(),
                "updated_at": r.updated_at.isoformat(),
                "permissions": {
                    "can_view": access.can_view,
                    "can_download": access.can_download,
                    "can_edit": access.can_edit,
                    "can_share": access.can_share,
                    "can_delete": access.can_delete,
                },
            }
        )

    reverse = order == "desc"
    if sort == "name":
        items.sort(key=lambda x: x["filename"].lower(), reverse=reverse)
    elif sort == "size":
        items.sort(key=lambda x: x["size_bytes"], reverse=reverse)
    elif sort == "created_at":
        items.sort(key=lambda x: x["created_at"], reverse=reverse)
    else:
        items.sort(key=lambda x: x["updated_at"], reverse=reverse)
    return items


@router.get("/files/{file_id}")
async def get_file_detail(
    file_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id))).scalar_one_or_none()
    if file_rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    access = await resolve_file_access(db, auth.user, file_rec, allow_trashed_for_owner=True)
    if not access.can_view:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    versions = (
        await db.execute(
            select(FileVersion)
            .where(FileVersion.file_id == file_rec.id)
            .order_by(FileVersion.version_number.desc())
        )
    ).scalars().all()

    return {
        "id": str(file_rec.id),
        "filename": _decrypt_filename(mk, file_rec),
        "owner_id": str(file_rec.owner_id),
        "mime_type": file_rec.mime_type,
        "size_bytes": file_rec.size_bytes,
        "is_e2ee": file_rec.is_e2ee,
        "e2ee_metadata": file_rec.e2ee_metadata,
        "trashed_at": file_rec.trashed_at.isoformat() if file_rec.trashed_at else None,
        "created_at": file_rec.created_at.isoformat(),
        "updated_at": file_rec.updated_at.isoformat(),
        "permissions": {
            "can_view": access.can_view,
            "can_download": access.can_download,
            "can_edit": access.can_edit,
            "can_share": access.can_share,
            "can_delete": access.can_delete,
        },
        "versions": [
            {
                "id": str(v.id),
                "version_number": v.version_number,
                "size_bytes": v.size_bytes,
                "sha256_digest": v.sha256_digest,
                "scan_status": v.scan_status,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ],
    }


@router.get("/files/{file_id}/download")
async def download_file(
    file_id: uuid.UUID,
    request: Request,
    version: int | None = Query(default=None, ge=1),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    mk: MasterKeyManager = Depends(get_master_key),
):
    ip = get_client_ip(request)
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id))).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE or file_rec.trashed_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    access = await resolve_file_access(db, auth.user, file_rec)
    if not access.can_download:
        await record_audit(
            db,
            action="file.download",
            result="denied",
            actor_id=auth.user.id,
            actor_email=auth.user.email,
            resource_type="file",
            resource_id=str(file_id),
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    if version is not None:
        ver = (
            await db.execute(
                select(FileVersion).where(
                    FileVersion.file_id == file_rec.id, FileVersion.version_number == version
                )
            )
        ).scalar_one_or_none()
    else:
        ver = (
            await db.execute(
                select(FileVersion).where(FileVersion.id == file_rec.current_version_id)
            )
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
            action="file.integrity_failed",
            result="error",
            actor_id=auth.user.id,
            actor_email=auth.user.email,
            resource_type="file",
            resource_id=str(file_id),
            ip_address=ip,
            user_agent=request.headers.get("User-Agent"),
            details={"version": ver.version_number, "error": str(exc)},
        )
        await raise_security_alert(
            db,
            severity="critical",
            kind="file_integrity_tamper_detected",
            summary=f"Tampered or truncated encrypted file blocked on download (file_id={file_id})",
            details={"file_id": str(file_id), "version": ver.version_number, "error": str(exc)},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="File integrity verification failed. Download aborted.",
        )

    filename = _decrypt_filename(mk, file_rec)

    # Mass-download anomaly alert check
    dl_count = await increment_window_counter(
        redis, f"dl_user:{auth.user.id}", settings.mass_download_window_seconds
    )
    if dl_count == settings.mass_download_threshold:
        await raise_security_alert(
            db,
            severity="high",
            kind="mass_download_detected",
            summary=f"Unusual mass download activity: {auth.user.email} downloaded {dl_count} files rapidly.",
            details={"user_email": auth.user.email, "ip": ip, "count": dl_count},
        )

    # Notify file owner if someone else downloaded their file
    if file_rec.owner_id != auth.user.id:
        owner = (await db.execute(select(User).where(User.id == file_rec.owner_id))).scalar_one_or_none()
        if owner:
            db.add(
                Notification(
                    id=uuid.uuid4(),
                    user_id=owner.id,
                    kind="file_downloaded",
                    title="File downloaded",
                    message=f"{auth.user.email} downloaded '{filename}'.",
                )
            )
            await send_email(
                owner.email,
                "VaultShare: Your file was downloaded",
                f"{auth.user.email} downloaded your shared file '{filename}' from IP {ip}.",
            )

    await record_audit(
        db,
        action="file.download",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(file_id),
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
        details={"version": ver.version_number, "size_bytes": ver.size_bytes},
    )
    await db.commit()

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


# ==================== UPDATE, TRASH, RESTORE, PERMANENT DELETE ====================


@router.patch("/files/{file_id}")
async def update_file_metadata(
    file_id: uuid.UUID,
    payload: FileUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id))).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE or file_rec.trashed_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    access = await resolve_file_access(db, auth.user, file_rec)
    if not access.can_edit:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    if payload.filename is not None:
        try:
            clean = sanitize_filename(payload.filename)
            validate_extension(clean, is_e2ee=file_rec.is_e2ee)
        except UnsafeFileError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        file_rec.encrypted_filename = mk.encrypt_text(clean, f"file-name:{file_rec.id}".encode())
        file_rec.kek_key_id = mk.primary_key_id

    if payload.folder_id is not None:
        folder = (
            await db.execute(
                select(Folder).where(
                    Folder.id == payload.folder_id,
                    Folder.owner_id == file_rec.owner_id,
                    Folder.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if folder is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Folder not found.")
        file_rec.folder_id = payload.folder_id

    await record_audit(
        db,
        action="file.updated",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(file_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return {"id": str(file_rec.id), "filename": _decrypt_filename(mk, file_rec)}


class BlobDeleteError(HTTPException):
    def __init__(self):
        super().__init__(status_code=503, detail="Deletion incomplete. Please retry.")


async def _permanently_delete_file(db: AsyncSession, settings, file_rec: FileRecord) -> int:
    """Remove all encrypted blobs on disk, mark file deleted, and return reclaimed bytes."""
    await db.refresh(file_rec, with_for_update=True)
    if file_rec.status == FileStatus.DELETED:
        return 0
    versions = (
        await db.execute(select(FileVersion).where(FileVersion.file_id == file_rec.id))
    ).scalars().all()
    reclaimed = 0
    for v in versions:
        try:
            p = resolve_storage_path(settings.encrypted_storage_dir, v.storage_key)
        except (ValueError, OSError, RuntimeError) as exc:
            raise BlobDeleteError() from exc
        if not _safe_unlink(p):
            raise BlobDeleteError()
        reclaimed += v.size_bytes
    file_rec.status = FileStatus.DELETED
    file_rec.trashed_at = _utcnow()
    await db.execute(
        update(User).where(User.id == file_rec.owner_id)
        .values(storage_used_bytes=func.greatest(0, User.storage_used_bytes - reclaimed))
    )
    # Revoke active share links immediately
    for link in (
        await db.execute(select(ShareLink).where(ShareLink.file_id == file_rec.id, ShareLink.revoked_at.is_(None)))
    ).scalars().all():
        link.revoked_at = _utcnow()
    return reclaimed


@router.delete("/files/trash/empty", response_model=MessageResponse)
async def empty_trash(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    trashed = (
        await db.execute(
            select(FileRecord).where(
                FileRecord.owner_id == auth.user.id,
                FileRecord.status == FileStatus.AVAILABLE,
                FileRecord.trashed_at.is_not(None),
            ).order_by(FileRecord.id).with_for_update()
        )
    ).scalars().all()
    count = 0
    for f in trashed:
        await _permanently_delete_file(db, settings, f)
        count += 1
    await record_audit(
        db,
        action="file.trash_emptied",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        ip_address=get_client_ip(request),
        details={"purged_count": count},
    )
    await db.commit()
    return MessageResponse(message=f"Permanently deleted {count} file(s) from trash.")


@router.delete("/files/{file_id}", response_model=MessageResponse)
async def delete_file(
    file_id: uuid.UUID,
    request: Request,
    permanent: bool = Query(default=False),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id).with_for_update())).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    access = await resolve_file_access(db, auth.user, file_rec, allow_trashed_for_owner=True)
    if not access.can_delete:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    settings = get_settings()
    if permanent:
        await _permanently_delete_file(db, settings, file_rec)
        action = "file.deleted_permanent"
        msg = "File permanently deleted."
    else:
        retention = await _get_effective_setting(db, "trash_retention_days", settings.trash_retention_days)
        now = _utcnow()
        file_rec.trashed_at = now
        file_rec.purge_after = now + timedelta(days=retention)
        # Immediately disable share links when moved to trash
        for link in (
            await db.execute(select(ShareLink).where(ShareLink.file_id == file_rec.id, ShareLink.revoked_at.is_(None)))
        ).scalars().all():
            link.revoked_at = now
        action = "file.trashed"
        msg = f"File moved to trash (auto-purged in {retention} days)."

    await record_audit(
        db,
        action=action,
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(file_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
    )
    await db.commit()
    return MessageResponse(message=msg)


@router.post("/files/{file_id}/restore", response_model=MessageResponse)
async def restore_file(
    file_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id).with_for_update())).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE or file_rec.trashed_at is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Trashed file not found.")
    if file_rec.owner_id != auth.user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    file_rec.trashed_at = None
    file_rec.purge_after = None
    await record_audit(
        db,
        action="file.restored",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(file_id),
        ip_address=get_client_ip(request),
    )
    await db.commit()
    return MessageResponse(message="File restored from trash.")


# ==================== PER-FILE SHARING (USER OR TEAM ACL) ====================


@router.get("/files/{file_id}/shares")
async def list_file_shares(
    file_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id))).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    access = await resolve_file_access(db, auth.user, file_rec)
    if not access.can_share:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    perms = (
        await db.execute(
            select(FilePermission).where(
                FilePermission.file_id == file_id, FilePermission.revoked_at.is_(None)
            )
        )
    ).scalars().all()

    out = []
    for p in perms:
        label = str(p.subject_id)
        if p.subject_type == PermissionSubjectType.USER:
            u = (await db.execute(select(User).where(User.id == p.subject_id))).scalar_one_or_none()
            if u:
                label = u.email
        else:
            t = (await db.execute(select(Team).where(Team.id == p.subject_id))).scalar_one_or_none()
            if t:
                label = t.name
        out.append(
            {
                "id": str(p.id),
                "subject_type": p.subject_type.value,
                "subject_id": str(p.subject_id),
                "subject_label": label,
                "can_view": p.can_view,
                "can_download": p.can_download,
                "can_edit": p.can_edit,
                "can_share": p.can_share,
                "expires_at": p.expires_at.isoformat() if p.expires_at else None,
                "created_at": p.created_at.isoformat(),
            }
        )
    return out


@router.post("/files/{file_id}/shares", status_code=status.HTTP_201_CREATED)
async def share_file(
    file_id: uuid.UUID,
    payload: ShareCreateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
    mk: MasterKeyManager = Depends(get_master_key),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id))).scalar_one_or_none()
    if file_rec is None or file_rec.status != FileStatus.AVAILABLE or file_rec.trashed_at is not None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    access = await resolve_file_access(db, auth.user, file_rec)
    if not access.can_share:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to share this file.")

    if (payload.can_download and not access.can_download
            or payload.can_edit and not access.can_edit
            or payload.can_view and not access.can_view):
        raise HTTPException(status_code=403, detail="You cannot grant permissions you do not have.")

    # Verify target exists
    target_users: list[User] = []
    if payload.subject_type == PermissionSubjectType.USER:
        tu = (
            await db.execute(select(User).where(User.id == payload.subject_id, User.is_active.is_(True)))
        ).scalar_one_or_none()
        if tu is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target user not found.")
        target_users = [tu]
    else:
        tm = (await db.execute(select(Team).where(Team.id == payload.subject_id))).scalar_one_or_none()
        if tm is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target team not found.")
        target_users = (
            await db.execute(
                select(User)
                .join(TeamMember, TeamMember.user_id == User.id)
                .where(TeamMember.team_id == payload.subject_id, User.is_active.is_(True))
            )
        ).scalars().all()

    perm = FilePermission(
        id=uuid.uuid4(),
        file_id=file_id,
        subject_type=payload.subject_type,
        subject_id=payload.subject_id,
        can_view=payload.can_view,
        can_download=payload.can_download,
        can_edit=payload.can_edit,
        can_share=payload.can_share,
        granted_by=auth.user.id,
        expires_at=payload.expires_at,
    )
    db.add(perm)

    filename = _decrypt_filename(mk, file_rec)
    for tu in target_users:
        if tu.id != auth.user.id:
            db.add(
                Notification(
                    id=uuid.uuid4(),
                    user_id=tu.id,
                    kind="file_shared",
                    title="File shared with you",
                    message=f"{auth.user.email} shared '{filename}' with you.",
                )
            )

    await record_audit(
        db,
        action="file.shared",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(file_id),
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent"),
        details={
            "subject_type": payload.subject_type.value,
            "subject_id": str(payload.subject_id),
            "can_download": payload.can_download,
            "can_edit": payload.can_edit,
            "can_share": payload.can_share,
        },
    )
    await db.commit()

    for tu in target_users:
        if tu.id != auth.user.id:
            await send_email(
                tu.email,
                "VaultShare: A file was shared with you",
                f"{auth.user.email} shared '{filename}' with you on VaultShare.",
            )

    return {"id": str(perm.id), "message": "File shared successfully."}


@router.delete("/files/{file_id}/shares/{permission_id}", response_model=MessageResponse)
async def revoke_file_share(
    file_id: uuid.UUID,
    permission_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    file_rec = (await db.execute(select(FileRecord).where(FileRecord.id == file_id))).scalar_one_or_none()
    if file_rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")
    access = await resolve_file_access(db, auth.user, file_rec)
    if not access.can_share:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    perm = (
        await db.execute(
            select(FilePermission).where(
                FilePermission.id == permission_id,
                FilePermission.file_id == file_id,
                FilePermission.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if perm is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share permission not found.")

    if not access.can_delete and perm.granted_by != auth.user.id:
        raise HTTPException(status_code=403, detail="You can only revoke shares you created.")
    perm.revoked_at = _utcnow()
    await record_audit(
        db,
        action="file.share_revoked",
        result="success",
        actor_id=auth.user.id,
        actor_email=auth.user.email,
        resource_type="file",
        resource_id=str(file_id),
        ip_address=get_client_ip(request),
        details={"permission_id": str(permission_id)},
    )
    await db.commit()
    return MessageResponse(message="Share access revoked.")
