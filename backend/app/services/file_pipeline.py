"""Streaming envelope encryption, in-memory ClamAV scanning, and zero-byte tamper rejection.

Plaintext NEVER touches disk:
- Incoming chunks flow from `request.stream()` -> magic-byte check -> SHA-256 ->
  ClamAV INSTREAM TCP -> Tink Streaming AEAD (`AES256_GCM_HKDF_1MB`) -> `.enc` on disk.
- Outgoing downloads run a complete in-memory pre-verification pass first so that
  literally 0 bytes are released if a ciphertext is modified or truncated.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from pathlib import Path

from fastapi import Request

from app.core.clamav import ClamAVError, ClamAVStreamSession
from app.core.config import Settings
from app.core.crypto import (
    MasterKeyManager,
    new_decrypting_stream,
    new_encrypting_stream,
)
from app.core.magic_bytes import UnsafeFileError, validate_magic_bytes

CHUNK_READ_SIZE = 64 * 1024  # 64 KB chunks
MAGIC_HEADER_SIZE = 4096


class UploadRejectedError(Exception):
    def __init__(self, message: str, status_code: int = 400, kind: str = "rejected") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.kind = kind


class IntegrityFailureError(RuntimeError):
    pass


@dataclass(frozen=True)
class EncryptedUploadResult:
    storage_key: str
    encrypted_dek: str
    kek_key_id: int
    sha256_digest: str
    size_bytes: int
    scan_status: str


def resolve_storage_path(storage_dir: Path, storage_key: str) -> Path:
    """Resolve encrypted blob path safely, blocking any path traversal."""
    if not storage_key or "/" in storage_key or "\\" in storage_key or ".." in storage_key:
        raise IntegrityFailureError("Invalid storage key.")
    base = storage_dir.resolve()
    target = (base / storage_key).resolve()
    if base not in target.parents:
        raise IntegrityFailureError("Storage path escapes storage root.")
    return target


async def stream_encrypt_and_scan(
    request: Request,
    *,
    settings: Settings,
    mk: MasterKeyManager,
    file_id: uuid.UUID,
    version_number: int,
    ext: str,
    max_bytes: int,
    quota_remaining_bytes: int,
    is_e2ee: bool,
) -> EncryptedUploadResult:
    """Stream raw HTTP body straight through magic-byte validation, ClamAV, SHA-256, and Tink."""
    storage_dir = settings.encrypted_storage_dir
    storage_dir.mkdir(parents=True, exist_ok=True)
    storage_key = f"{uuid.uuid4().hex}.enc"
    dest_path = resolve_storage_path(storage_dir, storage_key)

    dek_aad = f"file-dek:{file_id}:v{version_number}".encode("utf-8")
    blob_aad = f"file-blob:{file_id}:v{version_number}".encode("utf-8")
    dek_handle, wrapped_dek, kek_id = mk.generate_wrapped_file_dek(dek_aad)

    clam: ClamAVStreamSession | None = None
    scan_enabled = settings.clamav_enabled and not is_e2ee
    scan_status = "skipped_e2ee" if is_e2ee else ("clean" if scan_enabled else "disabled")

    hasher = hashlib.sha256()
    header_buf = bytearray()
    magic_checked = is_e2ee  # E2EE payloads are client-encrypted ciphertext
    total_bytes = 0

    try:
        if scan_enabled:
            clam = ClamAVStreamSession(
                settings.clamav_host,
                settings.clamav_port,
                timeout=settings.clamav_timeout_seconds,
            )
            await clam.open()

        with open(dest_path, "wb") as raw_fh:
            with new_encrypting_stream(dek_handle, raw_fh, blob_aad) as enc_stream:
                async for chunk in request.stream():
                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise UploadRejectedError(
                            f"File exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).",
                            status_code=413,
                            kind="size_limit",
                        )
                    if total_bytes > quota_remaining_bytes:
                        raise UploadRejectedError(
                            "Insufficient storage quota for this upload.",
                            status_code=413,
                            kind="quota_exceeded",
                        )

                    if not magic_checked:
                        needed = MAGIC_HEADER_SIZE - len(header_buf)
                        header_buf.extend(chunk[:needed])
                        if len(header_buf) >= 16:
                            try:
                                validate_magic_bytes(ext, bytes(header_buf))
                            except UnsafeFileError as exc:
                                raise UploadRejectedError(str(exc), status_code=400, kind="magic_bytes")
                            magic_checked = True

                    hasher.update(chunk)
                    if clam is not None:
                        await clam.send_chunk(chunk)
                    enc_stream.write(chunk)

        # Tink's encrypting stream writes the final AEAD segment and closes raw_fh on exit.
        # Fsync the completed encrypted blob for crash durability.
        fd = os.open(dest_path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

        if total_bytes == 0:
            raise UploadRejectedError("Empty files cannot be uploaded.", status_code=400, kind="empty")

        if not magic_checked:
            try:
                validate_magic_bytes(ext, bytes(header_buf))
            except UnsafeFileError as exc:
                raise UploadRejectedError(str(exc), status_code=400, kind="magic_bytes")

        if clam is not None:
            verdict = await clam.finish()
            if not verdict.is_clean:
                raise UploadRejectedError(
                    f"Upload blocked by malware scanner ({verdict.signature}).",
                    status_code=422,
                    kind=f"malware:{verdict.signature}",
                )

        return EncryptedUploadResult(
            storage_key=storage_key,
            encrypted_dek=wrapped_dek,
            kek_key_id=kek_id,
            sha256_digest=hasher.hexdigest(),
            size_bytes=total_bytes,
            scan_status=scan_status,
        )

    except UploadRejectedError:
        if clam is not None:
            await clam.abort()
        _safe_unlink(dest_path)
        raise
    except ClamAVError as exc:
        if clam is not None:
            await clam.abort()
        _safe_unlink(dest_path)
        # Fail closed: never allow unscanned files when antivirus is enabled
        raise UploadRejectedError(
            "Malware scanning service is temporarily unavailable. Upload rejected for safety.",
            status_code=503,
            kind="clamav_unavailable",
        ) from exc
    except Exception:
        if clam is not None:
            await clam.abort()
        _safe_unlink(dest_path)
        raise


def verify_encrypted_blob_integrity(
    *,
    storage_dir: Path,
    mk: MasterKeyManager,
    file_id: uuid.UUID,
    version_number: int,
    storage_key: str,
    encrypted_dek: str,
    expected_sha256: str,
) -> tuple[Path, object, bytes]:
    """Verify full Tink AEAD authenticity + truncation marker + SHA-256 BEFORE sending 1 byte.

    Returns (blob_path, dek_handle, blob_aad). Raises IntegrityFailureError on any anomaly.
    """
    blob_path = resolve_storage_path(storage_dir, storage_key)
    if not blob_path.exists():
        raise IntegrityFailureError("Encrypted file blob is missing from storage.")

    dek_aad = f"file-dek:{file_id}:v{version_number}".encode("utf-8")
    blob_aad = f"file-blob:{file_id}:v{version_number}".encode("utf-8")

    try:
        dek_handle = mk.unwrap_file_dek(encrypted_dek, dek_aad)
        hasher = hashlib.sha256()
        with open(blob_path, "rb") as enc_fh:
            with new_decrypting_stream(dek_handle, enc_fh, blob_aad) as dec_stream:
                while True:
                    chunk = dec_stream.read(CHUNK_READ_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
    except Exception as exc:
        raise IntegrityFailureError(f"Cryptographic authentication failed: {type(exc).__name__}") from exc

    actual = hasher.hexdigest()
    if not hmac.compare_digest(actual, expected_sha256):
        raise IntegrityFailureError("SHA-256 integrity checksum mismatch.")

    return blob_path, dek_handle, blob_aad


def _iter_decrypted_chunks_sync(
    blob_path: Path,
    dek_handle,
    blob_aad: bytes,
) -> Iterator[bytes]:
    """Blocking chunk generator (intended to be driven from a worker thread)."""
    with open(blob_path, "rb") as enc_fh:
        with new_decrypting_stream(dek_handle, enc_fh, blob_aad) as dec_stream:
            while True:
                chunk = dec_stream.read(CHUNK_READ_SIZE)
                if not chunk:
                    break
                yield chunk


async def iter_decrypted_chunks(
    blob_path: Path,
    dek_handle,
    blob_aad: bytes,
) -> AsyncIterator[bytes]:
    """Yield verified plaintext chunks straight from Tink decrypting stream in memory.

    Each 64 KB decrypt/read step runs in a worker thread so a large download never
    blocks the asyncio event loop for other requests.
    """
    gen = _iter_decrypted_chunks_sync(blob_path, dek_handle, blob_aad)
    sentinel = object()
    try:
        while True:
            chunk = await asyncio.to_thread(next, gen, sentinel)
            if chunk is sentinel:
                break
            yield chunk  # type: ignore[misc]
    finally:
        await asyncio.to_thread(gen.close)


def _safe_unlink(path: Path) -> bool:
    """Delete a file if present. Returns True when the path no longer exists."""
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        return False
