"""Filename sanitization, allowed type checks, and magic-byte content validation."""

from __future__ import annotations

import os
import re
import unicodedata
from pathlib import PurePosixPath

# Explicitly allowed extensions mapped to canonical MIME types
ALLOWED_EXTENSIONS: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".md": "text/markdown",
    ".json": "application/json",
    ".zip": "application/zip",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".mp3": "audio/mpeg",
    ".mp4": "video/mp4",
}

_WINDOWS_RESERVED = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_ZIP_EXTS = frozenset({".zip", ".docx", ".xlsx", ".pptx"})
_TEXT_EXTS = frozenset({".txt", ".csv", ".md", ".json"})


class UnsafeFileError(ValueError):
    pass


def sanitize_filename(raw_name: str) -> str:
    """Strictly reject path traversal/control characters and normalize filename."""
    if not raw_name or "\x00" in raw_name:
        raise UnsafeFileError("Invalid filename.")

    # Reject explicit path traversal sequences before stripping separators
    if ".." in raw_name.replace("\\", "/").split("/"):
        raise UnsafeFileError("Path traversal sequences are not allowed in filenames.")
    if "/" in raw_name or "\\" in raw_name:
        raise UnsafeFileError("Directory separators are not allowed in filenames.")

    cleaned = unicodedata.normalize("NFC", raw_name).strip()
    # Strip control characters and unsafe quotes/brackets
    cleaned = re.sub(r"[\x00-\x1f\x7f<>:\"|?*]", "", cleaned)
    cleaned = cleaned.strip(". ")
    if not cleaned:
        raise UnsafeFileError("Filename cannot be empty.")

    stem = PurePosixPath(cleaned).stem.upper()
    if stem in _WINDOWS_RESERVED:
        raise UnsafeFileError("Filename uses a reserved system name.")

    if len(cleaned) > 200:
        ext = PurePosixPath(cleaned).suffix[:16]
        cleaned = cleaned[: 200 - len(ext)] + ext
    return cleaned


def validate_extension(filename: str, *, is_e2ee: bool = False) -> tuple[str, str]:
    """Return (ext_lower, canonical_mime). E2EE files keep original extension metadata."""
    ext = os.path.splitext(filename)[1].lower()
    if is_e2ee:
        return ext or ".bin", "application/octet-stream"
    if ext not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS.keys()))
        raise UnsafeFileError(f"File type '{ext or '(none)'}' is not allowed. Allowed: {allowed}")
    return ext, ALLOWED_EXTENSIONS[ext]


def _looks_like_text(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample:
        return False
    try:
        decoded = sample.decode("utf-8", errors="ignore")
    except Exception:
        return False
    # Block obvious HTML/SVG script smuggling disguised as .txt/.csv
    lowered = decoded.lstrip().lower()
    for bad_prefix in ("<!doctype html", "<html", "<script", "<svg", "<?php", "#!/bin/sh", "#!/bin/bash"):
        if lowered.startswith(bad_prefix):
            return False
    # Reject mostly non-printable control bytes
    bad_ctrl = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
    return (bad_ctrl / len(sample)) < 0.05


def validate_magic_bytes(ext: str, header: bytes) -> None:
    """Verify real file content matches the declared extension."""
    if not header:
        raise UnsafeFileError("Empty file content is not allowed.")

    if ext == ".pdf":
        if not header.startswith(b"%PDF-"):
            raise UnsafeFileError("File content does not match PDF format.")
    elif ext == ".png":
        if not header.startswith(b"\x89PNG\r\n\x1a\n"):
            raise UnsafeFileError("File content does not match PNG format.")
    elif ext in (".jpg", ".jpeg"):
        if not header.startswith(b"\xff\xd8\xff"):
            raise UnsafeFileError("File content does not match JPEG format.")
    elif ext == ".gif":
        if not (header.startswith(b"GIF87a") or header.startswith(b"GIF89a")):
            raise UnsafeFileError("File content does not match GIF format.")
    elif ext == ".webp":
        if not (len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP"):
            raise UnsafeFileError("File content does not match WebP format.")
    elif ext in _ZIP_EXTS:
        if not header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            raise UnsafeFileError(f"File content does not match {ext} archive format.")
    elif ext == ".mp4":
        if not (len(header) >= 12 and header[4:8] == b"ftyp"):
            raise UnsafeFileError("File content does not match MP4 format.")
    elif ext == ".mp3":
        if not (header.startswith(b"ID3") or (len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0)):
            raise UnsafeFileError("File content does not match MP3 format.")
    elif ext in _TEXT_EXTS:
        if not _looks_like_text(header):
            raise UnsafeFileError("File content contains unsafe or binary data for a text file.")
    else:
        raise UnsafeFileError(f"Unsupported file extension: {ext}")
