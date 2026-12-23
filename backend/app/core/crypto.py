"""Google Tink envelope encryption & streaming AEAD helpers.

Simple English overview:
- Each uploaded file gets its own random Data Encryption Key (DEK) using
  Tink's Streaming AEAD (`AES256_GCM_HKDF_1MB`).
- That DEK is then encrypted ("wrapped") using a single Master Key (KEK)
  loaded from a secret file or environment variable (never stored in DB/Git).
- Every encryption call binds "Associated Data" (AAD) such as the file ID
  and version number, so an attacker cannot swap encrypted keys, filenames,
  or ciphertext blobs between rows.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
from pathlib import Path
from typing import BinaryIO

import tink
from tink import aead, cleartext_keyset_handle, streaming_aead

_REGISTERED = False


def register_tink() -> None:
    global _REGISTERED
    if not _REGISTERED:
        aead.register()
        streaming_aead.register()
        _REGISTERED = True


def generate_master_keyset_json() -> str:
    """Create a fresh AES256_GCM Tink keyset JSON string for use as the Master Key (KEK)."""
    register_tink()
    handle = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)
    buf = io.StringIO()
    cleartext_keyset_handle.write(tink.JsonKeysetWriter(buf), handle)
    return buf.getvalue()


def load_keyset_handle_from_json(keyset_json: str) -> tink.KeysetHandle:
    register_tink()
    return cleartext_keyset_handle.read(tink.JsonKeysetReader(keyset_json))


def primary_key_id(handle: tink.KeysetHandle) -> int:
    info = handle.keyset_info()
    return int(info.primary_key_id)


def rotate_keyset_json(current_keyset_json: str) -> tuple[str, int]:
    """Add a new AES256_GCM key to the keyset and promote it to primary.

    Old keys remain ENABLED so existing wrapped DEKs can still be decrypted
    and re-wrapped smoothly during key rotation.
    """
    register_tink()
    current_obj = json.loads(current_keyset_json)
    existing_ids = {int(k["keyId"]) for k in current_obj.get("key", [])}

    # Generate a fresh Tink-managed AES256_GCM key entry with a non-colliding keyId
    for _ in range(10):
        fresh_handle = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)
        buf = io.StringIO()
        cleartext_keyset_handle.write(tink.JsonKeysetWriter(buf), fresh_handle)
        fresh_obj = json.loads(buf.getvalue())
        new_key_id = int(fresh_obj["primaryKeyId"])
        if new_key_id not in existing_ids:
            break
    else:
        raise RuntimeError("Could not generate a non-colliding Tink key ID.")

    current_obj.setdefault("key", []).extend(fresh_obj["key"])
    current_obj["primaryKeyId"] = new_key_id
    updated_json = json.dumps(current_obj, indent=2)

    # Validate the resulting keyset loads cleanly into Tink
    load_keyset_handle_from_json(updated_json)
    return updated_json, new_key_id


class MasterKeyManager:
    """Holds the Master Key (KEK) Tink KeysetHandle in memory."""

    def __init__(self, keyset_json: str) -> None:
        self._handle = load_keyset_handle_from_json(keyset_json)
        self._aead = self._handle.primitive(aead.Aead)
        self._primary_key_id = primary_key_id(self._handle)

    @classmethod
    def from_settings(cls, master_key_file: Path | None, master_key_json: str | None) -> "MasterKeyManager":
        if master_key_file and master_key_file.exists():
            raw = master_key_file.read_text(encoding="utf-8").strip()
            if raw:
                return cls(raw)
        if master_key_json and master_key_json.strip():
            raw = master_key_json.strip()
            # Validate JSON shape before loading
            json.loads(raw)
            return cls(raw)
        raise RuntimeError(
            "Master key (KEK) not configured. Provide MASTER_KEY_FILE or MASTER_KEY_JSON."
        )

    @property
    def primary_key_id(self) -> int:
        return self._primary_key_id

    def encrypt_bytes(self, plaintext: bytes, associated_data: bytes) -> str:
        ct = self._aead.encrypt(plaintext, associated_data)
        return base64.b64encode(ct).decode("ascii")

    def decrypt_bytes(self, ciphertext_b64: str, associated_data: bytes) -> bytes:
        ct = base64.b64decode(ciphertext_b64.encode("ascii"))
        return self._aead.decrypt(ct, associated_data)

    def encrypt_text(self, text: str, associated_data: bytes) -> str:
        return self.encrypt_bytes(text.encode("utf-8"), associated_data)

    def decrypt_text(self, ciphertext_b64: str, associated_data: bytes) -> str:
        return self.decrypt_bytes(ciphertext_b64, associated_data).decode("utf-8")

    # ---- Per-file DEK helpers (Streaming AEAD) ----

    def generate_wrapped_file_dek(self, associated_data: bytes) -> tuple[tink.KeysetHandle, str, int]:
        register_tink()
        dek_handle = tink.new_keyset_handle(
            streaming_aead.streaming_aead_key_templates.AES256_GCM_HKDF_1MB
        )
        buf = io.StringIO()
        cleartext_keyset_handle.write(tink.JsonKeysetWriter(buf), dek_handle)
        wrapped_dek = self.encrypt_bytes(buf.getvalue().encode("utf-8"), associated_data)
        return dek_handle, wrapped_dek, self._primary_key_id

    def unwrap_file_dek(self, wrapped_dek_b64: str, associated_data: bytes) -> tink.KeysetHandle:
        raw_json = self.decrypt_bytes(wrapped_dek_b64, associated_data).decode("utf-8")
        return load_keyset_handle_from_json(raw_json)

    def rewrap_bytes(self, ciphertext_b64: str, associated_data: bytes) -> str:
        """Decrypt with any enabled key in the KEK keyset, re-encrypt with current primary."""
        pt = self.decrypt_bytes(ciphertext_b64, associated_data)
        return self.encrypt_bytes(pt, associated_data)


def new_encrypting_stream(
    dek_handle: tink.KeysetHandle,
    destination: BinaryIO,
    associated_data: bytes,
):
    primitive = dek_handle.primitive(streaming_aead.StreamingAead)
    return primitive.new_encrypting_stream(destination, associated_data)


def new_decrypting_stream(
    dek_handle: tink.KeysetHandle,
    source: BinaryIO,
    associated_data: bytes,
):
    primitive = dek_handle.primitive(streaming_aead.StreamingAead)
    return primitive.new_decrypting_stream(source, associated_data)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_opaque_token(nbytes: int = 32) -> str:
    """Return a URL-safe cryptographically random token (>= 256 bits entropy)."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Store only the SHA-256 hash of opaque tokens (session, reset, share link)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def write_secret_file(path: Path, content: str) -> None:
    """Write a secret file with restrictive permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Windows ACLs handle permissions separately; ignore chmod failures gracefully.
        pass
