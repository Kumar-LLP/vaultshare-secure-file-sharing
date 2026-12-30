"""Password hashing (Argon2id), password strength policy, and common-password checks."""

from __future__ import annotations

import asyncio
import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# OWASP recommended Argon2id parameters: m=19456 KiB (19 MiB), t=2, p=1
# Slightly stronger: m=65536 KiB (64 MiB), t=2, p=1 for strong offline resistance
_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=1)

# Dummy hash used when a user is not found during login to keep timing uniform
_DUMMY_HASH = _HASHER.hash("DummyTimingProtection!92837465")

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Curated high-frequency breached/common passwords (lowercased)
_COMMON_PASSWORDS = frozenset(
    {
        "password",
        "password123",
        "password1234",
        "password123!",
        "123456",
        "12345678",
        "123456789",
        "1234567890",
        "123456789012",
        "qwerty123456",
        "qwertyuiop12",
        "admin1234567",
        "administrator",
        "letmein12345",
        "welcome12345",
        "monkey123456",
        "dragon123456",
        "master123456",
        "iloveyou1234",
        "sunshine1234",
        "princess1234",
        "football1234",
        "trustno12345",
        "changeme1234",
        "secret123456",
        "p@ssw0rd1234",
        "passw0rd1234",
        "vaultshare123",
        "abc123456789",
        "000000000000",
        "111111111111",
        "supersecret1",
        "testpassword",
        "company12345",
    }
)


def hash_password(password: str) -> str:
    return _HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> tuple[bool, bool]:
    """Verify password against Argon2id hash.

    Returns (is_valid, needs_rehash).
    """
    try:
        _HASHER.verify(password_hash, password)
        return True, _HASHER.check_needs_rehash(password_hash)
    except (VerifyMismatchError, InvalidHashError):
        return False, False


def dummy_verify(password: str) -> None:
    """Run Argon2id verification against a dummy hash to equalize response timing."""
    try:
        _HASHER.verify(_DUMMY_HASH, password)
    except (VerifyMismatchError, InvalidHashError):
        pass


async def hash_password_async(password: str) -> str:
    """Argon2id hashing off the event loop (CPU-bound work runs in a worker thread)."""
    return await asyncio.to_thread(hash_password, password)


async def verify_password_async(password_hash: str, password: str) -> tuple[bool, bool]:
    """Argon2id verification off the event loop so slow hashes never stall other requests."""
    return await asyncio.to_thread(verify_password, password_hash, password)


async def dummy_verify_async(password: str) -> None:
    """Timing-equalization dummy verify off the event loop."""
    await asyncio.to_thread(dummy_verify, password)


def validate_password_policy(
    password: str,
    email: str | None = None,
    full_name: str | None = None,
) -> list[str]:
    """Return a list of human-readable policy errors (empty list = valid)."""
    errors: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters long.")

    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or re.sub(r"[!@#$%^&*0-9]+$", "", lowered) in {
        "password",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "changeme",
        "secret",
        "iloveyou",
        "p@ssw0rd",
        "passw0rd",
    }:
        errors.append("This password is too common. Choose a more unique passphrase.")

    # Reject single repeated characters or trivial sequential digits
    if len(set(password)) <= 3:
        errors.append("Password must use a wider variety of characters.")

    if email:
        local = email.split("@", 1)[0].lower()
        if len(local) >= 4 and local in lowered:
            errors.append("Password must not contain your email address.")

    if full_name:
        for part in re.split(r"\s+", full_name.lower()):
            if len(part) >= 4 and part in lowered:
                errors.append("Password must not contain your name.")
                break

    return errors
