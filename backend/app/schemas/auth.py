from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=1, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=1, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class TwoFASetupRequest(BaseModel):
    challenge_token: str | None = Field(default=None, max_length=256)


class TwoFAConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=16)
    challenge_token: str | None = Field(default=None, max_length=256)


class TwoFAVerifyRequest(BaseModel):
    challenge_token: str = Field(min_length=16, max_length=256)
    code: str = Field(min_length=6, max_length=32)


class TwoFADisableRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=32)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    email_verified_at: datetime | None
    storage_quota_bytes: int
    storage_used_bytes: int
    totp_enabled: bool
    created_at: datetime


class SessionOut(BaseModel):
    id: uuid.UUID
    user_agent: str | None
    ip_address: str | None
    created_at: datetime
    last_active_at: datetime
    expires_at: datetime
    is_current: bool


class MessageResponse(BaseModel):
    message: str


class LoginResponse(BaseModel):
    status: str  # "authenticated" | "mfa_required" | "mfa_setup_required"
    user: UserOut | None = None
    challenge_token: str | None = None
    csrf_token: str | None = None
    message: str | None = None


class TwoFASetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    qr_svg: str


class TwoFAConfirmResponse(BaseModel):
    status: str
    recovery_codes: list[str]
    user: UserOut | None = None
    csrf_token: str | None = None
