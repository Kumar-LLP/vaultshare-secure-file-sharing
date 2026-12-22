"""Async-friendly SMTP email sender (Mailpit in development)."""

from __future__ import annotations

import asyncio
import logging
import smtplib
from email.message import EmailMessage

from app.core.config import get_settings

logger = logging.getLogger("vaultshare.mail")


def _send_sync(to_email: str, subject: str, body_text: str, body_html: str | None = None) -> None:
    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        if settings.smtp_use_tls:
            smtp.starttls()
        if settings.smtp_user and settings.smtp_password:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)


async def send_email(
    to_email: str,
    subject: str,
    body_text: str,
    body_html: str | None = None,
) -> bool:
    """Send an email in a worker thread without crashing caller on transient SMTP issues."""
    try:
        await asyncio.to_thread(_send_sync, to_email, subject, body_text, body_html)
        return True
    except Exception as exc:
        logger.warning("Email delivery failed (subject=%s): %s", subject, type(exc).__name__)
        return False
