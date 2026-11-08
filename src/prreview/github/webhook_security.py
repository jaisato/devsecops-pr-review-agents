"""Webhook authenticity: HMAC-SHA256 over the raw body (``X-Hub-Signature-256``)."""

from __future__ import annotations

import hashlib
import hmac


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """Constant-time check over bytes; an empty secret never authenticates anything."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    # Starlette decodes header bytes as latin-1, so attacker-chosen headers can hold non-ASCII text, which
    # ``hmac.compare_digest`` rejects with TypeError when given ``str``.
    received = header.strip().encode("utf-8", errors="replace")
    return hmac.compare_digest(sign(secret, body).encode("ascii"), received)
