"""Encryption for secrets stored in the database (e.g. the URLScan API key).

Fernet (AES-128-CBC + HMAC-SHA256) with a key derived from SECRET_KEY via
HKDF, so no extra key needs managing. Rotating SECRET_KEY makes stored
secrets unreadable; they then fall back to the environment value and can be
re-entered in Admin → Settings.
"""
from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _fernet(secret_key: str) -> Fernet:
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"scamhunt-app-settings",
        info=b"fernet-v1",
    ).derive(secret_key.encode("utf-8"))
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(secret_key: str, plaintext: str) -> str:
    return _fernet(secret_key).encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(secret_key: str, token: str) -> str | None:
    """Plaintext, or None if the token is corrupt or SECRET_KEY changed."""
    try:
        return _fernet(secret_key).decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return None


def mask_secret(value: str | None) -> str:
    if not value:
        return ""
    return "•" * 8 + value[-4:] if len(value) > 8 else "•" * len(value)
