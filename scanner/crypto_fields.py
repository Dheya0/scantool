"""Transparent field-level encryption for persisted scan reports and evidence.

New values are encrypted with Fernet before they reach the database driver.
Legacy plaintext rows remain readable and are encrypted on their next write.
For key rotation, SCANNER_EVIDENCE_ENCRYPTION_KEYS accepts a semicolon-separated
key ring: the first key encrypts new values and all listed keys can decrypt old
values. Keep prior keys until all data encrypted with them has been re-written.
"""
from __future__ import annotations

import base64
import hashlib
import os
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.types import Text, TypeDecorator


_ENCRYPTED_PREFIX = "enc:v1:"
_DEVELOPMENT_SECRET = "a-super-secret-key-for-development"


@lru_cache(maxsize=16)
def _fernet_for_config(raw_material: str, is_derived: bool) -> Fernet:
    if is_derived:
        digest = hashlib.sha256(
            b"ethical-scanner-evidence-v1:" + raw_material.encode("utf-8")
        ).digest()
        key = base64.urlsafe_b64encode(digest)
    else:
        try:
            key = raw_material.encode("ascii")
            # Validate at configuration load time, not after data has been written.
            Fernet(key)
        except (UnicodeEncodeError, ValueError) as exc:
            raise RuntimeError(
                "SCANNER_EVIDENCE_ENCRYPTION_KEY(S) must contain valid Fernet keys."
            ) from exc
    return Fernet(key)


def _fernet_key_ring() -> list[Fernet]:
    configured_ring = (os.getenv("SCANNER_EVIDENCE_ENCRYPTION_KEYS") or "").strip()
    configured_single = (os.getenv("SCANNER_EVIDENCE_ENCRYPTION_KEY") or "").strip()
    configured = configured_ring or configured_single
    if configured:
        materials = [item.strip() for item in configured.split(";") if item.strip()]
        if not materials:
            raise RuntimeError("The configured evidence encryption key ring is empty.")
        return [_fernet_for_config(item, False) for item in materials]

    # Compatibility fallback keeps deployments working without a new setting.
    # Production startup already requires a unique FLASK_SECRET_KEY. A dedicated
    # evidence key is preferred so Flask session-key rotation is independent.
    secret = (os.getenv("FLASK_SECRET_KEY") or _DEVELOPMENT_SECRET).strip()
    if not secret:
        raise RuntimeError("No key material is available for evidence encryption.")
    return [_fernet_for_config(secret, True)]


class EncryptedText(TypeDecorator):
    """SQLAlchemy Text column encrypted transparently at rest."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        plaintext = value if isinstance(value, str) else str(value)
        if plaintext.startswith(_ENCRYPTED_PREFIX):
            # Avoid double-encrypting values supplied by a migration or bulk copy.
            return plaintext
        key_ring = _fernet_key_ring()
        token = key_ring[0].encrypt(plaintext.encode("utf-8")).decode("ascii")
        return _ENCRYPTED_PREFIX + token

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        stored = value if isinstance(value, str) else str(value)
        if not stored.startswith(_ENCRYPTED_PREFIX):
            # Existing records written before this type was deployed remain readable.
            return stored

        token = stored[len(_ENCRYPTED_PREFIX):].encode("ascii")
        for cipher in _fernet_key_ring():
            try:
                return cipher.decrypt(token).decode("utf-8")
            except (InvalidToken, UnicodeDecodeError):
                continue
        raise RuntimeError(
            "Encrypted scan evidence could not be decrypted. Check the evidence key ring."
        )
