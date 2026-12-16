"""Cryptographic primitives using Python standard library only (HS256 JWT + SHA-256 chaining)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Any

from .exceptions import InvalidTokenError


def b64url_encode(data: bytes) -> str:
    """Encode bytes using unpadded URL-safe Base64 (RFC 7515)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Decode unpadded URL-safe Base64 string into bytes."""
    if not isinstance(segment, str) or not segment:
        raise InvalidTokenError("Empty base64url segment")
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise InvalidTokenError(f"Malformed base64url segment: {exc}") from exc


def canonical_json(data: Any) -> bytes:
    """Serialize JSON deterministically for cryptographic hashing and signing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


class KeyRing:
    """Manages HMAC-SHA256 signing keys with key-ID (`kid`) rotation support."""

    def __init__(self, primary_secret: bytes | str | None = None, primary_kid: str = "wag-key-1") -> None:
        if primary_secret is None:
            secret_bytes = secrets.token_bytes(32)
        elif isinstance(primary_secret, str):
            secret_bytes = primary_secret.encode("utf-8")
        else:
            secret_bytes = primary_secret

        if len(secret_bytes) < 16:
            raise ValueError("Signing key must be at least 16 bytes for HMAC-SHA256 security")

        self._keys: dict[str, bytes] = {primary_kid: secret_bytes}
        self._primary_kid = primary_kid

    @property
    def primary_kid(self) -> str:
        return self._primary_kid

    def add_key(self, kid: str, secret: bytes | str, *, make_primary: bool = False) -> None:
        secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
        if len(secret_bytes) < 16:
            raise ValueError("Signing key must be at least 16 bytes")
        self._keys[kid] = secret_bytes
        if make_primary:
            self._primary_kid = kid

    def remove_key(self, kid: str) -> None:
        if kid == self._primary_kid:
            raise ValueError("Cannot remove the active primary signing key")
        self._keys.pop(kid, None)

    def get_key(self, kid: str) -> bytes | None:
        return self._keys.get(kid)


def sign_jwt(payload: dict[str, Any], keyring: KeyRing, *, kid: str | None = None) -> str:
    """Sign a compact JWT using HS256 and KeyRing."""
    active_kid = kid or keyring.primary_kid
    secret = keyring.get_key(active_kid)
    if secret is None:
        raise ValueError(f"Unknown signing key id: {active_kid}")

    header = {"alg": "HS256", "typ": "WAG+JWT", "kid": active_kid}
    header_b64 = b64url_encode(canonical_json(header))
    payload_b64 = b64url_encode(canonical_json(payload))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{b64url_encode(signature)}"


def verify_jwt(token: str, keyring: KeyRing) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify JWT signature and return (header, payload)."""
    if not isinstance(token, str):
        raise InvalidTokenError("Token must be a string")

    parts = token.strip().split(".")
    if len(parts) != 3:
        raise InvalidTokenError("Token must have exactly 3 JWT segments")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except InvalidTokenError:
        raise
    except Exception as exc:
        raise InvalidTokenError(f"Invalid JSON in token: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise InvalidTokenError("JWT header and payload must be JSON objects")

    if header.get("alg") != "HS256":
        raise InvalidTokenError(f"Unsupported JWT algorithm: {header.get('alg')}")

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise InvalidTokenError("Missing key id (kid) in JWT header")

    secret = keyring.get_key(kid)
    if secret is None:
        raise InvalidTokenError(f"Unknown signing key id: {kid}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    actual_sig = b64url_decode(sig_b64)

    if not hmac.compare_digest(expected_sig, actual_sig):
        raise InvalidTokenError("Token signature verification failed")

    return header, payload
