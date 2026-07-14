"""Shared-secret HMAC baseline used only for experimental comparison."""

from __future__ import annotations

import hashlib
import hmac

from .encoding import pack

DOMAIN = b"ZK-NGN-AUTH/HMAC-BASELINE/v1"


def respond(secret: bytes, statement: bytes, nonce: bytes) -> bytes:
    if len(secret) < 32:
        raise ValueError("baseline secret must contain at least 256 bits")
    return hmac.new(secret, pack((DOMAIN, statement, nonce)), hashlib.sha256).digest()


def verify_response(secret: bytes, statement: bytes, nonce: bytes, response: bytes) -> bool:
    return hmac.compare_digest(respond(secret, statement, nonce), response)

