"""Canonical encodings for hashes and JSON transport."""

from __future__ import annotations

import base64
import json
from typing import Any, Iterable


def pack(parts: Iterable[bytes]) -> bytes:
    """Length-prefix a sequence to prevent concatenation ambiguity."""
    output = bytearray()
    for part in parts:
        output.extend(len(part).to_bytes(4, "big"))
        output.extend(part)
    return bytes(output)


def int_to_bytes(value: int, length: int) -> bytes:
    if value < 0:
        raise ValueError("negative integers are not supported")
    return value.to_bytes(length, "big")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

