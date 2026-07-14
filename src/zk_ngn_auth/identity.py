"""Pairwise pseudonymous credentials for network/slice realms."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from .encoding import b64u, int_to_bytes, pack
from .groups import PrimeOrderGroup, RFC5114_GROUP24
from .schnorr import public_from_secret


@dataclass(frozen=True)
class PairwiseCredential:
    realm: str
    pseudonym: str
    secret: int
    public_key: int


def new_master_seed() -> bytes:
    return secrets.token_bytes(32)


def derive_pairwise_credential(
    master_seed: bytes,
    realm: str,
    *,
    profile: PrimeOrderGroup = RFC5114_GROUP24,
) -> PairwiseCredential:
    if len(master_seed) < 32:
        raise ValueError("master seed must contain at least 256 bits")
    if not realm or len(realm) > 256:
        raise ValueError("realm must contain 1 to 256 characters")
    seed = hmac.new(
        master_seed,
        pack((b"ZK-NGN-AUTH/PAIRWISE/v1", realm.encode("utf-8"))),
        hashlib.sha512,
    ).digest()
    counter = 0
    while True:
        material = hashlib.shake_256(seed + counter.to_bytes(4, "big")).digest(
            profile.scalar_bytes
        )
        secret = int.from_bytes(material, "big")
        if 1 <= secret < profile.q:
            break
        counter += 1
    public_key = public_from_secret(secret, profile)
    public_bytes = int_to_bytes(public_key, profile.element_bytes)
    pseudonym = "ue-" + b64u(
        hashlib.sha256(
            pack((b"ZK-NGN-AUTH/PSEUDONYM/v1", realm.encode("utf-8"), public_bytes))
        ).digest()[:16]
    )
    return PairwiseCredential(realm, pseudonym, secret, public_key)

