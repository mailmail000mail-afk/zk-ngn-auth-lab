"""Schnorr proof of knowledge with a Fiat-Shamir challenge.

The equations follow RFC 8235's finite-field notation:

    A = g^a mod p                  public key
    V = g^v mod p                  commitment
    c = H(domain, group, V, A, statement, nonce)
    r = v - a*c mod q              response
    accept iff V = g^r * A^c mod p

No private scalar is serialized or sent to the verifier.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from .encoding import b64u, b64u_decode, int_to_bytes, pack
from .groups import PrimeOrderGroup, RFC5114_GROUP24

DOMAIN = b"ZK-NGN-AUTH/SCHNORR-FS/v1"


@dataclass(frozen=True)
class SchnorrProof:
    commitment: int
    response: int
    scheme: str = "schnorr-fiat-shamir-v1"
    group: str = RFC5114_GROUP24.name

    def to_dict(self, profile: PrimeOrderGroup = RFC5114_GROUP24) -> dict[str, str]:
        return {
            "scheme": self.scheme,
            "group": self.group,
            "commitment": b64u(int_to_bytes(self.commitment, profile.element_bytes)),
            "response": b64u(int_to_bytes(self.response, profile.scalar_bytes)),
        }

    @classmethod
    def from_dict(
        cls,
        value: dict[str, str],
        profile: PrimeOrderGroup = RFC5114_GROUP24,
    ) -> "SchnorrProof":
        expected = {"scheme", "group", "commitment", "response"}
        if set(value) != expected:
            raise ValueError("invalid proof fields")
        commitment_bytes = b64u_decode(value["commitment"])
        response_bytes = b64u_decode(value["response"])
        if len(commitment_bytes) != profile.element_bytes:
            raise ValueError("invalid commitment length")
        if len(response_bytes) != profile.scalar_bytes:
            raise ValueError("invalid response length")
        proof = cls(
            commitment=int.from_bytes(commitment_bytes, "big"),
            response=int.from_bytes(response_bytes, "big"),
            scheme=value["scheme"],
            group=value["group"],
        )
        if proof.scheme != "schnorr-fiat-shamir-v1" or proof.group != profile.name:
            raise ValueError("unsupported proof profile")
        return proof


def generate_keypair(
    profile: PrimeOrderGroup = RFC5114_GROUP24,
) -> tuple[int, int]:
    secret = secrets.randbelow(profile.q - 1) + 1
    return secret, pow(profile.g, secret, profile.p)


def public_from_secret(
    secret: int,
    profile: PrimeOrderGroup = RFC5114_GROUP24,
) -> int:
    if not 1 <= secret < profile.q:
        raise ValueError("secret scalar is outside [1, q-1]")
    return pow(profile.g, secret, profile.p)


def _challenge(
    public_key: int,
    commitment: int,
    statement: bytes,
    nonce: bytes,
    profile: PrimeOrderGroup,
) -> int:
    transcript = pack(
        (
            DOMAIN,
            profile.name.encode("ascii"),
            int_to_bytes(profile.g, profile.element_bytes),
            int_to_bytes(commitment, profile.element_bytes),
            int_to_bytes(public_key, profile.element_bytes),
            statement,
            nonce,
        )
    )
    return int.from_bytes(hashlib.sha256(transcript).digest(), "big") % profile.q


def prove(
    secret: int,
    public_key: int,
    statement: bytes,
    nonce: bytes,
    *,
    profile: PrimeOrderGroup = RFC5114_GROUP24,
    ephemeral: int | None = None,
) -> SchnorrProof:
    if not 1 <= secret < profile.q:
        raise ValueError("secret scalar is outside [1, q-1]")
    if not profile.validate_element(public_key):
        raise ValueError("invalid public key")
    if len(nonce) < 16:
        raise ValueError("nonce must contain at least 128 bits")
    v = ephemeral if ephemeral is not None else secrets.randbelow(profile.q - 1) + 1
    if not 1 <= v < profile.q:
        raise ValueError("ephemeral scalar is outside [1, q-1]")
    commitment = pow(profile.g, v, profile.p)
    challenge = _challenge(public_key, commitment, statement, nonce, profile)
    response = (v - secret * challenge) % profile.q
    return SchnorrProof(commitment=commitment, response=response, group=profile.name)


def verify(
    public_key: int,
    statement: bytes,
    nonce: bytes,
    proof: SchnorrProof,
    *,
    profile: PrimeOrderGroup = RFC5114_GROUP24,
) -> bool:
    if proof.scheme != "schnorr-fiat-shamir-v1" or proof.group != profile.name:
        return False
    if len(nonce) < 16:
        return False
    if not profile.validate_element(public_key):
        return False
    if not profile.validate_element(proof.commitment):
        return False
    if not 0 <= proof.response < profile.q:
        return False
    challenge = _challenge(public_key, proof.commitment, statement, nonce, profile)
    reconstructed = (
        pow(profile.g, proof.response, profile.p)
        * pow(public_key, challenge, profile.p)
    ) % profile.p
    return secrets.compare_digest(
        int_to_bytes(reconstructed, profile.element_bytes),
        int_to_bytes(proof.commitment, profile.element_bytes),
    )


def recover_secret_from_reused_ephemeral(
    public_key: int,
    statement_1: bytes,
    nonce_1: bytes,
    proof_1: SchnorrProof,
    statement_2: bytes,
    nonce_2: bytes,
    proof_2: SchnorrProof,
    *,
    profile: PrimeOrderGroup = RFC5114_GROUP24,
) -> int:
    """Educational extractor for the catastrophic nonce-reuse scenario."""
    if proof_1.commitment != proof_2.commitment:
        raise ValueError("proofs do not reuse the same commitment")
    c1 = _challenge(public_key, proof_1.commitment, statement_1, nonce_1, profile)
    c2 = _challenge(public_key, proof_2.commitment, statement_2, nonce_2, profile)
    denominator = (c2 - c1) % profile.q
    if denominator == 0:
        raise ValueError("challenges are equal; extraction is undefined")
    # r1-r2 = a*(c2-c1) mod q
    return ((proof_1.response - proof_2.response) * pow(denominator, -1, profile.q)) % profile.q

