"""Stateful verifier with one-time challenges and replay protection."""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from .context import AuthContext
from .encoding import b64u
from .groups import PrimeOrderGroup, RFC5114_GROUP24
from .schnorr import SchnorrProof, verify


@dataclass(frozen=True)
class Challenge:
    challenge_id: str
    pseudonym: str
    nonce: bytes
    context_digest: str
    issued_at: float
    expires_at: float

    def to_dict(self) -> dict[str, object]:
        return {
            "challenge_id": self.challenge_id,
            "pseudonym": self.pseudonym,
            "nonce": b64u(self.nonce),
            "context_digest": self.context_digest,
            "issued_at": round(self.issued_at, 6),
            "expires_at": round(self.expires_at, 6),
        }


@dataclass(frozen=True)
class VerificationResult:
    accepted: bool
    reason: str
    pseudonym: str
    duration_ms: float

    def to_dict(self) -> dict[str, object]:
        return {
            "accepted": self.accepted,
            "reason": self.reason,
            "pseudonym": self.pseudonym,
            "duration_ms": round(self.duration_ms, 6),
        }


class SliceVerifier:
    def __init__(
        self,
        *,
        challenge_ttl_seconds: float = 30.0,
        clock: Callable[[], float] = time.time,
        profile: PrimeOrderGroup = RFC5114_GROUP24,
    ) -> None:
        if challenge_ttl_seconds <= 0:
            raise ValueError("challenge TTL must be positive")
        self.challenge_ttl_seconds = challenge_ttl_seconds
        self.clock = clock
        self.profile = profile
        self._registry: dict[str, tuple[int, str]] = {}
        self._challenges: dict[str, Challenge] = {}
        self.audit_log: list[dict[str, object]] = []

    def enroll(self, pseudonym: str, public_key: int, realm: str) -> None:
        if not pseudonym or not realm:
            raise ValueError("pseudonym and realm are required")
        if not self.profile.validate_element(public_key):
            raise ValueError("invalid public key")
        existing = self._registry.get(pseudonym)
        if existing is not None and existing != (public_key, realm):
            raise ValueError("pseudonym is already bound to another credential")
        self._registry[pseudonym] = (public_key, realm)

    def export_public_registry(self) -> dict[str, dict[str, object]]:
        return {
            pseudonym: {
                "public_key": public_key,
                "realm": realm,
                "group": self.profile.name,
            }
            for pseudonym, (public_key, realm) in sorted(self._registry.items())
        }

    def issue_challenge(self, pseudonym: str, context: AuthContext) -> Challenge:
        record = self._registry.get(pseudonym)
        if record is None:
            raise KeyError("unknown pseudonym")
        _, realm = record
        if realm != context.realm:
            raise ValueError("credential is not enrolled for this network/slice realm")
        now = self.clock()
        digest = hashlib.sha256(context.canonical_bytes()).hexdigest()
        challenge = Challenge(
            challenge_id=str(uuid.uuid4()),
            pseudonym=pseudonym,
            nonce=secrets.token_bytes(32),
            context_digest=digest,
            issued_at=now,
            expires_at=now + self.challenge_ttl_seconds,
        )
        self._challenges[challenge.challenge_id] = challenge
        return challenge

    def verify_proof(
        self,
        challenge_id: str,
        pseudonym: str,
        context: AuthContext,
        proof: SchnorrProof,
    ) -> VerificationResult:
        started = time.perf_counter_ns()
        challenge = self._challenges.pop(challenge_id, None)
        reason = "accepted"
        accepted = False
        if challenge is None:
            reason = "unknown-or-consumed-challenge"
        elif challenge.pseudonym != pseudonym:
            reason = "pseudonym-mismatch"
        elif self.clock() > challenge.expires_at:
            reason = "expired-challenge"
        elif hashlib.sha256(context.canonical_bytes()).hexdigest() != challenge.context_digest:
            reason = "context-mismatch"
        else:
            record = self._registry.get(pseudonym)
            if record is None:
                reason = "unknown-pseudonym"
            else:
                public_key, realm = record
                if realm != context.realm:
                    reason = "realm-mismatch"
                elif verify(
                    public_key,
                    context.canonical_bytes(),
                    challenge.nonce,
                    proof,
                    profile=self.profile,
                ):
                    accepted = True
                else:
                    reason = "invalid-proof"
        duration_ms = (time.perf_counter_ns() - started) / 1_000_000
        result = VerificationResult(accepted, reason, pseudonym, duration_ms)
        self.audit_log.append(
            {
                "event": "zk-authentication",
                "challenge_id": challenge_id,
                **result.to_dict(),
            }
        )
        return result

