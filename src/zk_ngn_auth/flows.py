"""High-level UE and slice-verifier flows used by demos and tests."""

from __future__ import annotations

from dataclasses import dataclass

from .context import AuthContext
from .identity import PairwiseCredential
from .schnorr import SchnorrProof, prove
from .verifier import Challenge, SliceVerifier, VerificationResult


@dataclass
class UserEquipment:
    credential: PairwiseCredential

    def create_proof(self, challenge: Challenge, context: AuthContext) -> SchnorrProof:
        if challenge.pseudonym != self.credential.pseudonym:
            raise ValueError("challenge targets another pseudonym")
        return prove(
            self.credential.secret,
            self.credential.public_key,
            context.canonical_bytes(),
            challenge.nonce,
        )


def authenticate(
    ue: UserEquipment,
    verifier: SliceVerifier,
    context: AuthContext,
) -> VerificationResult:
    challenge = verifier.issue_challenge(ue.credential.pseudonym, context)
    proof = ue.create_proof(challenge, context)
    return verifier.verify_proof(
        challenge.challenge_id,
        ue.credential.pseudonym,
        context,
        proof,
    )

