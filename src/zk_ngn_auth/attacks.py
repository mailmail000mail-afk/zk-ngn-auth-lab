"""Deterministic security scenarios for the experimental report."""

from __future__ import annotations

import secrets

from .context import AuthContext
from .flows import UserEquipment, authenticate
from .groups import RFC5114_GROUP24
from .identity import derive_pairwise_credential, new_master_seed
from .schnorr import (
    SchnorrProof,
    generate_keypair,
    prove,
    recover_secret_from_reused_ephemeral,
)
from .verifier import SliceVerifier


def run_attack_scenarios() -> list[dict[str, object]]:
    profile = RFC5114_GROUP24
    master = new_master_seed()
    context = AuthContext(
        network_name="5G:mnc099.mcc999.3gppnetwork.org",
        slice_id="S-NSSAI:1-010203",
        service="industrial-control",
    )
    credential = derive_pairwise_credential(master, context.realm)
    ue = UserEquipment(credential)
    verifier = SliceVerifier()
    verifier.enroll(credential.pseudonym, credential.public_key, credential.realm)
    results: list[dict[str, object]] = []

    honest = authenticate(ue, verifier, context)
    results.append(
        {
            "scenario": "honest-prover",
            "expected": "accept",
            "observed": "accept" if honest.accepted else "reject",
            "passed": honest.accepted,
            "reason": honest.reason,
        }
    )

    wrong_secret, _ = generate_keypair()
    wrong_challenge = verifier.issue_challenge(credential.pseudonym, context)
    wrong_proof = prove(
        wrong_secret,
        credential.public_key,
        context.canonical_bytes(),
        wrong_challenge.nonce,
    )
    wrong_result = verifier.verify_proof(
        wrong_challenge.challenge_id,
        credential.pseudonym,
        context,
        wrong_proof,
    )
    results.append(
        {
            "scenario": "wrong-secret",
            "expected": "reject",
            "observed": "accept" if wrong_result.accepted else "reject",
            "passed": not wrong_result.accepted,
            "reason": wrong_result.reason,
        }
    )

    original_challenge = verifier.issue_challenge(credential.pseudonym, context)
    original_proof = ue.create_proof(original_challenge, context)
    tampered_context = AuthContext(
        network_name=context.network_name,
        slice_id="S-NSSAI:1-999999",
        service=context.service,
    )
    tampered = verifier.verify_proof(
        original_challenge.challenge_id,
        credential.pseudonym,
        tampered_context,
        original_proof,
    )
    results.append(
        {
            "scenario": "context-substitution",
            "expected": "reject",
            "observed": "accept" if tampered.accepted else "reject",
            "passed": not tampered.accepted and tampered.reason == "context-mismatch",
            "reason": tampered.reason,
        }
    )

    replay_challenge = verifier.issue_challenge(credential.pseudonym, context)
    replay_proof = ue.create_proof(replay_challenge, context)
    first = verifier.verify_proof(
        replay_challenge.challenge_id,
        credential.pseudonym,
        context,
        replay_proof,
    )
    second = verifier.verify_proof(
        replay_challenge.challenge_id,
        credential.pseudonym,
        context,
        replay_proof,
    )
    results.append(
        {
            "scenario": "replay",
            "expected": "first-accept-second-reject",
            "observed": f"{'accept' if first.accepted else 'reject'}-"
            f"{'accept' if second.accepted else 'reject'}",
            "passed": first.accepted and not second.accepted,
            "reason": second.reason,
        }
    )

    forged_commitment = pow(profile.g, secrets.randbelow(profile.q - 1) + 1, profile.p)
    forged = SchnorrProof(
        commitment=forged_commitment,
        response=secrets.randbelow(profile.q),
    )
    forged_challenge = verifier.issue_challenge(credential.pseudonym, context)
    forged_result = verifier.verify_proof(
        forged_challenge.challenge_id,
        credential.pseudonym,
        context,
        forged,
    )
    results.append(
        {
            "scenario": "random-forgery",
            "expected": "reject",
            "observed": "accept" if forged_result.accepted else "reject",
            "passed": not forged_result.accepted,
            "reason": forged_result.reason,
        }
    )

    slice_b = AuthContext(
        network_name=context.network_name,
        slice_id="S-NSSAI:1-0A0B0C",
        service="public-video",
    )
    credential_b = derive_pairwise_credential(master, slice_b.realm)
    results.append(
        {
            "scenario": "cross-slice-correlation",
            "expected": "different-pseudonyms-and-public-keys",
            "observed": "different"
            if (
                credential.pseudonym != credential_b.pseudonym
                and credential.public_key != credential_b.public_key
            )
            else "same",
            "passed": credential.pseudonym != credential_b.pseudonym
            and credential.public_key != credential_b.public_key,
            "reason": "pairwise-derivation",
        }
    )

    registry = verifier.export_public_registry()
    serialized_registry = repr(registry).lower()
    results.append(
        {
            "scenario": "verifier-database-exposure",
            "expected": "public-data-only",
            "observed": "public-data-only"
            if "secret" not in serialized_registry
            else "secret-present",
            "passed": "secret" not in serialized_registry,
            "reason": "verifier-stores-public-key-and-realm",
        }
    )

    reused_ephemeral = secrets.randbelow(profile.q - 1) + 1
    nonce_1 = secrets.token_bytes(32)
    nonce_2 = secrets.token_bytes(32)
    statement_1 = context.canonical_bytes()
    statement_2 = AuthContext(
        network_name=context.network_name,
        slice_id=context.slice_id,
        service=context.service,
        action="reauthenticate",
    ).canonical_bytes()
    proof_1 = prove(
        credential.secret,
        credential.public_key,
        statement_1,
        nonce_1,
        ephemeral=reused_ephemeral,
    )
    proof_2 = prove(
        credential.secret,
        credential.public_key,
        statement_2,
        nonce_2,
        ephemeral=reused_ephemeral,
    )
    recovered = recover_secret_from_reused_ephemeral(
        credential.public_key,
        statement_1,
        nonce_1,
        proof_1,
        statement_2,
        nonce_2,
        proof_2,
    )
    results.append(
        {
            "scenario": "ephemeral-reuse-negative-control",
            "expected": "secret-recoverable",
            "observed": "secret-recovered"
            if recovered == credential.secret
            else "extraction-failed",
            "passed": recovered == credential.secret,
            "reason": "demonstrates-why-fresh-randomness-is-mandatory",
        }
    )
    return results

