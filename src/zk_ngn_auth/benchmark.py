"""Reproducible timing and message-size benchmark."""

from __future__ import annotations

import csv
import json
import math
import os
import platform
import secrets
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

from .baseline import respond as hmac_respond
from .baseline import verify_response as hmac_verify
from .context import AuthContext
from .encoding import b64u, canonical_json
from .flows import UserEquipment
from .identity import derive_pairwise_credential, new_master_seed
from .schnorr import prove, verify
from .verifier import SliceVerifier


def _stats(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    p95_index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return {
        "mean_ms": round(statistics.fmean(ordered), 6),
        "median_ms": round(statistics.median(ordered), 6),
        "p95_ms": round(ordered[p95_index], 6),
        "min_ms": round(ordered[0], 6),
        "max_ms": round(ordered[-1], 6),
        "stdev_ms": round(statistics.pstdev(ordered), 6),
    }


def _measure(callable_) -> tuple[object, float]:
    started = time.perf_counter_ns()
    value = callable_()
    return value, (time.perf_counter_ns() - started) / 1_000_000


def run_benchmark(iterations: int = 200, warmup: int = 10) -> dict[str, object]:
    if iterations < 10:
        raise ValueError("at least 10 benchmark iterations are required")
    if warmup < 0:
        raise ValueError("warmup cannot be negative")

    context = AuthContext(
        network_name="5G:mnc099.mcc999.3gppnetwork.org",
        slice_id="S-NSSAI:1-010203",
        service="industrial-control",
    )
    credential = derive_pairwise_credential(new_master_seed(), context.realm)
    statement = context.canonical_bytes()
    hmac_secret = secrets.token_bytes(32)

    for _ in range(warmup):
        nonce = secrets.token_bytes(32)
        proof = prove(credential.secret, credential.public_key, statement, nonce)
        if not verify(credential.public_key, statement, nonce, proof):
            raise RuntimeError("warmup proof failed")

    zkp_prove_ms: list[float] = []
    zkp_verify_ms: list[float] = []
    hmac_prove_ms: list[float] = []
    hmac_verify_ms: list[float] = []
    zkp_e2e_ms: list[float] = []

    last_proof = None
    last_nonce = None
    for _ in range(iterations):
        nonce = secrets.token_bytes(32)
        proof, duration = _measure(
            lambda: prove(credential.secret, credential.public_key, statement, nonce)
        )
        zkp_prove_ms.append(duration)
        accepted, duration = _measure(
            lambda: verify(credential.public_key, statement, nonce, proof)
        )
        if not accepted:
            raise RuntimeError("valid ZKP was rejected during benchmark")
        zkp_verify_ms.append(duration)

        mac, duration = _measure(lambda: hmac_respond(hmac_secret, statement, nonce))
        hmac_prove_ms.append(duration)
        accepted, duration = _measure(
            lambda: hmac_verify(hmac_secret, statement, nonce, mac)
        )
        if not accepted:
            raise RuntimeError("valid HMAC was rejected during benchmark")
        hmac_verify_ms.append(duration)
        last_proof = proof
        last_nonce = nonce

    verifier_state = SliceVerifier()
    verifier_state.enroll(credential.pseudonym, credential.public_key, credential.realm)
    ue = UserEquipment(credential)
    for _ in range(iterations):
        started = time.perf_counter_ns()
        challenge = verifier_state.issue_challenge(credential.pseudonym, context)
        proof = ue.create_proof(challenge, context)
        outcome = verifier_state.verify_proof(
            challenge.challenge_id,
            credential.pseudonym,
            context,
            proof,
        )
        if not outcome.accepted:
            raise RuntimeError("end-to-end authentication failed")
        zkp_e2e_ms.append((time.perf_counter_ns() - started) / 1_000_000)

    assert last_proof is not None and last_nonce is not None
    sample_challenge = verifier_state.issue_challenge(credential.pseudonym, context)
    zkp_message = {
        "challenge_id": sample_challenge.challenge_id,
        "pseudonym": credential.pseudonym,
        "context": context.to_dict(),
        "proof": last_proof.to_dict(),
    }
    hmac_message = {
        "challenge_id": sample_challenge.challenge_id,
        "pseudonym": credential.pseudonym,
        "context": context.to_dict(),
        "response": b64u(hmac_respond(hmac_secret, statement, last_nonce)),
    }
    challenge_request = {
        "pseudonym": credential.pseudonym,
        "context": context.to_dict(),
    }
    challenge_response = sample_challenge.to_dict()

    return {
        "schema_version": "1.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "iterations": iterations,
        "warmup": warmup,
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "processor": platform.processor() or "not-reported",
            "cpu_count": os.cpu_count(),
        },
        "profile": {
            "proof": "Schnorr NIZK with Fiat-Shamir transform",
            "group": "RFC 5114 MODP 2048/256 (group 24)",
            "hash": "SHA-256",
            "challenge_nonce_bytes": 32,
        },
        "metrics": {
            "zkp_prove": _stats(zkp_prove_ms),
            "zkp_verify": _stats(zkp_verify_ms),
            "zkp_end_to_end": _stats(zkp_e2e_ms),
            "hmac_respond": _stats(hmac_prove_ms),
            "hmac_verify": _stats(hmac_verify_ms),
        },
        "payload_bytes": {
            "challenge_request_json": len(canonical_json(challenge_request)),
            "challenge_response_json": len(canonical_json(challenge_response)),
            "zkp_authentication_json": len(canonical_json(zkp_message)),
            "hmac_authentication_json": len(canonical_json(hmac_message)),
            "binary_zkp_commitment_plus_response": 256 + 32,
            "binary_hmac_response": 32,
        },
        "verifier_secret_state": {
            "zkp": "public key, realm, one-time challenge state",
            "hmac": "shared long-term secret, one-time challenge state",
        },
    }


def write_json(result: dict[str, object], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def write_csv(result: dict[str, object], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    metrics = result["metrics"]
    assert isinstance(metrics, dict)
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["operation", "mean_ms", "median_ms", "p95_ms", "min_ms", "max_ms", "stdev_ms"]
        )
        for operation, values in metrics.items():
            assert isinstance(values, dict)
            writer.writerow(
                [
                    operation,
                    values["mean_ms"],
                    values["median_ms"],
                    values["p95_ms"],
                    values["min_ms"],
                    values["max_ms"],
                    values["stdev_ms"],
                ]
            )

