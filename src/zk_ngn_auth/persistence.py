"""Bootstrap and load separate UE-private and verifier-public state."""

from __future__ import annotations

import json
import os
from pathlib import Path

from .encoding import b64u, b64u_decode, int_to_bytes
from .groups import RFC5114_GROUP24
from .identity import PairwiseCredential, derive_pairwise_credential, new_master_seed


def bootstrap_state(output_dir: str | Path, network_name: str, slice_id: str) -> dict[str, str]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    realm = f"{network_name}|{slice_id}"
    credential = derive_pairwise_credential(new_master_seed(), realm)
    private_path = output / "ue_credential.json"
    registry_path = output / "verifier_registry.json"
    private_data = {
        "schema_version": "1.0",
        "realm": credential.realm,
        "pseudonym": credential.pseudonym,
        "group": RFC5114_GROUP24.name,
        "secret": b64u(int_to_bytes(credential.secret, RFC5114_GROUP24.scalar_bytes)),
        "public_key": b64u(
            int_to_bytes(credential.public_key, RFC5114_GROUP24.element_bytes)
        ),
    }
    registry_data = {
        "schema_version": "1.0",
        "group": RFC5114_GROUP24.name,
        "credentials": {
            credential.pseudonym: {
                "realm": credential.realm,
                "public_key": private_data["public_key"],
            }
        },
    }
    private_path.write_text(json.dumps(private_data, indent=2) + "\n", encoding="utf-8")
    os.chmod(private_path, 0o600)
    registry_path.write_text(json.dumps(registry_data, indent=2) + "\n", encoding="utf-8")
    return {"ue_credential": str(private_path), "verifier_registry": str(registry_path)}


def load_credential(path: str | Path) -> PairwiseCredential:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("group") != RFC5114_GROUP24.name:
        raise ValueError("unsupported credential group")
    secret_bytes = b64u_decode(data["secret"])
    public_bytes = b64u_decode(data["public_key"])
    if len(secret_bytes) != RFC5114_GROUP24.scalar_bytes:
        raise ValueError("invalid secret scalar length")
    if len(public_bytes) != RFC5114_GROUP24.element_bytes:
        raise ValueError("invalid public key length")
    return PairwiseCredential(
        realm=data["realm"],
        pseudonym=data["pseudonym"],
        secret=int.from_bytes(secret_bytes, "big"),
        public_key=int.from_bytes(public_bytes, "big"),
    )


def load_registry(path: str | Path) -> dict[str, tuple[int, str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("group") != RFC5114_GROUP24.name:
        raise ValueError("unsupported registry group")
    result: dict[str, tuple[int, str]] = {}
    for pseudonym, record in data["credentials"].items():
        public_bytes = b64u_decode(record["public_key"])
        if len(public_bytes) != RFC5114_GROUP24.element_bytes:
            raise ValueError("invalid public key length")
        result[pseudonym] = (int.from_bytes(public_bytes, "big"), record["realm"])
    return result

