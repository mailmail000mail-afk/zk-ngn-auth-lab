"""Command-line interface for demos, tests and experiments."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .attacks import run_attack_scenarios
from .benchmark import run_benchmark, write_csv, write_json
from .context import AuthContext
from .flows import UserEquipment, authenticate
from .http_demo import run_client, serve
from .identity import derive_pairwise_credential, new_master_seed
from .persistence import bootstrap_state
from .verifier import SliceVerifier


DEFAULT_NETWORK = "5G:mnc099.mcc999.3gppnetwork.org"
DEFAULT_SLICE = "S-NSSAI:1-010203"
DEFAULT_SERVICE = "industrial-control"


def _context(args: argparse.Namespace) -> AuthContext:
    return AuthContext(
        network_name=args.network,
        slice_id=args.slice,
        service=args.service,
        audience=getattr(args, "audience", "AAA-S"),
        action=getattr(args, "action", "access"),
    )


def _add_context_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--network", default=DEFAULT_NETWORK)
    parser.add_argument("--slice", default=DEFAULT_SLICE)
    parser.add_argument("--service", default=DEFAULT_SERVICE)


def _demo(args: argparse.Namespace) -> int:
    context = _context(args)
    credential = derive_pairwise_credential(new_master_seed(), context.realm)
    ue = UserEquipment(credential)
    verifier = SliceVerifier()
    verifier.enroll(credential.pseudonym, credential.public_key, credential.realm)
    result = authenticate(ue, verifier, context)
    payload = {
        "scenario": "5G/6G slice-specific secondary authentication model",
        "context": context.to_dict(),
        "pseudonym": credential.pseudonym,
        "verifier_secret_material": False,
        "result": result.to_dict(),
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if result.accepted else 1


def _attacks(args: argparse.Namespace) -> int:
    results = run_attack_scenarios()
    payload = {
        "scenarios": results,
        "passed": sum(bool(item["passed"]) for item in results),
        "total": len(results),
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if args.output:
        write_json(payload, args.output)
    return 0 if all(bool(item["passed"]) for item in results) else 1


def _benchmark(args: argparse.Namespace) -> int:
    result = run_benchmark(args.iterations, args.warmup)
    write_json(result, args.output)
    write_csv(result, args.csv)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print(f"JSON: {Path(args.output).resolve()}")
    print(f"CSV:  {Path(args.csv).resolve()}")
    return 0


def _bootstrap(args: argparse.Namespace) -> int:
    paths = bootstrap_state(args.output_dir, args.network, args.slice)
    print(json.dumps(paths, ensure_ascii=False, indent=2))
    print("Keep ue_credential.json private; the verifier registry contains public data only.")
    return 0


def _serve(args: argparse.Namespace) -> int:
    serve(args.registry, args.host, args.port)
    return 0


def _client(args: argparse.Namespace) -> int:
    result = run_client(args.credential, args.url, _context(args))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    accepted = bool(result.get("response", {}).get("accepted"))
    return 0 if accepted else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zk-ngn-auth",
        description="Zero-knowledge authentication research stand for 5G/6G slices",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="run an in-process successful authentication")
    _add_context_arguments(demo)
    demo.set_defaults(func=_demo)

    attacks = subparsers.add_parser("attacks", help="run positive and negative security scenarios")
    attacks.add_argument("--output", default=None)
    attacks.set_defaults(func=_attacks)

    benchmark = subparsers.add_parser("benchmark", help="measure proof/HMAC latency and payload sizes")
    benchmark.add_argument("--iterations", type=int, default=200)
    benchmark.add_argument("--warmup", type=int, default=10)
    benchmark.add_argument("--output", default="results/benchmark.json")
    benchmark.add_argument("--csv", default="results/benchmark.csv")
    benchmark.set_defaults(func=_benchmark)

    bootstrap = subparsers.add_parser("bootstrap", help="create synthetic UE-private and verifier-public state")
    _add_context_arguments(bootstrap)
    bootstrap.add_argument("--output-dir", default="state")
    bootstrap.set_defaults(func=_bootstrap)

    server = subparsers.add_parser("serve", help="run the loopback HTTP verifier")
    server.add_argument("--registry", default="state/verifier_registry.json")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8080)
    server.set_defaults(func=_serve)

    client = subparsers.add_parser("client", help="authenticate to the loopback HTTP verifier")
    _add_context_arguments(client)
    client.add_argument("--credential", default="state/ue_credential.json")
    client.add_argument("--url", default="http://127.0.0.1:8080")
    client.set_defaults(func=_client)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))

