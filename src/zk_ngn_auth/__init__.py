"""Zero-knowledge authentication research stand for 5G/6G scenarios."""

from .context import AuthContext
from .groups import RFC5114_GROUP24
from .schnorr import SchnorrProof, generate_keypair, prove, verify

__all__ = [
    "AuthContext",
    "RFC5114_GROUP24",
    "SchnorrProof",
    "generate_keypair",
    "prove",
    "verify",
]

__version__ = "1.0.0"

