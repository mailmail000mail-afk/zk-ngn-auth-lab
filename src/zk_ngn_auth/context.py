"""Authentication context bound into every proof."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .encoding import canonical_json


@dataclass(frozen=True)
class AuthContext:
    network_name: str
    slice_id: str
    service: str
    audience: str = "AAA-S"
    action: str = "access"

    def __post_init__(self) -> None:
        fields = (self.network_name, self.slice_id, self.service, self.audience, self.action)
        if any(not value or len(value) > 128 for value in fields):
            raise ValueError("context fields must contain 1 to 128 characters")

    @property
    def realm(self) -> str:
        return f"{self.network_name}|{self.slice_id}"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, value: dict[str, str]) -> "AuthContext":
        allowed = {"network_name", "slice_id", "service", "audience", "action"}
        if set(value) - allowed:
            raise ValueError("unknown context fields")
        return cls(**value)

