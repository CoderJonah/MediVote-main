"""The validator set of a permissioned MediVote chain.

Validators are fixed in the genesis document.  A decision needs signatures
carrying strictly more than two thirds of the total voting power, so two
conflicting decisions would require more than one third of the power to sign
both, which is the Byzantine fault bound the chain tolerates.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from ..codec import from_hex, hash_obj, to_hex
from ..crypto.sigs import PUBLIC_KEY_BYTES, is_weak_public_key
from ..errors import ChainError, EncodingError

MAX_VALIDATORS = 200
MAX_POWER = 1_000_000


@dataclass(frozen=True)
class Validator:
    public_key: bytes
    power: int = 1
    name: str = ""

    def to_obj(self) -> dict[str, Any]:
        return {"name": self.name, "power": self.power, "public_key": to_hex(self.public_key)}

    @classmethod
    def from_obj(cls, obj: Any) -> "Validator":
        if not isinstance(obj, dict) or set(obj) != {"name", "power", "public_key"}:
            raise ChainError("malformed validator")
        try:
            key = from_hex(obj["public_key"], PUBLIC_KEY_BYTES)
        except EncodingError as exc:
            raise ChainError("malformed validator key") from exc
        return cls(public_key=key, power=obj["power"], name=obj["name"])


class ValidatorSet:
    """An immutable, canonically ordered set of validators."""

    def __init__(self, validators: Sequence[Validator]) -> None:
        if not 1 <= len(validators) <= MAX_VALIDATORS:
            raise ChainError("a chain needs between 1 and 200 validators")
        seen: set[bytes] = set()
        for v in validators:
            if not isinstance(v, Validator):
                raise ChainError("not a Validator")
            if not isinstance(v.public_key, bytes) or len(v.public_key) != PUBLIC_KEY_BYTES:
                raise ChainError("validator key must be 32 bytes")
            if is_weak_public_key(v.public_key):
                raise ChainError("validator key is a small-order point")
            if isinstance(v.power, bool) or not isinstance(v.power, int) or not 1 <= v.power <= MAX_POWER:
                raise ChainError("validator power out of range")
            if not isinstance(v.name, str) or len(v.name) > 64:
                raise ChainError("validator name too long")
            if v.public_key in seen:
                raise ChainError("duplicate validator")
            seen.add(v.public_key)
        self._validators = tuple(sorted(validators, key=lambda v: v.public_key))
        self._power = {v.public_key: v.power for v in self._validators}
        self._total = sum(self._power.values())

    # -- queries -------------------------------------------------------------

    @property
    def validators(self) -> tuple[Validator, ...]:
        return self._validators

    @property
    def total_power(self) -> int:
        return self._total

    @property
    def quorum_power(self) -> int:
        """Smallest power that is strictly more than two thirds of the total."""
        return self._total * 2 // 3 + 1

    @property
    def max_faulty_power(self) -> int:
        """Largest faulty power the chain tolerates (strictly less than one third)."""
        return (self._total - 1) // 3

    def __len__(self) -> int:
        return len(self._validators)

    def __contains__(self, public_key: object) -> bool:
        return public_key in self._power

    def power_of(self, public_key: bytes) -> int:
        return self._power.get(public_key, 0)

    def power_of_signers(self, signers: Iterable[bytes]) -> int:
        """Total power of the *distinct* validators among ``signers``."""
        return sum(self._power.get(pk, 0) for pk in set(signers))

    def has_quorum(self, signers: Iterable[bytes]) -> bool:
        return self.power_of_signers(signers) >= self.quorum_power

    def proposer(self, height: int, round_: int) -> bytes:
        """Round-robin proposer for ``(height, round)`` over the sorted set."""
        if height < 0 or round_ < 0:
            raise ChainError("height and round must be non-negative")
        return self._validators[(height + round_) % len(self._validators)].public_key

    # -- encoding ------------------------------------------------------------

    def to_obj(self) -> list[dict[str, Any]]:
        return [v.to_obj() for v in self._validators]

    @classmethod
    def from_obj(cls, obj: Any) -> "ValidatorSet":
        if not isinstance(obj, list):
            raise ChainError("malformed validator set")
        return cls([Validator.from_obj(item) for item in obj])

    def digest(self) -> bytes:
        return hash_obj("medivote/validators", self.to_obj())

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ValidatorSet) and self._validators == other._validators

    def __hash__(self) -> int:
        return hash(self._validators)
