"""The validator set of a permissioned MediVote chain.

Validators are fixed in the genesis document.  A decision needs signatures
carrying strictly more than two thirds of the total voting power, so two
conflicting decisions would require more than one third of the power to sign
both, which is the Byzantine fault bound the chain tolerates.

Proposer selection is plain round robin over the sorted keys and ignores
voting power.  That does not touch safety: which block becomes final is
decided by the quorum rule alone, and a proposer can only offer a block, never
finalise one.  It does bear on fairness and liveness when powers are unequal:
a validator with 1% of the power proposes as often as one with 50%, so a
faulty minority split over many low-power keys gets more than its share of
proposals (rounds it can waste, transactions it can leave out until an honest
proposer's turn).  The order is also predictable far in advance.  Keep powers
roughly equal, or replace ``proposer`` with a weighted rotation, before
relying on fairness.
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
        if isinstance(validators, (str, bytes, bytearray, dict)):
            raise ChainError("validators must be a sequence of Validator")
        try:
            validators = tuple(validators)
        except TypeError as exc:
            raise ChainError("validators must be a sequence of Validator") from exc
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
        # Only ``bytes`` can be a member; anything else (also the unhashable) is simply not one.
        return isinstance(public_key, bytes) and public_key in self._power

    def power_of(self, public_key: bytes) -> int:
        return self._power[public_key] if public_key in self else 0

    def power_of_signers(self, signers: Iterable[bytes]) -> int:
        """Total power of the *distinct* validators among ``signers``.

        Keys that are not validators, and values that are not keys at all, count for nothing.
        """
        try:
            distinct = {pk for pk in signers if isinstance(pk, bytes)}
        except TypeError:  # not iterable
            return 0
        return sum(self._power.get(pk, 0) for pk in distinct)

    def has_quorum(self, signers: Iterable[bytes]) -> bool:
        return self.power_of_signers(signers) >= self.quorum_power

    def proposer(self, height: int, round_: int) -> bytes:
        """Round-robin proposer for ``(height, round)`` over the sorted set.

        Ignores voting power; see the module docstring for what that means.
        """
        for value in (height, round_):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ChainError("height and round must be integers")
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
