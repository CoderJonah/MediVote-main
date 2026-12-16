"""Evidence that a validator signed two different votes for one slot.

A correct validator signs at most one prevote and one precommit per
``(height, round)``.  Two validly signed votes of the same type for the same
height and round with different values prove that the signer is faulty, to
anyone, offline: :func:`verify_evidence` needs only the validator set.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ...errors import ConsensusError
from ..validators import ValidatorSet
from .messages import Vote, verify_vote, vote_well_formed


def _order_key(value_id: Optional[bytes]) -> tuple[int, bytes]:
    return (0, b"") if value_id is None else (1, value_id)


@dataclass(frozen=True)
class DuplicateVoteEvidence:
    """Two conflicting votes by one validator, in canonical order (nil first, then by id)."""

    vote_a: Vote
    vote_b: Vote

    @classmethod
    def of(cls, first: Vote, second: Vote) -> "DuplicateVoteEvidence":
        """Build evidence from two votes in either order."""
        if not vote_well_formed(first) or not vote_well_formed(second):
            raise ConsensusError("evidence needs two well-formed votes")
        if _order_key(first.value_id) <= _order_key(second.value_id):
            return cls(first, second)
        return cls(second, first)

    @property
    def validator(self) -> bytes:
        return self.vote_a.validator

    def to_obj(self) -> dict[str, Any]:
        return {"vote_a": self.vote_a.to_obj(), "vote_b": self.vote_b.to_obj()}

    @classmethod
    def from_obj(cls, obj: Any) -> "DuplicateVoteEvidence":
        if not isinstance(obj, dict) or set(obj) != {"vote_a", "vote_b"}:
            raise ConsensusError("malformed evidence")
        return cls(Vote.from_obj(obj["vote_a"]), Vote.from_obj(obj["vote_b"]))


def verify_evidence(evidence: object, validators: ValidatorSet, chain_id: str) -> bool:
    """True iff ``evidence`` proves that a member of ``validators`` equivocated.

    Both votes must be by the same validator for the same height, round and
    type, name different values, be in canonical order (one encoding per
    offence) and carry valid signatures for ``chain_id``.
    """
    if not isinstance(evidence, DuplicateVoteEvidence):
        return False
    a, b = evidence.vote_a, evidence.vote_b
    if not vote_well_formed(a) or not vote_well_formed(b):
        return False
    if (a.validator, a.height, a.round, a.type) != (b.validator, b.height, b.round, b.type):
        return False
    if not _order_key(a.value_id) < _order_key(b.value_id):
        return False  # the same value, or not in canonical order
    if not isinstance(validators, ValidatorSet) or a.validator not in validators:
        return False
    return verify_vote(a, chain_id) and verify_vote(b, chain_id)
