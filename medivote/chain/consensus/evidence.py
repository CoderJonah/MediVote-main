"""Evidence that a validator signed two conflicting messages for one slot.

A correct validator signs at most one prevote and one precommit per
``(height, round)``, and at most one proposal per ``(height, round)`` (and
only in a round it is the proposer of).  Two validly signed messages of the
same kind for the same height and round that differ in what they say prove
that the signer is faulty, to anyone, offline: :func:`verify_evidence` needs
only the validator set and the chain id.

Two kinds exist:

* :class:`DuplicateVoteEvidence`: two prevotes, or two precommits, for
  different values (nil counts as a value).
* :class:`DuplicateProposalEvidence`: two proposals that differ in the value
  or in the proof-of-lock round.  It holds :class:`ProposalHeader` s, not the
  values themselves: a header is what the proposer signed, so the proof stays
  a few hundred bytes however large the proposed blocks were.

Each pair of statements has exactly one accepted order (canonical, and
:func:`verify_evidence` rejects the other one), so the same two messages
always encode to the same bytes.  One offence can still have several
encodings: a validator that signed three different votes for a slot gives
three pairs, and a faulty signer can produce more than one signature for the
same statement.  Anything that counts offences should therefore count
:func:`offence` keys, not encodings.  :func:`evidence_to_obj` and
:func:`evidence_from_obj` carry either kind under a ``kind`` tag.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Union

from ...errors import ConsensusError
from ..validators import ValidatorSet
from .messages import (
    PROPOSE,
    ProposalHeader,
    Vote,
    proposal_header_well_formed,
    verify_proposal_header,
    verify_vote,
    vote_well_formed,
)

KIND_DUPLICATE_VOTE = "duplicate_vote"
KIND_DUPLICATE_PROPOSAL = "duplicate_proposal"


def _order_key(value_id: Optional[bytes]) -> tuple[int, bytes]:
    return (0, b"") if value_id is None else (1, value_id)


def _header_key(header: ProposalHeader) -> tuple[bytes, int]:
    return (header.value_id, header.valid_round)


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


@dataclass(frozen=True)
class DuplicateProposalEvidence:
    """Two different proposals signed by one validator for one ``(height, round)``,
    in canonical order (by value id, then by proof-of-lock round)."""

    proposal_a: ProposalHeader
    proposal_b: ProposalHeader

    @classmethod
    def of(cls, first: ProposalHeader, second: ProposalHeader) -> "DuplicateProposalEvidence":
        """Build evidence from two proposal headers in either order."""
        if not proposal_header_well_formed(first) or not proposal_header_well_formed(second):
            raise ConsensusError("evidence needs two well-formed proposal headers")
        if _header_key(first) <= _header_key(second):
            return cls(first, second)
        return cls(second, first)

    @property
    def validator(self) -> bytes:
        return self.proposal_a.proposer

    def to_obj(self) -> dict[str, Any]:
        return {"proposal_a": self.proposal_a.to_obj(), "proposal_b": self.proposal_b.to_obj()}

    @classmethod
    def from_obj(cls, obj: Any) -> "DuplicateProposalEvidence":
        if not isinstance(obj, dict) or set(obj) != {"proposal_a", "proposal_b"}:
            raise ConsensusError("malformed evidence")
        return cls(ProposalHeader.from_obj(obj["proposal_a"]), ProposalHeader.from_obj(obj["proposal_b"]))


Evidence = Union[DuplicateVoteEvidence, DuplicateProposalEvidence]


def _verify_votes(evidence: DuplicateVoteEvidence, validators: ValidatorSet, chain_id: str) -> bool:
    a, b = evidence.vote_a, evidence.vote_b
    if not vote_well_formed(a) or not vote_well_formed(b):
        return False
    if (a.validator, a.height, a.round, a.type) != (b.validator, b.height, b.round, b.type):
        return False
    if not _order_key(a.value_id) < _order_key(b.value_id):
        return False  # the same value, or not in canonical order
    if a.validator not in validators:
        return False
    return verify_vote(a, chain_id) and verify_vote(b, chain_id)


def _verify_proposals(evidence: DuplicateProposalEvidence, validators: ValidatorSet, chain_id: str) -> bool:
    a, b = evidence.proposal_a, evidence.proposal_b
    if not proposal_header_well_formed(a) or not proposal_header_well_formed(b):
        return False
    if (a.proposer, a.height, a.round) != (b.proposer, b.height, b.round):
        return False
    if not _header_key(a) < _header_key(b):
        return False  # the same statement (whatever the signature bytes), or not in canonical order
    if a.proposer not in validators:
        return False
    return verify_proposal_header(a, chain_id) and verify_proposal_header(b, chain_id)


def verify_evidence(evidence: object, validators: ValidatorSet, chain_id: str) -> bool:
    """True iff ``evidence`` proves that a member of ``validators`` equivocated.

    Both messages must be by the same validator for the same height and round
    (and, for votes, the same type), say different things, be in canonical
    order and carry valid signatures for ``chain_id``.

    Proposal evidence does not require the signer to have been the proposer of
    that round: a correct validator never signs a proposal for a round that is
    not its own, let alone two, so the proof is sound either way.  (The core
    only ever collects it against the proposer.)
    """
    if not isinstance(validators, ValidatorSet):
        return False
    if isinstance(evidence, DuplicateVoteEvidence):
        return _verify_votes(evidence, validators, chain_id)
    if isinstance(evidence, DuplicateProposalEvidence):
        return _verify_proposals(evidence, validators, chain_id)
    return False


def offence(evidence: Evidence) -> tuple[str, bytes, int, int, str]:
    """``(kind, validator, height, round, step)``: the slot the validator signed twice in.

    Evidence for the same offence built from different pairs of messages (or
    different signatures) has the same key.
    """
    if isinstance(evidence, DuplicateVoteEvidence):
        vote = evidence.vote_a
        return (KIND_DUPLICATE_VOTE, vote.validator, vote.height, vote.round, vote.type)
    if isinstance(evidence, DuplicateProposalEvidence):
        header = evidence.proposal_a
        return (KIND_DUPLICATE_PROPOSAL, header.proposer, header.height, header.round, PROPOSE)
    raise ConsensusError("not evidence")


def evidence_to_obj(evidence: Evidence) -> dict[str, Any]:
    """Either kind of evidence as one tagged object, for a transaction or a file."""
    if isinstance(evidence, DuplicateVoteEvidence):
        return {"evidence": evidence.to_obj(), "kind": KIND_DUPLICATE_VOTE}
    if isinstance(evidence, DuplicateProposalEvidence):
        return {"evidence": evidence.to_obj(), "kind": KIND_DUPLICATE_PROPOSAL}
    raise ConsensusError("not evidence")


def evidence_from_obj(obj: Any) -> Evidence:
    """Strict inverse of :func:`evidence_to_obj`.  Decoding does not verify."""
    if not isinstance(obj, dict) or set(obj) != {"evidence", "kind"}:
        raise ConsensusError("malformed evidence")
    kind = obj["kind"]
    if kind == KIND_DUPLICATE_VOTE:
        return DuplicateVoteEvidence.from_obj(obj["evidence"])
    if kind == KIND_DUPLICATE_PROPOSAL:
        return DuplicateProposalEvidence.from_obj(obj["evidence"])
    raise ConsensusError("unknown evidence kind")
