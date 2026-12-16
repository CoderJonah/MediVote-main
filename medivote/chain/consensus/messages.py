"""Consensus messages: proposals and votes, with strict decoding and signatures.

A *proposal* carries a whole value (a block) for one ``(height, round)`` and is
signed by the proposer of that round.  A *vote* is a prevote or a precommit
for a value id (or ``None`` for nil) and is signed over exactly the bytes of
``commit.vote_sign_bytes`` under ``commit.SIG_TAG_VOTE``, so precommits can be
assembled into a ``commit.Commit`` that ``commit.verify_commit`` accepts.

Proposals are signed under their own tag over ``(chain_id, height, round,
value_id, valid_round)``: a proposal signature can never be replayed as a
vote, and the value itself is bound through its collision-resistant id.

``verify_vote`` and ``verify_proposal`` check structure and the signature
only.  Whether the signer is a validator, or the proposer of the round, is
checked by :class:`~medivote.chain.consensus.core.ConsensusCore`.

A :class:`ProposalHeader` is a proposal without the bytes of its value: the
fields the proposer signed.  It is all that is needed to check the signature
later, so evidence of an equivocating proposer and the write-ahead log carry
headers instead of whole values.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Union

from ...codec import MAX_SAFE_INT, canonical_bytes, from_hex, to_hex
from ...crypto import sigs
from ...errors import ChainError, ConsensusError, CryptoError, EncodingError
from ..commit import HASH_BYTES, PRECOMMIT, PREVOTE, SIG_TAG_VOTE, VOTE_TYPES, vote_sign_bytes

PROPOSE = "propose"
STEPS = (PROPOSE, PREVOTE, PRECOMMIT)

SIG_TAG_PROPOSAL = "consensus/proposal"

MAX_HEIGHT = MAX_SAFE_INT
MAX_ROUND = 2**31 - 1
DEFAULT_MAX_VALUE_BYTES = 1024 * 1024


def _is_int(value: object, low: int, high: int) -> bool:
    """True for a real ``int`` (not ``bool``) within ``[low, high]``."""
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _is_bytes(value: object, length: int) -> bool:
    return isinstance(value, bytes) and len(value) == length


def proposal_sign_bytes(
    chain_id: str, height: int, round_: int, value_id: bytes, valid_round: int
) -> bytes:
    """Canonical bytes a proposer signs for ``(height, round)``."""
    if not isinstance(chain_id, str) or not chain_id:
        raise ConsensusError("a chain id is required")
    if not _is_int(height, 0, MAX_HEIGHT) or not _is_int(round_, 0, MAX_ROUND):
        raise ConsensusError("height or round out of range")
    if not _is_int(valid_round, -1, round_ - 1):
        raise ConsensusError("valid round must be -1 or an earlier round")
    if not _is_bytes(value_id, HASH_BYTES):
        raise ConsensusError("value id must be 32 bytes")
    return canonical_bytes(
        {
            "chain_id": chain_id,
            "height": height,
            "round": round_,
            "valid_round": valid_round,
            "value_id": to_hex(value_id),
        }
    )


# -- votes ---------------------------------------------------------------------


@dataclass(frozen=True)
class Vote:
    """A signed prevote or precommit.  ``value_id=None`` is a vote for nil."""

    type: str
    height: int
    round: int
    value_id: Optional[bytes]
    validator: bytes
    signature: bytes

    def to_obj(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "round": self.round,
            "signature": to_hex(self.signature),
            "type": self.type,
            "validator": to_hex(self.validator),
            "value_id": None if self.value_id is None else to_hex(self.value_id),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "Vote":
        keys = {"height", "round", "signature", "type", "validator", "value_id"}
        if not isinstance(obj, dict) or set(obj) != keys:
            raise ConsensusError("malformed vote")
        if not isinstance(obj["type"], str) or obj["type"] not in VOTE_TYPES:
            raise ConsensusError("unknown vote type")
        if not _is_int(obj["height"], 0, MAX_HEIGHT) or not _is_int(obj["round"], 0, MAX_ROUND):
            raise ConsensusError("vote height or round out of range")
        try:
            value_id = None if obj["value_id"] is None else from_hex(obj["value_id"], HASH_BYTES)
            validator = from_hex(obj["validator"], sigs.PUBLIC_KEY_BYTES)
            signature = from_hex(obj["signature"], sigs.SIGNATURE_BYTES)
        except EncodingError as exc:
            raise ConsensusError("malformed vote") from exc
        return cls(
            type=obj["type"],
            height=obj["height"],
            round=obj["round"],
            value_id=value_id,
            validator=validator,
            signature=signature,
        )


def vote_well_formed(vote: object) -> bool:
    """Structural check that never raises: types, ranges and lengths of every field."""
    return (
        isinstance(vote, Vote)
        and isinstance(vote.type, str)
        and vote.type in VOTE_TYPES
        and _is_int(vote.height, 0, MAX_HEIGHT)
        and _is_int(vote.round, 0, MAX_ROUND)
        and (vote.value_id is None or _is_bytes(vote.value_id, HASH_BYTES))
        and _is_bytes(vote.validator, sigs.PUBLIC_KEY_BYTES)
        and _is_bytes(vote.signature, sigs.SIGNATURE_BYTES)
    )


def sign_vote(
    key: sigs.SigningKey,
    chain_id: str,
    vote_type: str,
    height: int,
    round_: int,
    value_id: Optional[bytes],
) -> Vote:
    """Sign a vote.  Raises :class:`ConsensusError` for parameters that cannot be signed."""
    if not isinstance(chain_id, str) or not chain_id:
        raise ConsensusError("a chain id is required")
    if not _is_int(height, 0, MAX_HEIGHT) or not _is_int(round_, 0, MAX_ROUND):
        raise ConsensusError("height or round out of range")
    if value_id is not None and not _is_bytes(value_id, HASH_BYTES):
        raise ConsensusError("value id must be 32 bytes or None")
    if vote_type not in VOTE_TYPES:
        raise ConsensusError("unknown vote type")
    message = vote_sign_bytes(chain_id, height, round_, vote_type, value_id)
    return Vote(
        type=vote_type,
        height=height,
        round=round_,
        value_id=value_id,
        validator=key.public_key,
        signature=key.sign(SIG_TAG_VOTE, message),
    )


def verify_vote(vote: object, chain_id: str) -> bool:
    """True iff ``vote`` is well formed and its signature is valid for ``chain_id``."""
    if not vote_well_formed(vote) or not isinstance(chain_id, str) or not chain_id:
        return False
    assert isinstance(vote, Vote)
    try:
        message = vote_sign_bytes(chain_id, vote.height, vote.round, vote.type, vote.value_id)
    except (ChainError, EncodingError):
        return False
    return sigs.verify(vote.validator, SIG_TAG_VOTE, message, vote.signature)


# -- proposals -----------------------------------------------------------------


@dataclass(frozen=True)
class Proposal:
    """A value proposed for ``(height, round)``.

    ``valid_round`` is the proof-of-lock round: ``-1`` for a fresh value, or
    the earlier round in which the proposer saw a quorum of prevotes for it.
    """

    height: int
    round: int
    value: bytes
    valid_round: int
    proposer: bytes
    signature: bytes

    def to_obj(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "proposer": to_hex(self.proposer),
            "round": self.round,
            "signature": to_hex(self.signature),
            "valid_round": self.valid_round,
            "value": to_hex(self.value),
        }

    @classmethod
    def from_obj(cls, obj: Any, max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES) -> "Proposal":
        keys = {"height", "proposer", "round", "signature", "valid_round", "value"}
        if not isinstance(obj, dict) or set(obj) != keys:
            raise ConsensusError("malformed proposal")
        if not _is_int(obj["height"], 0, MAX_HEIGHT) or not _is_int(obj["round"], 0, MAX_ROUND):
            raise ConsensusError("proposal height or round out of range")
        if not _is_int(obj["valid_round"], -1, obj["round"] - 1):
            raise ConsensusError("valid round must be -1 or an earlier round")
        value_hex = obj["value"]
        if not isinstance(value_hex, str) or len(value_hex) > 2 * max_value_bytes:
            raise ConsensusError("proposal value is missing or too large")
        try:
            value = from_hex(value_hex)
            proposer = from_hex(obj["proposer"], sigs.PUBLIC_KEY_BYTES)
            signature = from_hex(obj["signature"], sigs.SIGNATURE_BYTES)
        except EncodingError as exc:
            raise ConsensusError("malformed proposal") from exc
        return cls(
            height=obj["height"],
            round=obj["round"],
            value=value,
            valid_round=obj["valid_round"],
            proposer=proposer,
            signature=signature,
        )


def proposal_well_formed(proposal: object, max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES) -> bool:
    """Structural check that never raises: types, ranges and lengths of every field."""
    return (
        isinstance(proposal, Proposal)
        and _is_int(proposal.height, 0, MAX_HEIGHT)
        and _is_int(proposal.round, 0, MAX_ROUND)
        and _is_int(proposal.valid_round, -1, proposal.round - 1)
        and isinstance(proposal.value, bytes)
        and len(proposal.value) <= max_value_bytes
        and _is_bytes(proposal.proposer, sigs.PUBLIC_KEY_BYTES)
        and _is_bytes(proposal.signature, sigs.SIGNATURE_BYTES)
    )


def sign_proposal(
    key: sigs.SigningKey,
    chain_id: str,
    height: int,
    round_: int,
    value: bytes,
    value_id: bytes,
    valid_round: int = -1,
) -> Proposal:
    """Sign a proposal.  ``value_id`` must be the application's id of ``value``."""
    if not isinstance(value, bytes):
        raise ConsensusError("a proposal value must be bytes")
    message = proposal_sign_bytes(chain_id, height, round_, value_id, valid_round)
    return Proposal(
        height=height,
        round=round_,
        value=value,
        valid_round=valid_round,
        proposer=key.public_key,
        signature=key.sign(SIG_TAG_PROPOSAL, message),
    )


def verify_proposal(
    proposal: object,
    chain_id: str,
    value_id: object,
    max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
) -> bool:
    """True iff ``proposal`` is well formed and signed by ``proposal.proposer``.

    ``value_id`` is the application's id of ``proposal.value``; the caller
    computes it, because only the application knows how a value is hashed.
    """
    if not proposal_well_formed(proposal, max_value_bytes) or not _is_bytes(value_id, HASH_BYTES):
        return False
    assert isinstance(proposal, Proposal) and isinstance(value_id, bytes)
    try:
        message = proposal_sign_bytes(
            chain_id, proposal.height, proposal.round, value_id, proposal.valid_round
        )
    except (ChainError, CryptoError, EncodingError):
        return False
    return sigs.verify(proposal.proposer, SIG_TAG_PROPOSAL, message, proposal.signature)


# -- proposal headers ------------------------------------------------------------


@dataclass(frozen=True)
class ProposalHeader:
    """What a proposer signed for ``(height, round)``: the proposal without its value.

    The value is bound through ``value_id``, the application's id of it, exactly
    as in :func:`proposal_sign_bytes`.
    """

    height: int
    round: int
    value_id: bytes
    valid_round: int
    proposer: bytes
    signature: bytes

    @classmethod
    def of(cls, proposal: Proposal, value_id: bytes) -> "ProposalHeader":
        """The header of ``proposal``; ``value_id`` must be the application's id of its value."""
        header = cls(
            height=proposal.height,
            round=proposal.round,
            value_id=value_id,
            valid_round=proposal.valid_round,
            proposer=proposal.proposer,
            signature=proposal.signature,
        )
        if not proposal_header_well_formed(header):
            raise ConsensusError("a proposal header needs a well-formed proposal and a 32-byte value id")
        return header

    def with_value(self, value: bytes) -> Proposal:
        """The full proposal again.  The caller vouches that ``value`` has this header's id."""
        return Proposal(
            height=self.height,
            round=self.round,
            value=value,
            valid_round=self.valid_round,
            proposer=self.proposer,
            signature=self.signature,
        )

    def to_obj(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "proposer": to_hex(self.proposer),
            "round": self.round,
            "signature": to_hex(self.signature),
            "valid_round": self.valid_round,
            "value_id": to_hex(self.value_id),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "ProposalHeader":
        keys = {"height", "proposer", "round", "signature", "valid_round", "value_id"}
        if not isinstance(obj, dict) or set(obj) != keys:
            raise ConsensusError("malformed proposal header")
        if not _is_int(obj["height"], 0, MAX_HEIGHT) or not _is_int(obj["round"], 0, MAX_ROUND):
            raise ConsensusError("proposal height or round out of range")
        if not _is_int(obj["valid_round"], -1, obj["round"] - 1):
            raise ConsensusError("valid round must be -1 or an earlier round")
        try:
            value_id = from_hex(obj["value_id"], HASH_BYTES)
            proposer = from_hex(obj["proposer"], sigs.PUBLIC_KEY_BYTES)
            signature = from_hex(obj["signature"], sigs.SIGNATURE_BYTES)
        except EncodingError as exc:
            raise ConsensusError("malformed proposal header") from exc
        return cls(
            height=obj["height"],
            round=obj["round"],
            value_id=value_id,
            valid_round=obj["valid_round"],
            proposer=proposer,
            signature=signature,
        )


def proposal_header_well_formed(header: object) -> bool:
    """Structural check that never raises: types, ranges and lengths of every field."""
    return (
        isinstance(header, ProposalHeader)
        and _is_int(header.height, 0, MAX_HEIGHT)
        and _is_int(header.round, 0, MAX_ROUND)
        and _is_int(header.valid_round, -1, header.round - 1)
        and _is_bytes(header.value_id, HASH_BYTES)
        and _is_bytes(header.proposer, sigs.PUBLIC_KEY_BYTES)
        and _is_bytes(header.signature, sigs.SIGNATURE_BYTES)
    )


def verify_proposal_header(header: object, chain_id: str) -> bool:
    """True iff ``header`` is well formed and signed by ``header.proposer`` for ``chain_id``."""
    if not proposal_header_well_formed(header):
        return False
    assert isinstance(header, ProposalHeader)
    try:
        message = proposal_sign_bytes(
            chain_id, header.height, header.round, header.value_id, header.valid_round
        )
    except (ChainError, CryptoError, EncodingError):
        return False
    return sigs.verify(header.proposer, SIG_TAG_PROPOSAL, message, header.signature)


Message = Union[Proposal, Vote]
