"""Votes and commit certificates shared by consensus and block storage.

A *commit* is the proof that a block is final: precommit signatures from
validators holding strictly more than two thirds of the voting power, all for
the same ``(height, round, block_hash)``.  Anyone holding the genesis
validator set can check a commit offline, which is what makes backups and
light verification trustworthy without trusting the node that served them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from ..codec import canonical_bytes, from_hex, to_hex
from ..crypto import sigs
from ..errors import ChainError, EncodingError
from .validators import MAX_VALIDATORS, ValidatorSet

PREVOTE = "prevote"
PRECOMMIT = "precommit"
VOTE_TYPES = (PREVOTE, PRECOMMIT)
SIG_TAG_VOTE = "consensus/vote"
HASH_BYTES = 32
MAX_HEIGHT = 2**53 - 1
MAX_ROUND = 2**31 - 1


def vote_sign_bytes(
    chain_id: str, height: int, round_: int, vote_type: str, block_hash: Optional[bytes]
) -> bytes:
    """Canonical bytes a validator signs to vote.  ``block_hash=None`` is a nil vote.

    Everything that tells one vote from another is inside: the chain, the
    height, the round, prevote or precommit, and the block.  A signature over
    these bytes can therefore not be moved to another chain, height, round,
    vote type or block.
    """
    if not isinstance(vote_type, str) or vote_type not in VOTE_TYPES:
        raise ChainError("unknown vote type")
    if not isinstance(chain_id, str) or not chain_id:
        raise ChainError("a chain id is required")
    for value, limit in ((height, MAX_HEIGHT), (round_, MAX_ROUND)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
            raise ChainError("vote height or round out of range")
    if block_hash is not None and (not isinstance(block_hash, bytes) or len(block_hash) != HASH_BYTES):
        raise ChainError("block hash must be 32 bytes")
    return canonical_bytes(
        {
            "block_hash": None if block_hash is None else to_hex(block_hash),
            "chain_id": chain_id,
            "height": height,
            "round": round_,
            "type": vote_type,
        }
    )


@dataclass(frozen=True)
class CommitSig:
    validator: bytes
    signature: bytes

    def to_obj(self) -> dict[str, str]:
        return {"signature": to_hex(self.signature), "validator": to_hex(self.validator)}


@dataclass(frozen=True)
class Commit:
    height: int
    round: int
    block_hash: bytes
    signatures: tuple[CommitSig, ...]

    def to_obj(self) -> dict[str, Any]:
        return {
            "block_hash": to_hex(self.block_hash),
            "height": self.height,
            "round": self.round,
            "signatures": [s.to_obj() for s in self.signatures],
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "Commit":
        try:
            if not isinstance(obj, dict) or set(obj) != {"block_hash", "height", "round", "signatures"}:
                raise ChainError("malformed commit")
            if not isinstance(obj["signatures"], list) or len(obj["signatures"]) > MAX_VALIDATORS:
                raise ChainError("malformed commit signatures")
            sigs_out = []
            for item in obj["signatures"]:
                if not isinstance(item, dict) or set(item) != {"signature", "validator"}:
                    raise ChainError("malformed commit signature")
                sigs_out.append(
                    CommitSig(
                        validator=from_hex(item["validator"], sigs.PUBLIC_KEY_BYTES),
                        signature=from_hex(item["signature"], sigs.SIGNATURE_BYTES),
                    )
                )
            height, round_ = obj["height"], obj["round"]
            for value, limit in ((height, MAX_HEIGHT), (round_, MAX_ROUND)):
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
                    raise ChainError("malformed commit height or round")
            return cls(
                height=height,
                round=round_,
                block_hash=from_hex(obj["block_hash"], HASH_BYTES),
                signatures=tuple(sigs_out),
            )
        except EncodingError as exc:
            raise ChainError("malformed commit") from exc


def verify_commit(commit: Commit, validators: ValidatorSet, chain_id: str) -> bool:
    """True iff ``commit`` finalises its block under ``validators``.

    Strict on purpose: every signature must be from a distinct member of the
    set and must verify, signatures must be ordered by validator key (one
    canonical encoding per signer set), and together they must hold a quorum.
    """
    if not isinstance(commit, Commit) or not isinstance(validators, ValidatorSet):
        return False
    for value, limit in ((commit.height, MAX_HEIGHT), (commit.round, MAX_ROUND)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= limit:
            return False
    if not isinstance(commit.block_hash, bytes) or len(commit.block_hash) != HASH_BYTES:
        return False
    if not isinstance(commit.signatures, tuple) or not 0 < len(commit.signatures) <= len(validators):
        return False
    try:
        message = vote_sign_bytes(chain_id, commit.height, commit.round, PRECOMMIT, commit.block_hash)
    except (ChainError, EncodingError):
        return False
    previous: Optional[bytes] = None
    signers = []
    for entry in commit.signatures:
        if not isinstance(entry, CommitSig) or not isinstance(entry.validator, bytes):
            return False
        if previous is not None and entry.validator <= previous:
            return False  # unsorted or duplicate
        previous = entry.validator
        if entry.validator not in validators:
            return False
        if not sigs.verify(entry.validator, SIG_TAG_VOTE, message, entry.signature):
            return False
        signers.append(entry.validator)
    return validators.has_quorum(signers)
