"""Read-only helpers over the election state, so nobody else needs to know its keys.

Every function takes a :class:`~medivote.chain.state.StateView` (the committed
state of a ``ChainApp`` is one: ``app.state``) and an election id.  Nothing
here writes.  For an election the state does not have, getters return
``None``, counts return 0 and sequences are empty.

The values come from a state the handlers wrote, so they have been verified
by the chain; these helpers decode them and do not verify them again.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator, Optional

from ..chain.state import StateView
from ..crypto.group import Point
from ..crypto.threshold import DkgCommitment
from ..errors import ValidationError
from ..protocol.ballot import RankedBallot
from ..protocol.decryption import DecryptionBatch
from ..protocol.dkg import DkgComplaint, DkgShares
from ..protocol.election import MODE_ENCRYPTED_RANKING, ElectionConfig
from ..protocol.pairwise import PairwiseBallot
from . import schema
from .schema import (
    INDEX_ALL,
    STATUS_CLOSED,
    STATUS_TALLIED,
    chunk_count,
    is_int,
    is_point_hex,
    k_ballot,
    k_ballot_prefix,
    k_bases,
    k_batch_prefix,
    k_dkg_commit,
    k_dkg_complaint,
    k_dkg_ready,
    k_dkg_shares,
    k_image,
    k_key,
    k_result,
    k_rings,
    load_config,
    load_meta,
    load_ring,
    point_from_hex,
    status_at,
)

Ballot = RankedBallot | PairwiseBallot


@dataclass(frozen=True)
class DkgTranscript:
    """What the chain holds of an election's key ceremony.

    ``commitments`` and ``shares`` are in trustee index order and hold only
    what has been published so far; ``ready`` lists the trustees that have
    declared their shares good; ``complaint`` is the complaint that aborted
    the ceremony, if one did; ``complete`` says the election key exists.
    """

    commitments: tuple[DkgCommitment, ...]
    shares: tuple[DkgShares, ...]
    ready: tuple[int, ...]
    complaint: Optional[DkgComplaint]
    complete: bool


def list_elections(view: StateView) -> tuple[bytes, ...]:
    """The id of every election ever created on the chain, in order of their hex."""
    out: list[bytes] = []
    for key, _ in view.iter_prefix(INDEX_ALL):
        out.append(bytes.fromhex(key[len(INDEX_ALL) :]))
    return tuple(out)


def get_config(view: StateView, election_id: bytes) -> Optional[ElectionConfig]:
    """The election's definition."""
    return load_config(view, election_id)


def get_meta(view: StateView, election_id: bytes) -> Optional[dict[str, Any]]:
    """The election's mutable record (see ``schema.new_meta``); a fresh copy."""
    return load_meta(view, election_id)


def get_status(view: StateView, election_id: bytes, time_ms: int) -> Optional[str]:
    """The status at block time ``time_ms``: see :func:`medivote.election.schema.status_at`.

    One of ``setup``, ``ready``, ``open``, ``closed``, ``tallied``, ``failed``.
    """
    if not is_int(time_ms, 0, 2**53 - 1):
        raise ValidationError("time_ms must be a non-negative integer")
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    return status_at(config, meta, time_ms)


def get_election_key(view: StateView, election_id: bytes) -> Optional[Point]:
    """The election's public key, once the key ceremony is complete."""
    stored = view.get(k_key(election_id))
    return None if stored is None else point_from_hex(stored["election_key"])


def get_verification_keys(view: StateView, election_id: bytes) -> tuple[Point, ...]:
    """The trustees' verification keys (trustee ``i`` at ``[i - 1]``); empty before the ceremony ends."""
    stored = view.get(k_key(election_id))
    if stored is None:
        return ()
    return tuple(point_from_hex(item) for item in stored["verification_keys"])


def ring_sizes(view: StateView, election_id: bytes) -> tuple[int, ...]:
    """The size of every ring; empty until the roll is sealed."""
    stored = view.get(k_rings(election_id))
    return () if stored is None else tuple(stored)


def ring_count(view: StateView, election_id: bytes) -> int:
    """The number of rings; 0 until the roll is sealed."""
    return len(ring_sizes(view, election_id))


def get_ring(view: StateView, election_id: bytes, index: int) -> Optional[tuple[Point, ...]]:
    """Ring number ``index``, or ``None`` if the election has no such ring."""
    return load_ring(view, election_id, index)


def get_rings(view: StateView, election_id: bytes) -> tuple[tuple[Point, ...], ...]:
    """Every ring, in order: what ``protocol.voter.cast_ballot`` takes."""
    rings: list[tuple[Point, ...]] = []
    for index in range(ring_count(view, election_id)):
        ring = load_ring(view, election_id, index)
        if ring is None:
            raise ValidationError("a stored ring is missing")
        rings.append(ring)
    return tuple(rings)


def roll_count(view: StateView, election_id: bytes) -> int:
    """The number of keys on the roll."""
    meta = load_meta(view, election_id)
    return 0 if meta is None else int(meta["roll_count"])


def get_roll(view: StateView, election_id: bytes) -> tuple[Point, ...]:
    """Every key on the roll (sealed or not), in order of x-coordinate."""
    return tuple(
        point_from_hex(value) for _, value in view.iter_prefix(schema.k_roll_prefix(election_id))
    )


def ballot_count(view: StateView, election_id: bytes) -> int:
    """The number of accepted ballots."""
    meta = load_meta(view, election_id)
    return 0 if meta is None else int(meta["ballots"])


def _decode_ballot(obj: Any, config: ElectionConfig) -> Ballot:
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        return RankedBallot.from_obj(obj, config)
    return PairwiseBallot.from_obj(obj, config)


def get_ballot(view: StateView, election_id: bytes, index: int) -> Optional[Ballot]:
    """Accepted ballot number ``index`` (0 is the first), or ``None``."""
    if not is_int(index, 0, 10**8 - 1):
        return None
    config = load_config(view, election_id)
    if config is None:
        return None
    stored = view.get(k_ballot(election_id, index))
    return None if stored is None else _decode_ballot(stored, config)


def iter_ballots(view: StateView, election_id: bytes) -> Iterator[Ballot]:
    """Every accepted ballot, in the order the chain accepted them."""
    config = load_config(view, election_id)
    if config is None:
        return
    for _, stored in view.iter_prefix(k_ballot_prefix(election_id)):
        yield _decode_ballot(stored, config)


def key_image_used(view: StateView, election_id: bytes, key_image: Point) -> bool:
    """True iff a ballot with this key image has been accepted (this key has voted)."""
    if not isinstance(key_image, Point) or key_image.is_infinity:
        return False
    text = key_image.to_hex()
    return is_point_hex(text) and view.has(k_image(election_id, text))


def ballot_index_of(view: StateView, election_id: bytes, key_image: Point) -> Optional[int]:
    """The index of the ballot carrying ``key_image``: how a voter finds their own ballot."""
    if not key_image_used(view, election_id, key_image):
        return None
    index = view.get(k_image(election_id, key_image.to_hex()))
    return index if is_int(index, 0, 10**8 - 1) else None


def get_dkg_transcript(view: StateView, election_id: bytes) -> Optional[DkgTranscript]:
    """The key ceremony's public messages so far."""
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    commitments: list[DkgCommitment] = []
    shares: list[DkgShares] = []
    ready: list[int] = []
    for index in range(1, len(config.trustees) + 1):
        stored = view.get(k_dkg_commit(election_id, index))
        if stored is not None:
            commitments.append(DkgCommitment.from_obj(stored))
        stored = view.get(k_dkg_shares(election_id, index))
        if stored is not None:
            shares.append(DkgShares.from_obj(stored))
        if view.has(k_dkg_ready(election_id, index)):
            ready.append(index)
    complaint = view.get(k_dkg_complaint(election_id))
    return DkgTranscript(
        commitments=tuple(commitments),
        shares=tuple(shares),
        ready=tuple(ready),
        complaint=None if complaint is None else DkgComplaint.from_obj(complaint),
        complete=bool(meta["dkg_complete"]),
    )


def get_decryption_bases(view: StateView, election_id: bytes) -> tuple[Point, ...]:
    """The election's decryption bases, by position; empty until the election is closed.

    Position 0 is the tie-break base.  In ``encrypted_ranking`` mode position
    ``k + 1`` is the ephemeral point of ballot ``k``; in ``pairwise`` mode
    position ``p + 1`` is the ``a`` component of the total of pair ``p``
    (``protocol.pairwise.pairs`` order).  An election that closed without
    ballots has none.
    """
    meta = load_meta(view, election_id)
    if meta is None or meta["status"] not in (STATUS_CLOSED, STATUS_TALLIED):
        return ()
    positions = int(meta["positions"])
    bases: list[Point] = []
    for chunk in range(chunk_count(positions)):
        stored = view.get(k_bases(election_id, chunk))
        if not isinstance(stored, list):
            raise ValidationError("stored decryption bases are missing")
        bases.extend(point_from_hex(item) for item in stored)
    if len(bases) != positions:
        raise ValidationError("stored decryption bases are inconsistent")
    return tuple(bases)


def get_decryption_batches(view: StateView, election_id: bytes) -> tuple[DecryptionBatch, ...]:
    """Every accepted decryption batch, in the order the chain accepted them."""
    return tuple(
        DecryptionBatch.from_obj(stored) for _, stored in view.iter_prefix(k_batch_prefix(election_id))
    )


def decryption_progress(view: StateView, election_id: bytes) -> tuple[int, int]:
    """``(positions with a combined point, positions)``; ``(0, 0)`` before closing."""
    meta = load_meta(view, election_id)
    if meta is None:
        return (0, 0)
    return (int(meta["combined"]), int(meta["positions"]))


def get_result(view: StateView, election_id: bytes) -> Optional[dict[str, Any]]:
    """The stored result (see docs/TRANSACTIONS.md), or ``None`` before the election is tallied."""
    stored = view.get(k_result(election_id))
    return stored if isinstance(stored, dict) else None


def summary(view: StateView, election_id: bytes, time_ms: int) -> Optional[dict[str, Any]]:
    """A JSON-ready overview of one election, or ``None`` for an unknown one.

    ``status`` is the status at ``time_ms`` (:func:`get_status`) and
    ``stored_status`` what the state records; ``election_key`` is hex or
    ``None``; ``result`` is the stored result or ``None``.
    """
    if not is_int(time_ms, 0, 2**53 - 1):
        raise ValidationError("time_ms must be a non-negative integer")
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    key = view.get(k_key(election_id))
    return {
        "ballot_count": int(meta["ballots"]),
        "config": config.to_obj(),
        "decryption": {"combined": int(meta["combined"]), "positions": int(meta["positions"])},
        "election_id": election_id.hex(),
        "election_key": None if key is None else key["election_key"],
        "failure": meta["failure"],
        "result": get_result(view, election_id),
        "ring_sizes": list(ring_sizes(view, election_id)),
        "roll_count": int(meta["roll_count"]),
        "roll_sealed": bool(meta["roll_sealed"]),
        "status": status_at(config, meta, time_ms),
        "stored_status": meta["status"],
    }
