"""Read-only helpers over the election state, so nobody else needs to know its keys.

Every function takes a :class:`~medivote.chain.state.StateView` (the committed
state of a ``ChainApp`` is one: ``app.state``; a ``State`` is one too) and an
election id.  Nothing here writes.  For an election the state does not have,
getters return ``None``, counts return 0 and sequences are empty.

There are two families:

* typed getters (``get_config``, ``get_ring``, ``iter_ballots`` ...) that
  return the protocol's own objects, for code that goes on to compute with
  them (a voter casting, a trustee decrypting, an auditor verifying);
* ``*_json`` functions (``elections_json``, ``election_json``,
  ``ceremony_json``, ``roll_json``, ``ring_json``, ``ballots_json``,
  ``decryption_json``, ``decryption_positions_json``, ``result_json``) that
  return plain, JSON-ready ``dict``/``list`` values: only ``str``, ``int``,
  ``bool``, ``None``, lists and string-keyed objects, every point and hash
  as lower-case hex, no floats.  They are what a node serves over HTTP and
  what a command line prints.  docs/TRANSACTIONS.md lists their fields.

The values come from a state the handlers wrote, so they have been verified
by the chain; these helpers decode them and do not verify them again.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator, Optional

from ..chain.state import StateView
from ..crypto.group import Point
from ..crypto.threshold import DkgCommitment, PartialDecryption
from ..errors import ValidationError
from ..protocol import beacon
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
    is_hex,
    is_int,
    is_point_hex,
    k_ballot,
    k_ballot_prefix,
    k_ballot_tx,
    k_bases,
    k_batch,
    k_batch_prefix,
    k_dec,
    k_dkg_commit,
    k_dkg_complaint,
    k_dkg_hash,
    k_dkg_keys,
    k_dkg_proof,
    k_dkg_ready,
    k_dkg_salt,
    k_dkg_shares,
    k_image,
    k_key,
    k_result,
    k_rings,
    k_seed,
    k_seed_share,
    load_config,
    load_meta,
    load_ring,
    point_from_hex,
    status_at,
)

Ballot = RankedBallot | PairwiseBallot

#: Items in one page of ``ballots_json`` / ``decryption_json`` when the caller names no limit.
DEFAULT_PAGE = 100
#: The largest page those functions return.
MAX_PAGE = 512
_MAX_INDEX = 10**8 - 1


@dataclass(frozen=True)
class DkgTranscript:
    """What the chain holds of an election's key ceremony.

    ``commitments`` and ``shares`` are in trustee index order and hold only
    what has been published so far; ``ready`` lists the trustees that have
    proven that they hold their share; ``complaint`` is the complaint that
    aborted the ceremony, if one did; ``complete`` says the election key
    exists.  ``hashes`` maps a trustee index to the commitment hash it
    published first, ``salts`` to the salt it opened that hash with and
    ``proofs`` to its proof of its share; each holds only what is on the
    chain so far.
    """

    commitments: tuple[DkgCommitment, ...]
    shares: tuple[DkgShares, ...]
    ready: tuple[int, ...]
    complaint: Optional[DkgComplaint]
    complete: bool
    hashes: tuple[tuple[int, bytes], ...] = ()
    salts: tuple[tuple[int, bytes], ...] = ()
    proofs: tuple[PartialDecryption, ...] = ()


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


def get_roll_digest(view: StateView, election_id: bytes) -> Optional[bytes]:
    """The digest the roll was sealed with, or ``None`` before it is sealed."""
    meta = load_meta(view, election_id)
    if meta is None or not meta["roll_sealed"] or not is_hex(meta["roll_digest"], 64):
        return None
    return bytes.fromhex(meta["roll_digest"])


def get_ring_seed(view: StateView, election_id: bytes) -> Optional[bytes]:
    """The 32-byte ring seed the trustees produced, or ``None`` while there is none.

    The rings are ``protocol.roll.assign_rings(election_id, roll, ring_size, seed=<this>)``.
    """
    meta = load_meta(view, election_id)
    if meta is None or not is_hex(meta.get("ring_seed"), 64):
        return None
    return bytes.fromhex(meta["ring_seed"])


def get_ring_seed_base(view: StateView, election_id: bytes) -> Optional[Point]:
    """The point each trustee multiplies by its share for the ring seed; ``None`` before the roll is sealed."""
    digest = get_roll_digest(view, election_id)
    return None if digest is None else beacon.ring_seed_base(election_id, digest)


def get_ring_seed_shares(view: StateView, election_id: bytes) -> tuple[PartialDecryption, ...]:
    """The accepted parts of the ring seed, in trustee index order."""
    config = load_config(view, election_id)
    if config is None:
        return ()
    out: list[PartialDecryption] = []
    for index in range(1, len(config.trustees) + 1):
        stored = view.get(k_seed_share(election_id, index))
        if stored is not None:
            out.append(beacon.decode_partial(stored))
    return tuple(out)


def get_deadlines(view: StateView, election_id: bytes) -> Optional[dict[str, Optional[int]]]:
    """The block heights at which the election fails if a step is missing: ``schema.deadline_heights``."""
    meta = load_meta(view, election_id)
    return None if meta is None else schema.deadline_heights(meta)


def ring_sizes(view: StateView, election_id: bytes) -> tuple[int, ...]:
    """The size of every ring; empty until the ring seed exists."""
    stored = view.get(k_rings(election_id))
    return () if stored is None else tuple(stored)


def ring_count(view: StateView, election_id: bytes) -> int:
    """The number of rings; 0 until the ring seed exists."""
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


def get_ballot_tx_id(view: StateView, election_id: bytes, index: int) -> Optional[bytes]:
    """The ``tx_id`` of the ``ballot_cast`` transaction that carried ballot ``index``, or ``None``."""
    if not is_int(index, 0, _MAX_INDEX):
        return None
    stored = view.get(k_ballot_tx(election_id, index))
    return bytes.fromhex(stored) if isinstance(stored, str) and is_hex(stored, 64) else None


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
    hashes: list[tuple[int, bytes]] = []
    salts: list[tuple[int, bytes]] = []
    proofs: list[PartialDecryption] = []
    for index in range(1, len(config.trustees) + 1):
        stored = view.get(k_dkg_commit(election_id, index))
        if stored is not None:
            commitments.append(DkgCommitment.from_obj(stored))
        stored = view.get(k_dkg_shares(election_id, index))
        if stored is not None:
            shares.append(DkgShares.from_obj(stored))
        if view.has(k_dkg_ready(election_id, index)):
            ready.append(index)
        stored = view.get(k_dkg_hash(election_id, index))
        if isinstance(stored, str) and is_hex(stored, 64):
            hashes.append((index, bytes.fromhex(stored)))
        stored = view.get(k_dkg_salt(election_id, index))
        if isinstance(stored, str) and is_hex(stored, 64):
            salts.append((index, bytes.fromhex(stored)))
        stored = view.get(k_dkg_proof(election_id, index))
        if stored is not None:
            proofs.append(beacon.decode_partial(stored))
    complaint = view.get(k_dkg_complaint(election_id))
    return DkgTranscript(
        commitments=tuple(commitments),
        shares=tuple(shares),
        ready=tuple(ready),
        complaint=None if complaint is None else DkgComplaint.from_obj(complaint),
        complete=bool(meta["dkg_complete"]),
        hashes=tuple(hashes),
        salts=tuple(salts),
        proofs=tuple(proofs),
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
    ``None``; ``result`` is the stored result or ``None``.  ``roll_digest``
    is the digest the roll was sealed with (hex, ``None`` before);
    ``ring_seed`` the seed the rings were assigned with (hex, ``None`` until
    the trustees have produced it: there are no rings before);
    ``ring_seed_shares`` how many trustees have published their part of it;
    ``ceremony_hashes`` how many have published their commitment hash;
    ``deadlines`` the block heights at which the election fails if the
    ceremony, the ring seed or the decryption is still missing (``None`` for
    a step that is done or not due yet) and ``deadline_blocks`` the three
    limits themselves.
    """
    if not is_int(time_ms, 0, 2**53 - 1):
        raise ValidationError("time_ms must be a non-negative integer")
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    key = view.get(k_key(election_id))
    return {
        "ballot_count": int(meta["ballots"]),
        "ceremony_complete": bool(meta["dkg_complete"]),
        "ceremony_hashes": int(meta["dkg_hashes"]),
        "closed_height": meta["closed_height"],
        "config": config.to_obj(),
        "created_height": meta["created_height"],
        "deadline_blocks": dict(meta["deadlines"]),
        "deadlines": schema.deadline_heights(meta),
        "decryption": {"combined": int(meta["combined"]), "positions": int(meta["positions"])},
        "election_id": election_id.hex(),
        "election_key": None if key is None else key["election_key"],
        "failure": meta["failure"],
        "finished_height": meta["finished_height"],
        "result": get_result(view, election_id),
        "ring_seed": meta["ring_seed"],
        "ring_seed_shares": int(meta["ring_seed_shares"]),
        "ring_sizes": list(ring_sizes(view, election_id)),
        "roll_count": int(meta["roll_count"]),
        "roll_digest": meta["roll_digest"] if meta["roll_sealed"] else None,
        "roll_sealed": bool(meta["roll_sealed"]),
        "status": status_at(config, meta, time_ms),
        "stored_status": meta["status"],
    }


# -- JSON-ready views ------------------------------------------------------------------
#
# What a node serves and a command line prints.  Each returns ``None`` for an
# election the state does not have (``elections_json`` returns a list).


def parse_election_id(text: object) -> bytes:
    """The election id written as 64 lower-case hex digits (as in a URL or on a command line).

    Raises :class:`ValidationError` for anything else.  Every function here
    takes the id as the 32 bytes this returns.
    """
    if not isinstance(text, str) or not is_hex(text, 64):
        raise ValidationError("an election id is written as 64 lower-case hex digits")
    return bytes.fromhex(text)


def _check_time(time_ms: object) -> int:
    if not is_int(time_ms, 0, 2**53 - 1):
        raise ValidationError("time_ms must be a non-negative integer")
    assert isinstance(time_ms, int)
    return time_ms


def _check_page(start: object, limit: object) -> tuple[int, int]:
    if not is_int(start, 0, _MAX_INDEX):
        raise ValidationError("start must be a non-negative integer")
    if not is_int(limit, 1, MAX_PAGE):
        raise ValidationError(f"limit must be an integer between 1 and {MAX_PAGE}")
    assert isinstance(start, int) and isinstance(limit, int)
    return start, limit


def elections_json(view: StateView, time_ms: int) -> list[dict[str, Any]]:
    """Every election on the chain, oldest first (by the height it was created at, then by id).

    One small object each: ``election_id``, ``title``, ``ballot_mode``,
    ``tally_rule``, ``opens_at_ms``, ``closes_at_ms``, ``created_height``,
    ``ballot_count``, ``status`` (at ``time_ms``, see :func:`get_status`) and
    ``stored_status``.
    """
    when = _check_time(time_ms)
    rows: list[tuple[int, str, dict[str, Any]]] = []
    for election_id in list_elections(view):
        config, meta = load_config(view, election_id), load_meta(view, election_id)
        if config is None or meta is None:
            continue
        row = {
            "ballot_count": int(meta["ballots"]),
            "ballot_mode": config.ballot_mode,
            "closes_at_ms": config.closes_at_ms,
            "created_height": int(meta["created_height"]),
            "election_id": election_id.hex(),
            "opens_at_ms": config.opens_at_ms,
            "status": status_at(config, meta, when),
            "stored_status": meta["status"],
            "tally_rule": config.tally_rule,
            "title": config.title,
        }
        rows.append((row["created_height"], row["election_id"], row))
    return [row for _, _, row in sorted(rows, key=lambda item: item[:2])]


def election_json(view: StateView, election_id: bytes, time_ms: int) -> Optional[dict[str, Any]]:
    """One election's definition and phase: exactly :func:`summary`."""
    return summary(view, election_id, time_ms)


def ceremony_json(view: StateView, election_id: bytes) -> Optional[dict[str, Any]]:
    """The key ceremony: every trustee's progress, and the election public key once it exists.

    ``trustees`` is in index order (trustee ``i`` at ``[i - 1]``); each entry
    has the trustee's ``index``, ``name``, ``sign_key`` and ``transport_key``
    from the definition, the ``commitment`` and ``shares`` it published (the
    stored objects, or ``None``), ``ready`` / ``ready_height`` and, once the
    ceremony is complete, its ``verification_key``.  ``complaint`` is the
    complaint that aborted the ceremony, if one did; ``failure`` the
    election's failure record.

    The commit-then-reveal round and the proofs of the shares: each entry
    also has ``commitment_hash`` (what the trustee published first, hex),
    ``salt`` (what it opened the hash with, hex), ``ready_proof`` (the stored
    ``{"index", "point", "proof"}``) and ``pending_verification_key`` (the
    key that proof is verified against: known as soon as all commitments
    are, before the ceremony is complete); all ``None`` until they exist.
    ``hashes`` counts the commitment hashes; ``share_proof_base`` is the
    fixed base of the proofs (hex); ``pending_election_key`` is the key the
    commitments give, before every trustee has proven its share
    (``election_key`` stays ``None`` until then).
    """
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    key = view.get(k_key(election_id))
    verification = [] if key is None else list(key["verification_keys"])
    pending = view.get(k_dkg_keys(election_id))
    pending_keys = [] if pending is None else list(pending["verification_keys"])
    trustees: list[dict[str, Any]] = []
    for index, trustee in enumerate(config.trustees, start=1):
        ready_height = view.get(k_dkg_ready(election_id, index))
        entry: dict[str, Any] = dict(trustee.to_obj())
        entry.update(
            {
                "commitment": view.get(k_dkg_commit(election_id, index)),
                "commitment_hash": view.get(k_dkg_hash(election_id, index)),
                "index": index,
                "pending_verification_key": pending_keys[index - 1] if pending_keys else None,
                "ready": ready_height is not None,
                "ready_height": ready_height,
                "ready_proof": view.get(k_dkg_proof(election_id, index)),
                "salt": view.get(k_dkg_salt(election_id, index)),
                "shares": view.get(k_dkg_shares(election_id, index)),
                "verification_key": verification[index - 1] if verification else None,
            }
        )
        trustees.append(entry)
    return {
        "commitments": int(meta["dkg_commits"]),
        "complaint": view.get(k_dkg_complaint(election_id)),
        "complete": bool(meta["dkg_complete"]),
        "election_id": election_id.hex(),
        "election_key": None if key is None else key["election_key"],
        "failure": meta["failure"],
        "hashes": int(meta["dkg_hashes"]),
        "pending_election_key": None if pending is None else pending["election_key"],
        "ready": int(meta["dkg_ready"]),
        "share_proof_base": beacon.share_proof_base(election_id).to_hex(),
        "shares": int(meta["dkg_shares"]),
        "threshold": config.threshold,
        "trustees": trustees,
    }


def roll_json(view: StateView, election_id: bytes, *, include_keys: bool = True) -> Optional[dict[str, Any]]:
    """The roll: its keys, its digest, the ring seed and, once that exists, the ring of every key.

    ``keys`` are the 33-byte encodings in hex, in order of x-coordinate.
    ``digest`` is ``protocol.roll.roll_digest`` of the keys on the chain now:
    what a ``roll_seal`` must carry, together with ``count``; once the roll is
    sealed it is the digest it was sealed with.  ``rings`` is empty until
    the trustees have produced the ring seed (sealing alone assigns no
    rings); afterwards ``rings[i]`` lists the members of ring ``i`` in the
    assigned order, which is what a ballot's ``ring_index`` names and what a
    ring signature is verified against.  ``ring_seed`` is that seed (hex,
    ``None`` before): the rings are ``assign_rings(election_id, keys,
    ring_size, seed=ring_seed)``.  ``ring_seed_base`` is the point every
    trustee multiplies by its share (hex, ``None`` before the roll is
    sealed), ``ring_seed_point`` the combined point the seed is the hash of,
    ``ring_seed_used`` the trustees whose parts were combined,
    ``ring_seed_height`` the height at which the seed was fixed, and
    ``ring_seed_shares`` every accepted part (``{"index", "point",
    "proof"}``) in trustee order.  With ``include_keys=False`` both
    ``keys`` and ``rings`` are left empty (``ring_sizes`` still says how the
    roll was split; :func:`ring_json` returns one ring).  The worst case is
    20,000 keys: about 1.4 MB for each of the two lists.
    """
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    sealed = bool(meta["roll_sealed"])
    keys: list[str] = [value for _, value in view.iter_prefix(schema.k_roll_prefix(election_id))]
    digest = meta.get("roll_digest") if sealed else None
    if digest is None:
        # From the stored encodings: decoding a roll of 20,000 keys for every request
        # would cost a node seconds each time.
        digest = schema.roll_digest_of(bytes.fromhex(value) for value in keys).hex()
    sizes = list(ring_sizes(view, election_id))
    rings: list[list[str]] = []
    if include_keys:
        for index in range(len(sizes)):
            rings.append(list(view.get(schema.k_ring(election_id, index)) or ()))
    seed = view.get(k_seed(election_id))
    seed_base: Optional[str] = None
    if sealed and is_hex(digest, 64):
        seed_base = beacon.ring_seed_base(election_id, bytes.fromhex(digest)).to_hex()
    seed_shares: list[Any] = []
    for index in range(1, len(config.trustees) + 1):
        stored = view.get(k_seed_share(election_id, index))
        if stored is not None:
            seed_shares.append(stored)
    return {
        "count": int(meta["roll_count"]),
        "digest": digest,
        "election_id": election_id.hex(),
        "keys": keys if include_keys else [],
        "ring_seed": meta["ring_seed"],
        "ring_seed_base": seed_base,
        "ring_seed_height": None if seed is None else seed["height"],
        "ring_seed_point": None if seed is None else seed["point"],
        "ring_seed_shares": seed_shares,
        "ring_seed_used": [] if seed is None else list(seed["used"]),
        "ring_size": config.ring_size,
        "ring_sizes": sizes,
        "rings": rings,
        "sealed": sealed,
    }


def ring_json(view: StateView, election_id: bytes, index: int) -> Optional[dict[str, Any]]:
    """One ring of a sealed roll: ``{"election_id", "index", "members": [hex, ...]}``, or ``None``."""
    if not is_int(index, 0, _MAX_INDEX):
        return None
    stored = view.get(schema.k_ring(election_id, index))
    if stored is None:
        return None
    return {"election_id": election_id.hex(), "index": index, "members": list(stored)}


def ballots_json(
    view: StateView, election_id: bytes, start: int = 0, limit: int = DEFAULT_PAGE
) -> Optional[dict[str, Any]]:
    """Accepted ballots ``start .. start + limit - 1``, in the order the chain accepted them.

    ``count`` is the number of accepted ballots in all (page until
    ``start + len(ballots) == count``).  Each entry has the ballot's
    ``index``, the ``tx_id`` of the ``ballot_cast`` transaction that carried
    it, its ``key_image`` (the nullifier) and ``ring_index``, and ``ballot``:
    the ballot exactly as it was accepted (``RankedBallot.to_obj()`` or
    ``PairwiseBallot.to_obj()``).  ``digest`` is the running digest of every
    accepted ballot so far (the tie-break base is derived from its final
    value).  ``limit`` is at most :data:`MAX_PAGE`.
    """
    first, size = _check_page(start, limit)
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    count = int(meta["ballots"])
    ballots: list[dict[str, Any]] = []
    for index in range(first, min(count, first + size)):
        stored = view.get(k_ballot(election_id, index))
        if not isinstance(stored, dict):
            raise ValidationError("a stored ballot is missing")
        ballots.append(
            {
                "ballot": stored,
                "index": index,
                "key_image": stored["signature"]["key_image"],
                "ring_index": stored["ring_index"],
                "tx_id": view.get(k_ballot_tx(election_id, index)),
            }
        )
    return {
        "ballot_mode": config.ballot_mode,
        "ballots": ballots,
        "count": count,
        "digest": meta["ballot_digest"],
        "election_id": election_id.hex(),
        "start": first,
    }


def decryption_json(
    view: StateView, election_id: bytes, start: int = 0, limit: int = DEFAULT_PAGE
) -> Optional[dict[str, Any]]:
    """The trustees' decryption shares: accepted batches ``start .. start + limit - 1`` in chain order.

    ``positions`` is the number of decryption bases (0 until the election is
    closed), ``combined`` how many of them have reached the threshold and
    been combined, ``batch_count`` the number of accepted batches in all.
    Each entry has its ``sequence`` number (its place in chain order: what
    ``used`` in :func:`decryption_positions_json` refers to), ``trustee``,
    ``first_position``, ``count`` and ``batch``: the ``DecryptionBatch`` as
    accepted, points and proof.
    """
    first, size = _check_page(start, limit)
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    total = int(meta["batches"])
    batches: list[dict[str, Any]] = []
    for sequence in range(first, min(total, first + size)):
        stored = view.get(k_batch(election_id, sequence))
        if not isinstance(stored, dict):
            raise ValidationError("a stored decryption batch is missing")
        batches.append(
            {
                "batch": stored,
                "count": len(stored["points"]),
                "first_position": stored["first_position"],
                "sequence": sequence,
                "trustee": stored["trustee"],
            }
        )
    return {
        "batch_count": total,
        "batches": batches,
        "combined": int(meta["combined"]),
        "election_id": election_id.hex(),
        "positions": int(meta["positions"]),
        "start": first,
        "status": meta["status"],
        "threshold": config.threshold,
    }


def decryption_positions_json(
    view: StateView, election_id: bytes, first: int = 0, limit: int = MAX_PAGE
) -> Optional[dict[str, Any]]:
    """Decryption positions ``first .. first + limit - 1``: what was to be decrypted and what came out.

    Each entry has its ``position``, its ``base`` (position 0: the tie-break
    base; then one per ballot or per pairwise total), ``used`` (the sequence
    numbers of the batches whose shares decide it: the first ``threshold`` in
    chain order), ``combined`` (the combined point ``secret * base`` in hex,
    or ``None`` while fewer than ``threshold`` trustees have covered it) and
    ``opened`` (``encrypted_ranking`` mode, positions from 1: the ranking the
    ballot opened to as a list, ``False`` for a spoiled ballot, ``None``
    before it is combined; always ``None`` in ``pairwise`` mode and at
    position 0).  Empty until the election is closed.
    """
    start, size = _check_page(first, limit)
    config, meta = load_config(view, election_id), load_meta(view, election_id)
    if config is None or meta is None:
        return None
    positions = int(meta["positions"]) if meta["status"] in (STATUS_CLOSED, STATUS_TALLIED) else 0
    items: list[dict[str, Any]] = []
    chunks: dict[int, tuple[list[Any], Optional[dict[str, Any]]]] = {}
    for position in range(start, min(positions, start + size)):
        chunk, offset = divmod(position, schema.CHUNK)
        if chunk not in chunks:
            bases = view.get(k_bases(election_id, chunk))
            if not isinstance(bases, list):
                raise ValidationError("stored decryption bases are missing")
            chunks[chunk] = (bases, view.get(k_dec(election_id, chunk)))
        bases, record = chunks[chunk]
        items.append(
            {
                "base": bases[offset],
                "combined": None if record is None else record["combined"][offset],
                "opened": None if record is None else record["opened"][offset],
                "position": position,
                "used": [] if record is None else list(record["used"][offset]),
            }
        )
    return {
        "election_id": election_id.hex(),
        "first": start,
        "items": items,
        "positions": positions,
        "threshold": config.threshold,
    }


def result_json(view: StateView, election_id: bytes) -> Optional[dict[str, Any]]:
    """The outcome: ``result`` (the stored result, ``None`` unless tallied), and why not if it failed.

    ``status`` is the stored status; ``failure`` is ``None`` or the failure
    record of a failed election; ``closed_height`` and ``finished_height``
    say when.  ``decryption_deadline_height`` is the height at which a closed
    election fails if its decryption is not complete (``None`` otherwise).
    docs/TRANSACTIONS.md lists the fields of ``result``.
    """
    meta = load_meta(view, election_id)
    if meta is None:
        return None
    return {
        "closed_height": meta["closed_height"],
        "decryption_deadline_height": schema.deadline_heights(meta)["decryption"],
        "election_id": election_id.hex(),
        "failure": meta["failure"],
        "finished_height": meta["finished_height"],
        "result": get_result(view, election_id),
        "status": meta["status"],
    }
