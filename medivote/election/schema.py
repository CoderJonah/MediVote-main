"""Names, limits, state keys and small decoders of the election state machine.

Everything the handlers (:mod:`medivote.election.handlers`), the queries
(:mod:`medivote.election.queries`) and the transaction builders
(:mod:`medivote.election.txs`) have to agree on lives here.  The layout is
documented for people in ``docs/TRANSACTIONS.md``.

State keys
----------
Everything about one election lives under ``election/<election id hex>/``
(``E/`` below)::

    E/config                 the ElectionConfig, as its to_obj()
    E/meta                   the small mutable record (see new_meta)
    E/dkg/hash/<ii>          the hash trustee ii published before its commitment (hex)
    E/dkg/commit/<ii>        trustee ii's DkgCommitment
    E/dkg/salt/<ii>          the salt trustee ii opened its hash with (hex)
    E/dkg/keys               {"election_key", "verification_keys"} from the n commitments,
                             before the trustees have proven their shares
    E/dkg/shares/<ii>        trustee ii's DkgShares
    E/dkg/ready/<ii>         the height at which trustee ii proved that it holds its share
    E/dkg/proof/<ii>         that proof: {"index", "point", "proof"}
    E/dkg/complaint          the complaint that aborted the ceremony, if any
    E/key                    {"election_key", "verification_keys"} once the ceremony is complete
    E/roll/<x hex64>         a roll key (33-byte encoding, hex), stored under its x-coordinate
    E/seed/share/<ii>        trustee ii's part of the ring seed: {"index", "point", "proof"}
    E/seed                   {"base", "height", "point", "seed", "used"} once the ring seed exists
    E/rings                  the ring sizes, once the ring seed exists
    E/ring/<8 digits>        one ring: its keys, hex
    E/ballot/<8 digits>      one accepted ballot, as its to_obj()
    E/ballot_tx/<8 digits>   the tx_id (hex) of the transaction that carried that ballot
    E/image/<hex66>          a used key image -> the index of its ballot
    E/totals                 pairwise mode: the running homomorphic totals
    E/bases/<6 digits>       decryption bases, 512 positions per chunk
    E/batch/<8 digits>       an accepted DecryptionBatch, in chain order
    E/cover/<ii>/<6 digits>  which positions of a chunk trustee ii has covered
    E/dec/<6 digits>         per chunk: who was used, the combined points, the opened rankings
    E/result                 the result, once tallied

and two indexes: ``index/election/<id hex>`` (every election, with the height
it was created at) and ``index/active/<id hex>`` (elections the end-of-block
hook still has to look at).

The caches at the bottom memoise pure functions of their arguments (decoding
a point, a definition, a ring).  They change how fast a node is, never what it
computes.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Iterable, Mapping, Optional, Sequence

from ..chain.state import StateView
from ..codec import canonical_bytes, canonical_loads, from_hex, tagged_hash
from ..crypto.group import Point
from ..errors import CryptoError, EncodingError, ValidationError
from ..protocol import beacon, decryption
from ..protocol import roll as _roll
from ..protocol.election import ELECTION_ID_BYTES, ElectionConfig

# -- transaction types ---------------------------------------------------------

TX_ELECTION_CREATE = "election_create"
TX_DKG_PRECOMMIT = "dkg_precommit"
TX_DKG_COMMIT = "dkg_commit"
TX_DKG_SHARES = "dkg_shares"
TX_DKG_COMPLAINT = "dkg_complaint"
TX_DKG_READY = "dkg_ready"
TX_ROLL_ADD = "roll_add"
TX_ROLL_SEAL = "roll_seal"
TX_RING_SEED_SHARE = "ring_seed_share"
TX_BALLOT_CAST = "ballot_cast"
TX_DECRYPT_SHARE = "decrypt_share"

#: Every election transaction type that carries a signature.
SIGNED_TX_TYPES: tuple[str, ...] = (
    TX_ELECTION_CREATE,
    TX_DKG_PRECOMMIT,
    TX_DKG_COMMIT,
    TX_DKG_SHARES,
    TX_DKG_COMPLAINT,
    TX_DKG_READY,
    TX_ROLL_ADD,
    TX_ROLL_SEAL,
    TX_RING_SEED_SHARE,
    TX_DECRYPT_SHARE,
)
#: Every election transaction type that must not be signed.
UNSIGNED_TX_TYPES: tuple[str, ...] = (TX_BALLOT_CAST,)
TX_TYPES: tuple[str, ...] = SIGNED_TX_TYPES + UNSIGNED_TX_TYPES

# -- statuses ----------------------------------------------------------------------

#: Stored: created, ceremony, roll and ring seed in progress (or done), not yet closed.
STATUS_SETUP = "setup"
#: Derived from time: ceremony complete, roll sealed and rings assigned, not yet open.
STATUS_READY = "ready"
#: Derived from time: ballots are accepted.
STATUS_OPEN = "open"
#: Stored: voting is over, the decryption bases are fixed, shares are accepted.
STATUS_CLOSED = "closed"
#: Stored, final: the result is in the state.
STATUS_TALLIED = "tallied"
#: Stored, final: the election was aborted; ``meta["failure"]`` says why.
STATUS_FAILED = "failed"
STORED_STATUSES: tuple[str, ...] = (STATUS_SETUP, STATUS_CLOSED, STATUS_TALLIED, STATUS_FAILED)
FINAL_STATUSES: tuple[str, ...] = (STATUS_TALLIED, STATUS_FAILED)

# -- limits ------------------------------------------------------------------------

#: Roll entries in one ``roll_add`` transaction.
MAX_ROLL_ADD = 200
#: Keys on one election's roll (so also ballots in one election).
MAX_ROLL_KEYS = 20_000
#: Elections that are neither tallied nor failed, at any one time.
MAX_ACTIVE_ELECTIONS = 64
#: Decryption positions per state chunk; also the largest decryption batch.
CHUNK = decryption.MAX_BATCH
#: Length of the reason text stored with a failed election.
MAX_REASON_CHARS = 200

# -- deadlines, in blocks ------------------------------------------------------------
#
# No election holds one of the MAX_ACTIVE_ELECTIONS slots for ever.  The numbers in
# force for an election are copied into its meta record when it is created
# (``meta["deadlines"]``), so every node applies the same ones to it for its whole life.
# With the default block interval of 2 seconds 43,200 blocks are one day.

#: The key ceremony must be complete this many blocks after the election was created.
CEREMONY_DEADLINE_BLOCKS = 43_200
#: The ring seed must exist this many blocks after it became possible to make it
#: (ceremony complete and roll sealed, whichever came last).
RING_SEED_DEADLINE_BLOCKS = 43_200
#: Every decryption position must be combined this many blocks after the election closed.
DECRYPTION_DEADLINE_BLOCKS = 302_400

# -- hash tags ---------------------------------------------------------------------

#: ``hash_to_point`` tag of the tie-break base (position 0 of the decryption bases).
TAG_TIE_BASE = "election/tie-break-base"
#: ``tagged_hash`` tag of the tie-break seed.
TAG_TIE_SEED = "medivote/election/tie-seed"
#: ``tagged_hash`` tag of the running digest of accepted ballots.
TAG_BALLOT_DIGEST = "medivote/election/ballot-digest"
#: ``hash_to_point`` tag of the ring seed base (see :mod:`medivote.protocol.beacon`).
TAG_RING_BASE = beacon.TAG_RING_BASE
#: ``tagged_hash`` tag of the ring seed.
TAG_RING_SEED = beacon.TAG_RING_SEED
#: ``hash_to_point`` tag of the base of the proof in ``dkg_ready``.
TAG_SHARE_BASE = beacon.TAG_SHARE_BASE

_HEX = frozenset("0123456789abcdef")
_POINT_HEX_CHARS = 66
_ID_HEX_CHARS = 2 * ELECTION_ID_BYTES

INDEX_ALL = "index/election/"
INDEX_ACTIVE = "index/active/"


# -- small checks -------------------------------------------------------------------


def is_int(value: object, low: int, high: int) -> bool:
    """True for an ``int`` that is not a ``bool`` and lies in ``[low, high]``."""
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def is_hex(value: object, chars: int) -> bool:
    """True for a string of exactly ``chars`` lower-case hex digits."""
    return isinstance(value, str) and len(value) == chars and _HEX.issuperset(value)


def is_point_hex(value: object) -> bool:
    """True for a string with the *form* of a compressed point (66 hex digits, prefix 02 or 03)."""
    return is_hex(value, _POINT_HEX_CHARS) and isinstance(value, str) and value[:2] in ("02", "03")


def exact_payload(payload: object, keys: frozenset[str], what: str) -> Mapping[str, Any]:
    """``payload`` if it is an object with exactly ``keys``, else :class:`ValidationError`."""
    if not isinstance(payload, dict) or set(payload) != keys:
        raise ValidationError(f"malformed {what} payload")
    return payload


def election_id_of(payload: Mapping[str, Any]) -> bytes:
    """The election id a payload names (its ``election_id`` field, 64 hex digits)."""
    value = payload.get("election_id")
    if not is_hex(value, _ID_HEX_CHARS):
        raise ValidationError("election_id must be 64 lower-case hex digits")
    assert isinstance(value, str)
    return bytes.fromhex(value)


def check_id(election_id: object) -> bytes:
    if not isinstance(election_id, bytes) or len(election_id) != ELECTION_ID_BYTES:
        raise ValidationError(f"an election id is exactly {ELECTION_ID_BYTES} bytes")
    return election_id


# -- state keys ---------------------------------------------------------------------


def prefix(election_id: bytes) -> str:
    """The prefix of every state key of one election: ``election/<id hex>/``."""
    return f"election/{check_id(election_id).hex()}/"


def k_index(election_id: bytes) -> str:
    return INDEX_ALL + check_id(election_id).hex()


def k_active(election_id: bytes) -> str:
    return INDEX_ACTIVE + check_id(election_id).hex()


def k_config(election_id: bytes) -> str:
    return prefix(election_id) + "config"


def k_meta(election_id: bytes) -> str:
    return prefix(election_id) + "meta"


def k_dkg_commit(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}dkg/commit/{trustee:02d}"


def k_dkg_hash(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}dkg/hash/{trustee:02d}"


def k_dkg_salt(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}dkg/salt/{trustee:02d}"


def k_dkg_keys(election_id: bytes) -> str:
    return prefix(election_id) + "dkg/keys"


def k_dkg_proof(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}dkg/proof/{trustee:02d}"


def k_seed_share(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}seed/share/{trustee:02d}"


def k_seed(election_id: bytes) -> str:
    return prefix(election_id) + "seed"


def k_dkg_shares(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}dkg/shares/{trustee:02d}"


def k_dkg_ready(election_id: bytes, trustee: int) -> str:
    return f"{prefix(election_id)}dkg/ready/{trustee:02d}"


def k_dkg_complaint(election_id: bytes) -> str:
    return prefix(election_id) + "dkg/complaint"


def k_key(election_id: bytes) -> str:
    return prefix(election_id) + "key"


def k_roll_prefix(election_id: bytes) -> str:
    return prefix(election_id) + "roll/"


def k_roll(election_id: bytes, x_hex: str) -> str:
    return k_roll_prefix(election_id) + x_hex


def k_rings(election_id: bytes) -> str:
    return prefix(election_id) + "rings"


def k_ring(election_id: bytes, index: int) -> str:
    return f"{prefix(election_id)}ring/{index:08d}"


def k_ballot_prefix(election_id: bytes) -> str:
    return prefix(election_id) + "ballot/"


def k_ballot(election_id: bytes, index: int) -> str:
    return f"{k_ballot_prefix(election_id)}{index:08d}"


def k_ballot_tx_prefix(election_id: bytes) -> str:
    return prefix(election_id) + "ballot_tx/"


def k_ballot_tx(election_id: bytes, index: int) -> str:
    return f"{k_ballot_tx_prefix(election_id)}{index:08d}"


def k_image(election_id: bytes, image_hex: str) -> str:
    return f"{prefix(election_id)}image/{image_hex}"


def k_totals(election_id: bytes) -> str:
    return prefix(election_id) + "totals"


def k_bases(election_id: bytes, chunk: int) -> str:
    return f"{prefix(election_id)}bases/{chunk:06d}"


def k_batch_prefix(election_id: bytes) -> str:
    return prefix(election_id) + "batch/"


def k_batch(election_id: bytes, sequence: int) -> str:
    return f"{k_batch_prefix(election_id)}{sequence:08d}"


def k_cover(election_id: bytes, trustee: int, chunk: int) -> str:
    return f"{prefix(election_id)}cover/{trustee:02d}/{chunk:06d}"


def k_dec(election_id: bytes, chunk: int) -> str:
    return f"{prefix(election_id)}dec/{chunk:06d}"


def k_result(election_id: bytes) -> str:
    return prefix(election_id) + "result"


# -- the meta record ----------------------------------------------------------------


def new_meta(height: int, time_ms: int, election_id: bytes) -> dict[str, Any]:
    """The mutable record of a freshly created election.

    ``status`` is one of :data:`STORED_STATUSES`.  ``positions`` is the number
    of decryption bases (0 until the election closes), ``combined`` how many
    of them have a combined point, ``batches`` how many decryption batches
    were accepted.  ``roll_digest`` is ``None`` until the roll is sealed, then
    the digest it was sealed with (hex).  ``ring_seed`` is ``None`` until the
    trustees have produced the ring seed, then the seed (hex); the rings
    exist from that moment (``ring_count`` is 0 before).  ``ring_seed_shares``
    counts the accepted parts of it, ``dkg_hashes`` the commitment hashes.
    ``seed_start_height`` is the height from which the ring seed could be
    made (``None`` before).  ``deadlines`` holds the three limits in blocks
    that apply to this election (see :func:`deadline_heights`).  ``failure``
    is ``None`` or an object with at least a ``reason``.
    """
    return {
        "ballot_digest": tagged_hash(TAG_BALLOT_DIGEST, election_id).hex(),
        "ballots": 0,
        "batches": 0,
        "closed_height": None,
        "combined": 0,
        "created_height": height,
        "created_time_ms": time_ms,
        "deadlines": {
            "ceremony": CEREMONY_DEADLINE_BLOCKS,
            "decryption": DECRYPTION_DEADLINE_BLOCKS,
            "ring_seed": RING_SEED_DEADLINE_BLOCKS,
        },
        "dkg_commits": 0,
        "dkg_complete": False,
        "dkg_hashes": 0,
        "dkg_ready": 0,
        "dkg_shares": 0,
        "failure": None,
        "finished_height": None,
        "positions": 0,
        "ring_count": 0,
        "ring_seed": None,
        "ring_seed_shares": 0,
        "roll_count": 0,
        "roll_digest": None,
        "roll_sealed": False,
        "seed_start_height": None,
        "status": STATUS_SETUP,
    }


def is_ready(meta: Mapping[str, Any]) -> bool:
    """Ceremony complete, roll sealed and rings assigned from the ring seed: the election can open."""
    return bool(meta["dkg_complete"]) and bool(meta["roll_sealed"]) and meta.get("ring_seed") is not None


def deadline_heights(meta: Mapping[str, Any]) -> dict[str, Optional[int]]:
    """The block heights at which this election fails if a step is still missing.

    ``ceremony``: the key ceremony is not complete at the end of a block at
    or above this height.  ``ring_seed``: the ring seed does not exist
    (``None`` until it can be made).  ``decryption``: a decryption position
    is not combined (``None`` until the election is closed).  A step that is
    done has no deadline any more: its entry is ``None``.
    """
    limits = meta["deadlines"]
    ceremony: Optional[int] = None
    seed: Optional[int] = None
    decryption_at: Optional[int] = None
    if meta["status"] == STATUS_SETUP:
        if not meta["dkg_complete"]:
            ceremony = int(meta["created_height"]) + int(limits["ceremony"])
        if meta["seed_start_height"] is not None and meta["ring_seed"] is None:
            seed = int(meta["seed_start_height"]) + int(limits["ring_seed"])
    elif meta["status"] == STATUS_CLOSED and meta["closed_height"] is not None:
        decryption_at = int(meta["closed_height"]) + int(limits["decryption"])
    return {"ceremony": ceremony, "decryption": decryption_at, "ring_seed": seed}


def status_at(config: ElectionConfig, meta: Mapping[str, Any], time_ms: int) -> str:
    """The status a transaction in a block with time ``time_ms`` would find.

    A stored ``closed``, ``tallied`` or ``failed`` is returned as it is.  A
    stored ``setup`` is refined by the time: ``setup`` or ``ready`` before the
    opening time; at or after it ``open`` while ballots are accepted,
    ``failed`` if the election was not ready when it should have opened and
    ``closed`` once the closing time has passed.  (The end-of-block hook of
    the first block at or after those times writes the last two down; the
    decryption bases exist only from then on.)  "Ready" means the key
    ceremony is complete, the roll is sealed and the rings are assigned.

    The deadlines counted in blocks (:func:`deadline_heights`) are not known
    here: the end-of-block hook writes ``failed`` when one passes, and from
    then on this function returns it.
    """
    stored = str(meta["status"])
    if stored != STATUS_SETUP:
        return stored
    ready = is_ready(meta)
    if time_ms < config.opens_at_ms:
        return STATUS_READY if ready else STATUS_SETUP
    if not ready:
        return STATUS_FAILED
    return STATUS_OPEN if time_ms < config.closes_at_ms else STATUS_CLOSED


def chunk_length(positions: int, chunk: int) -> int:
    """How many of ``positions`` decryption positions fall into chunk number ``chunk``."""
    return max(0, min(CHUNK, positions - chunk * CHUNK))


def chunk_count(positions: int) -> int:
    return (positions + CHUNK - 1) // CHUNK


# -- cached decoding ----------------------------------------------------------------


@lru_cache(maxsize=65536)
def point_from_hex(text: str) -> Point:
    """``Point.from_hex`` with a cache (decoding a point costs a square root)."""
    return Point.from_hex(text)


@lru_cache(maxsize=128)
def _config_from_bytes(data: bytes) -> tuple[ElectionConfig, bytes]:
    config = ElectionConfig.from_obj(canonical_loads(data))
    return config, config.election_id


def load_config(view: StateView, election_id: bytes) -> Optional[ElectionConfig]:
    """The definition of an election, or ``None`` if the state has no such election."""
    obj = view.get(k_config(election_id))
    if obj is None:
        return None
    try:
        config, stored_id = _config_from_bytes(canonical_bytes(obj))
    except EncodingError as exc:  # cannot happen for a state written by the handlers
        raise ValidationError(f"stored election definition is corrupt: {exc}") from exc
    if stored_id != election_id:
        raise ValidationError("stored election definition does not match its key")
    return config


def load_meta(view: StateView, election_id: bytes) -> Optional[dict[str, Any]]:
    meta = view.get(k_meta(election_id))
    if meta is None:
        return None
    if not isinstance(meta, dict):
        raise ValidationError("stored election record is corrupt")
    return meta


@lru_cache(maxsize=64)
def _ring_from_hex(members: tuple[str, ...]) -> tuple[Point, ...]:
    return tuple(point_from_hex(member) for member in members)


def load_ring(view: StateView, election_id: bytes, index: int) -> Optional[tuple[Point, ...]]:
    """Ring number ``index`` of a sealed roll, or ``None`` if there is no such ring."""
    if not is_int(index, 0, 10**8 - 1):
        return None
    stored = view.get(k_ring(election_id, index))
    if stored is None:
        return None
    try:
        return _ring_from_hex(tuple(stored))
    except (CryptoError, TypeError) as exc:
        raise ValidationError("stored ring is corrupt") from exc


def load_bases(view: StateView, election_id: bytes, first: int, count: int) -> list[Point]:
    """The decryption bases at positions ``first .. first + count - 1`` (which must exist)."""
    bases: list[Point] = []
    position = first
    end = first + count
    while position < end:
        chunk, offset = divmod(position, CHUNK)
        stored = view.get(k_bases(election_id, chunk))
        if not isinstance(stored, list):
            raise ValidationError("decryption bases are missing")
        take = stored[offset : offset + (end - position)]
        if not take or any(not isinstance(item, str) for item in take):
            raise ValidationError("decryption bases are missing")
        try:
            bases.extend(point_from_hex(item) for item in take)
        except CryptoError as exc:
            raise ValidationError("stored decryption base is corrupt") from exc
        position += len(take)
    return bases


def roll_encodings(view: StateView, election_id: bytes) -> list[bytes]:
    """The 33-byte encoding of every key on the roll, in state order (by x-coordinate).

    Read from the state as they are: every one was decoded and its proof of
    possession checked when ``roll_add`` put it there, so nothing here costs
    a square root.  (Decoding 20,000 keys into points takes about two
    seconds on a node whose cache is cold; a digest and the rings need only
    the bytes.)
    """
    out: list[bytes] = []
    for _, value in view.iter_prefix(k_roll_prefix(election_id)):
        if not is_point_hex(value):
            raise ValidationError("a stored roll key is corrupt")
        out.append(bytes.fromhex(value))
    return out


def roll_digest_of(encodings: Iterable[bytes]) -> bytes:
    """``protocol.roll.roll_digest`` of the keys with these encodings, without decoding them.

    Equal, for encodings of distinct usable points, to
    ``roll_digest(Point.from_bytes(e) for e in encodings)``: the digest is a
    tagged hash of the sorted encodings and of nothing else.
    """
    return _roll._digest(encodings)


def rings_of(election_id: bytes, encodings: Sequence[bytes], ring_size: int, seed: bytes) -> list[list[bytes]]:
    """``protocol.roll.assign_rings(election_id, keys, ring_size, seed=seed)`` on encodings.

    The same rule, step for step (see the module docstring of
    :mod:`medivote.protocol.roll`), for a roll the chain has sealed: at least
    two keys, all distinct, no two with one x-coordinate (the state keeps a
    roll key under its x-coordinate, so both hold by construction, and both
    are checked again here).  Returns the rings as lists of encodings in the
    order ``assign_rings`` puts the members.  tests/unit/test_review_election.py
    compares the two functions on every shape of roll.
    """
    election = check_id(election_id)
    size = _roll.check_ring_size(ring_size)
    chosen = _roll.check_ring_seed(seed)
    if chosen is None:
        raise ValidationError("the rings of an election need its ring seed")
    keys = list(encodings)
    if len(keys) < _roll.MIN_ROLL_KEYS:
        raise ValidationError(f"a roll needs at least {_roll.MIN_ROLL_KEYS} keys")
    if any(not isinstance(key, bytes) or len(key) != 33 or key[0] not in (2, 3) for key in keys):
        raise ValidationError("a stored roll key is corrupt")
    if len({key[1:] for key in keys}) != len(keys):
        raise ValidationError("two roll keys share an x-coordinate")
    digest = _roll._digest(keys)
    ordered = sorted(
        keys, key=lambda key: (tagged_hash(_roll._TAG_ORDER_SEEDED, election, digest, chosen, key), key)
    )
    runs = [ordered[start : start + size] for start in range(0, len(ordered), size)]
    if len(runs) > 1 and len(runs[-1]) < _roll.min_ring_members(size):
        tail = runs.pop()
        runs[-1] = runs[-1] + tail
    return [sorted(run) for run in runs]


def decode_hash(value: object, what: str) -> bytes:
    """A 32-byte value from 64 hex digits, else :class:`ValidationError`."""
    if not is_hex(value, 64):
        raise ValidationError(f"{what} must be 64 lower-case hex digits")
    assert isinstance(value, str)
    return from_hex(value, 32)
