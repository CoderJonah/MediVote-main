"""The public transcript of one election, as a plain data object.

An :class:`ElectionTranscript` holds everything the public record says about
one election, in the order the record accepted it:

    election            the definition (:class:`~medivote.protocol.election.ElectionConfig`)
    dkg_commitments     every key-ceremony commitment
    dkg_shares          every sealed-shares message
    dkg_complaints      every complaint (an honest, finished ceremony has none)
    election_key        the election key the record says the ceremony gave, or ``None``
    verification_keys   the trustees' verification keys the record holds, or ``None``
    roll                the voter roll, in the order the entries were added
    roll_digest         the digest the roll was sealed with (32 bytes), or ``None``
    ballots             the ballots, in the order they were accepted
    ballot_digest       the record's running digest of the accepted ballots as
                        it stood when voting closed (32 bytes), or ``None``
    decryption_batches  the trustees' decryption batches, in the order accepted
    result              the announced result (:class:`AnnouncedResult`) or ``None``

The four recorded values (``election_key``, ``verification_keys``,
``roll_digest``, ``ballot_digest``) are what the record *claims*; the audit
recomputes each from the messages and compares.  ``None`` means the exporter
did not supply one: a missing key is simply not compared (the ballots are
verified against the recomputed key either way), while a missing digest is
reported as a check that could not be made, so the verdict is at best
``"incomplete"``.

Building one from a chain: ``election`` is the stored definition; the
ceremony messages, roll keys, ballots and batches are the stored messages in
their stored order (ballots and batches by their sequence number);
``election_key`` / ``verification_keys`` are the stored key record;
``ballot_digest`` is the election record's ``ballot_digest``; ``roll_digest``
is the digest of the ``roll_seal`` transaction; ``result`` is
:meth:`AnnouncedResult.from_chain_result` of the stored result.  The roll
entries need their proofs of possession, which are in the ``roll_add``
transactions.

It carries no secrets and no chain data (no blocks, heights or signatures of
validators): whoever exports it from a chain is not trusted, and
:func:`medivote.audit.audit_election` recomputes everything from the
content alone.

Wire format (``to_obj``, version 1)
-----------------------------------
::

    {"ballot_digest": null | hex64,
     "ballots": [ballot, ...],            RankedBallot or PairwiseBallot, by the election's mode
     "decryption_batches": [batch, ...],  DecryptionBatch.to_obj()
     "dkg_commitments": [...],            DkgCommitment.to_obj()
     "dkg_complaints": [...],             DkgComplaint.to_obj()
     "dkg_shares": [...],                 DkgShares.to_obj()
     "election": {...},                   ElectionConfig.to_obj()
     "election_key": null | hex66,        a compressed point
     "result": null | {"ballots": int, "pairwise": [[int, ...], ...], "rule": str,
                       "spoiled": int, "tie_seed": null | hex, "winner": int | null},
     "roll": [entry, ...],                RollEntry.to_obj()
     "roll_digest": null | hex64,
     "verification_keys": null | [hex66, ...],   at most 255, in trustee order
     "version": 1}

All hex is lower case.  ``tie_seed`` is ``null`` exactly when the record
announces a result for an election without ballots (nothing is decrypted
then, so there is no seed).

:meth:`ElectionTranscript.encode` is the canonical JSON of that object and
:meth:`ElectionTranscript.decode` reads it back, so a transcript can be
written to a file and audited offline.

Decoding is strict (exact key sets, exact types, bounded lengths) and raises
:class:`~medivote.errors.ValidationError`.  It verifies **nothing**: no proof,
no signature, no count.  In particular a decoded transcript may hold two
commitments from one trustee, ballots with one key image, or a result that
does not follow; finding that out is the audit's job.  The one thing decoding
does insist on is that every ballot names the transcript's own election,
because a ballot is decoded against its election's definition.

A transcript built by hand is not validated at all.  ``to_obj`` raises
:class:`~medivote.errors.ValidationError` if it cannot be encoded, but it
checks hand-built messages only as far as their own ``to_obj`` does: the
strictness lives in ``from_obj``, and what a hostile hand-built transcript
encodes to may be something ``from_obj`` refuses.  The audit reports (never
raises) whatever is wrong with a transcript, decoded or hand-built.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, TypeVar, Union

from ..codec import canonical_bytes, canonical_loads, from_hex, to_hex
from ..crypto.group import Point
from ..crypto.threshold import DkgCommitment, PartialDecryption
from ..errors import MediVoteError, ValidationError
from ..protocol.ballot import RankedBallot
from ..protocol.decryption import DecryptionBatch
from ..protocol.dkg import DkgComplaint, DkgShares
from ..protocol.election import MODE_ENCRYPTED_RANKING, ElectionConfig
from ..protocol.pairwise import PairwiseBallot
from ..protocol.roll import RollEntry
from ..tally import MAX_BALLOTS, MAX_CANDIDATES

TRANSCRIPT_VERSION = 1
#: Version of a record that also carries the commit-then-reveal ceremony
#: (commitment hashes, salts, proofs of the shares) and the parts of the ring
#: seed.  ``to_obj`` writes it exactly when the record has those four fields.
TRANSCRIPT_VERSION_SEEDED = 2

#: Most trustee messages of one kind a transcript may carry (the wire limit
#: of a trustee index; an election has at most 32 trustees).
MAX_CEREMONY_MESSAGES = 255
#: Most complaints: one per ordered pair of trustees.
MAX_COMPLAINTS = MAX_CEREMONY_MESSAGES * (MAX_CEREMONY_MESSAGES - 1)
#: Most roll entries, ballots or decryption batches a transcript may carry.
MAX_TRANSCRIPT_ITEMS = 2_000_000
#: Longest tie-break seed an announced result may carry.
MAX_TIE_SEED_BYTES = 64
MAX_RULE_CHARS = 32
#: Default size limit of :meth:`ElectionTranscript.decode`: enough for about a
#: thousand ballots of the largest kind (``pairwise`` with ten candidates,
#: roughly 50 kB each); pass a larger ``max_bytes`` for a larger election.
DEFAULT_MAX_TRANSCRIPT_BYTES = 64 * 1024 * 1024

Ballot = Union[RankedBallot, PairwiseBallot]

#: Bytes of a recorded roll digest or ballot digest.
DIGEST_BYTES = 32

_TRANSCRIPT_KEYS = frozenset(
    {
        "ballot_digest",
        "ballots",
        "decryption_batches",
        "dkg_commitments",
        "dkg_complaints",
        "dkg_shares",
        "election",
        "election_key",
        "result",
        "roll",
        "roll_digest",
        "verification_keys",
        "version",
    }
)
_SEEDED_KEYS = frozenset({"dkg_hashes", "dkg_salts", "ready_proofs", "ring_seed_shares"})
_RESULT_KEYS = frozenset({"ballots", "pairwise", "rule", "spoiled", "tie_seed", "winner"})
_PARTIAL_KEYS = frozenset({"index", "point", "proof"})

_T = TypeVar("_T")


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


@dataclass(frozen=True)
class AnnouncedResult:
    """What the record says the outcome of the election is.

    * ``rule`` - the tally rule the result was computed with;
    * ``winner`` - a candidate index, or ``None`` when no ballot expresses a
      preference;
    * ``ballots`` - how many ballots were accepted (spoiled ones included);
    * ``spoiled`` - how many of them did not open to a ranking the election
      accepts (always 0 in ``pairwise`` mode, where a ballot that verifies
      cannot be spoiled);
    * ``pairwise`` - ``pairwise[i][j]`` counted ballots prefer ``i`` to ``j``;
    * ``tie_seed`` - the seed every exact tie was broken with, or ``None``
      when no ballot was cast (nothing is decrypted then).

    Constructing one validates nothing.
    """

    rule: str
    winner: int | None
    ballots: int
    spoiled: int
    pairwise: tuple[tuple[int, ...], ...]
    tie_seed: bytes | None

    def _well_formed(self) -> bool:
        if not isinstance(self.rule, str) or not 1 <= len(self.rule) <= MAX_RULE_CHARS:
            return False
        if self.winner is not None and not _is_int(self.winner, 0, MAX_CANDIDATES - 1):
            return False
        if not _is_int(self.ballots, 0, MAX_BALLOTS) or not _is_int(self.spoiled, 0, MAX_BALLOTS):
            return False
        if self.tie_seed is not None and (
            not isinstance(self.tie_seed, bytes) or len(self.tie_seed) > MAX_TIE_SEED_BYTES
        ):
            return False
        matrix = self.pairwise
        if not isinstance(matrix, tuple) or len(matrix) > MAX_CANDIDATES:
            return False
        for row in matrix:
            if not isinstance(row, tuple) or len(row) > MAX_CANDIDATES:
                return False
            if not all(_is_int(cell, 0, MAX_BALLOTS) for cell in row):
                return False
        return True

    def to_obj(self) -> dict[str, Any]:
        """The canonical-JSON-safe form.  Raises :class:`ValidationError` if malformed."""
        if not self._well_formed():
            raise ValidationError("announced result cannot be encoded")
        return {
            "ballots": self.ballots,
            "pairwise": [list(row) for row in self.pairwise],
            "rule": self.rule,
            "spoiled": self.spoiled,
            "tie_seed": None if self.tie_seed is None else to_hex(self.tie_seed),
            "winner": self.winner,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "AnnouncedResult":
        """Strict decoding; raises :class:`ValidationError`.

        Checks shape and ranges only: the rule need not be one the election
        uses and the matrix need not be square.  The audit compares.
        """
        if not isinstance(obj, dict) or set(obj) != _RESULT_KEYS:
            raise ValidationError("malformed announced result")
        matrix = obj["pairwise"]
        if not isinstance(matrix, list) or len(matrix) > MAX_CANDIDATES:
            raise ValidationError("malformed announced result: pairwise matrix")
        rows: list[tuple[int, ...]] = []
        for row in matrix:
            if not isinstance(row, list) or len(row) > MAX_CANDIDATES:
                raise ValidationError("malformed announced result: pairwise matrix")
            rows.append(tuple(row))
        seed_hex = obj["tie_seed"]
        seed: bytes | None = None
        if seed_hex is not None:
            if not isinstance(seed_hex, str) or len(seed_hex) > 2 * MAX_TIE_SEED_BYTES:
                raise ValidationError("malformed announced result: tie seed")
            try:
                seed = from_hex(seed_hex)
            except MediVoteError as exc:
                raise ValidationError(f"malformed announced result: {exc}") from exc
        result = cls(
            rule=obj["rule"],
            winner=obj["winner"],
            ballots=obj["ballots"],
            spoiled=obj["spoiled"],
            pairwise=tuple(rows),
            tie_seed=seed,
        )
        if not result._well_formed():
            raise ValidationError("malformed announced result")
        return result

    @classmethod
    def from_chain_result(cls, obj: Any) -> "AnnouncedResult":
        """The announced result out of the result object a chain stores.

        The chain's object has more keys than the audit compares (its own
        summary of the tally, the mode, a note).  This takes exactly
        ``ballots``, ``pairwise``, ``rule``, ``spoiled``, ``tie_seed`` and
        ``winner``, decodes them as strictly as :meth:`from_obj`, and ignores
        the rest.  Raises :class:`ValidationError` if one is missing or
        malformed.
        """
        if not isinstance(obj, dict) or not _RESULT_KEYS.issubset(obj):
            raise ValidationError("malformed chain result")
        return cls.from_obj({key: obj[key] for key in _RESULT_KEYS})


def _decode_list(
    obj: dict[str, Any], key: str, limit: int, decode: Callable[[Any], _T]
) -> tuple[_T, ...]:
    raw = obj[key]
    if not isinstance(raw, list) or len(raw) > limit:
        raise ValidationError(f"transcript: {key} must be a list of at most {limit} items")
    items: list[_T] = []
    for position, item in enumerate(raw):
        try:
            items.append(decode(item))
        except MediVoteError as exc:
            raise ValidationError(f"transcript: {key}[{position}]: {exc}") from exc
    return tuple(items)


def _encode_list(items: object, what: str, kind: type | tuple[type, ...]) -> list[Any]:
    if not isinstance(items, tuple) or not all(isinstance(item, kind) for item in items):
        raise ValidationError(f"transcript cannot be encoded: {what} must be a tuple of messages")
    try:
        return [item.to_obj() for item in items]
    except (MediVoteError, TypeError, AttributeError, ValueError) as exc:
        # The messages' own to_obj do not all validate a hand-built object.
        raise ValidationError(
            f"transcript cannot be encoded: {what}: {type(exc).__name__}"
        ) from exc


def _digest_to_obj(value: object, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, bytes) or len(value) != DIGEST_BYTES:
        raise ValidationError(f"transcript cannot be encoded: {what} must be {DIGEST_BYTES} bytes")
    return to_hex(value)


def _digest_from_obj(value: object, what: str) -> bytes | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) != 2 * DIGEST_BYTES:
        raise ValidationError(f"transcript: {what} must be {2 * DIGEST_BYTES} hex digits or null")
    try:
        return from_hex(value, DIGEST_BYTES)
    except MediVoteError as exc:
        raise ValidationError(f"transcript: {what}: {exc}") from exc


def _point_to_obj(value: object, what: str) -> str:
    if not isinstance(value, Point) or value.is_infinity:
        raise ValidationError(f"transcript cannot be encoded: {what} must be a usable point")
    return value.to_hex()


def _point_from_obj(value: object, what: str) -> Point:
    if not isinstance(value, str) or len(value) != 66:
        raise ValidationError(f"transcript: {what} must be a compressed point in hex")
    try:
        return Point.from_hex(value)
    except MediVoteError as exc:
        raise ValidationError(f"transcript: {what}: {exc}") from exc


def _indexed_to_obj(items: object, what: str) -> list[Any]:
    """``((trustee index, 32 bytes), ...)`` as ``[[index, hex], ...]``."""
    if not isinstance(items, tuple) or len(items) > MAX_CEREMONY_MESSAGES:
        raise ValidationError(f"transcript cannot be encoded: {what}")
    out: list[Any] = []
    for item in items:
        if (
            not isinstance(item, tuple)
            or len(item) != 2
            or not _is_int(item[0], 1, MAX_CEREMONY_MESSAGES)
            or not isinstance(item[1], bytes)
            or len(item[1]) != DIGEST_BYTES
        ):
            raise ValidationError(f"transcript cannot be encoded: {what}")
        out.append([item[0], to_hex(item[1])])
    return out


def _indexed_from_obj(raw: object, what: str) -> tuple[tuple[int, bytes], ...]:
    if not isinstance(raw, list) or len(raw) > MAX_CEREMONY_MESSAGES:
        raise ValidationError(f"transcript: {what} must be a list of [trustee, hex] pairs")
    out: list[tuple[int, bytes]] = []
    for item in raw:
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not _is_int(item[0], 1, MAX_CEREMONY_MESSAGES)
            or not isinstance(item[1], str)
            or len(item[1]) != 2 * DIGEST_BYTES
        ):
            raise ValidationError(f"transcript: {what} must be a list of [trustee, hex] pairs")
        try:
            out.append((item[0], from_hex(item[1], DIGEST_BYTES)))
        except MediVoteError as exc:
            raise ValidationError(f"transcript: {what}: {exc}") from exc
    return tuple(out)


def partial_from_obj(obj: Any) -> PartialDecryption:
    """Strict decoding of ``{"index", "point", "proof"}``; raises :class:`ValidationError`."""
    if not isinstance(obj, dict) or set(obj) != _PARTIAL_KEYS:
        raise ValidationError("malformed partial: need exactly index, point and proof")
    try:
        return PartialDecryption.from_obj(obj)
    except (MediVoteError, TypeError) as exc:
        raise ValidationError(f"malformed partial: {exc}") from exc


@dataclass(frozen=True)
class ElectionTranscript:
    """Everything public about one election (see the module docstring).

    Sequence fields are tuples in the order the record accepted the items.
    Constructing one validates nothing.
    """

    election: ElectionConfig
    dkg_commitments: tuple[DkgCommitment, ...] = ()
    dkg_shares: tuple[DkgShares, ...] = ()
    dkg_complaints: tuple[DkgComplaint, ...] = ()
    roll: tuple[RollEntry, ...] = ()
    ballots: tuple[Ballot, ...] = ()
    decryption_batches: tuple[DecryptionBatch, ...] = ()
    result: AnnouncedResult | None = None
    election_key: Point | None = None
    verification_keys: tuple[Point, ...] | None = None
    roll_digest: bytes | None = None
    ballot_digest: bytes | None = None
    #: The four fields of a commit-then-reveal ceremony and a seeded roll
    #: (round 4 chains).  All ``None``: the record does not carry them (the
    #: older form, wire version 1).  ``dkg_hashes`` and ``dkg_salts`` are
    #: ``(trustee index, 32 bytes)`` pairs in the order the record accepted
    #: them; ``ready_proofs`` and ``ring_seed_shares`` are the trustees'
    #: proofs of their share and their parts of the ring seed.
    dkg_hashes: tuple[tuple[int, bytes], ...] | None = None
    dkg_salts: tuple[tuple[int, bytes], ...] | None = None
    ready_proofs: tuple[PartialDecryption, ...] | None = None
    ring_seed_shares: tuple[PartialDecryption, ...] | None = None

    @property
    def seeded(self) -> bool:
        """True when the record carries the commit-then-reveal and ring seed fields."""
        return (
            self.dkg_hashes is not None
            or self.dkg_salts is not None
            or self.ready_proofs is not None
            or self.ring_seed_shares is not None
        )

    def to_obj(self) -> dict[str, Any]:
        """The canonical-JSON-safe form (version 1).

        Raises :class:`ValidationError` for a transcript that cannot be
        encoded: an invalid definition, a field of the wrong type, a ballot of
        the wrong mode or of another election, or a message that has no
        encoding (a point at infinity, an unreduced scalar).
        """
        if not isinstance(self.election, ElectionConfig):
            raise ValidationError("transcript cannot be encoded: no election definition")
        election_obj = self.election.to_obj()  # validates the definition
        election_id = self.election.election_id
        ballot_type: type = (
            RankedBallot
            if self.election.ballot_mode == MODE_ENCRYPTED_RANKING
            else PairwiseBallot
        )
        ballots = _encode_list(self.ballots, "ballots", ballot_type)
        if any(ballot.election_id != election_id for ballot in self.ballots):
            raise ValidationError("transcript cannot be encoded: a ballot of another election")
        if self.result is not None and not isinstance(self.result, AnnouncedResult):
            raise ValidationError("transcript cannot be encoded: result is not a result")
        verification_keys: list[str] | None = None
        if self.verification_keys is not None:
            if (
                not isinstance(self.verification_keys, tuple)
                or len(self.verification_keys) > MAX_CEREMONY_MESSAGES
            ):
                raise ValidationError("transcript cannot be encoded: verification keys")
            verification_keys = [
                _point_to_obj(key, "a verification key") for key in self.verification_keys
            ]
        extra: dict[str, Any] = {}
        version = TRANSCRIPT_VERSION
        if self.seeded:
            if (
                self.dkg_hashes is None
                or self.dkg_salts is None
                or self.ready_proofs is None
                or self.ring_seed_shares is None
            ):
                raise ValidationError(
                    "transcript cannot be encoded: give all of dkg_hashes, dkg_salts, "
                    "ready_proofs and ring_seed_shares, or none"
                )
            version = TRANSCRIPT_VERSION_SEEDED
            extra = {
                "dkg_hashes": _indexed_to_obj(self.dkg_hashes, "dkg_hashes"),
                "dkg_salts": _indexed_to_obj(self.dkg_salts, "dkg_salts"),
                "ready_proofs": _encode_list(self.ready_proofs, "ready_proofs", PartialDecryption),
                "ring_seed_shares": _encode_list(
                    self.ring_seed_shares, "ring_seed_shares", PartialDecryption
                ),
            }
        return {
            **extra,
            "ballot_digest": _digest_to_obj(self.ballot_digest, "ballot_digest"),
            "ballots": ballots,
            "decryption_batches": _encode_list(
                self.decryption_batches, "decryption_batches", DecryptionBatch
            ),
            "dkg_commitments": _encode_list(self.dkg_commitments, "dkg_commitments", DkgCommitment),
            "dkg_complaints": _encode_list(self.dkg_complaints, "dkg_complaints", DkgComplaint),
            "dkg_shares": _encode_list(self.dkg_shares, "dkg_shares", DkgShares),
            "election": election_obj,
            "election_key": (
                None
                if self.election_key is None
                else _point_to_obj(self.election_key, "the election key")
            ),
            "result": None if self.result is None else self.result.to_obj(),
            "roll": _encode_list(self.roll, "roll", RollEntry),
            "roll_digest": _digest_to_obj(self.roll_digest, "roll_digest"),
            "verification_keys": verification_keys,
            "version": version,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "ElectionTranscript":
        """Strict decoding; raises :class:`ValidationError`.  Verifies nothing.

        Demands the exact key set, version 1, a valid election definition,
        and every item decodable by its own strict ``from_obj`` (ballots
        against this election, so a ballot of another election or with a
        ciphertext of the wrong size is refused here).
        """
        if not isinstance(obj, dict) or "version" not in obj:
            raise ValidationError("malformed election transcript")
        version = obj["version"]
        if isinstance(version, bool) or not isinstance(version, int) or version not in (
            TRANSCRIPT_VERSION,
            TRANSCRIPT_VERSION_SEEDED,
        ):
            raise ValidationError("unsupported election transcript version")
        seeded = version == TRANSCRIPT_VERSION_SEEDED
        if set(obj) != (_TRANSCRIPT_KEYS | _SEEDED_KEYS if seeded else _TRANSCRIPT_KEYS):
            raise ValidationError("malformed election transcript")
        election = ElectionConfig.from_obj(obj["election"])
        if election.ballot_mode == MODE_ENCRYPTED_RANKING:

            def decode_ballot(item: Any) -> Ballot:
                return RankedBallot.from_obj(item, election)

        else:

            def decode_ballot(item: Any) -> Ballot:
                return PairwiseBallot.from_obj(item, election)

        result_obj = obj["result"]
        key_obj = obj["election_key"]
        raw_keys = obj["verification_keys"]
        verification_keys: tuple[Point, ...] | None = None
        if raw_keys is not None:
            if not isinstance(raw_keys, list) or len(raw_keys) > MAX_CEREMONY_MESSAGES:
                raise ValidationError(
                    f"transcript: verification_keys must be null or at most "
                    f"{MAX_CEREMONY_MESSAGES} points"
                )
            verification_keys = tuple(
                _point_from_obj(item, "a verification key") for item in raw_keys
            )
        return cls(
            election=election,
            dkg_commitments=_decode_list(
                obj, "dkg_commitments", MAX_CEREMONY_MESSAGES, DkgCommitment.from_obj
            ),
            dkg_shares=_decode_list(obj, "dkg_shares", MAX_CEREMONY_MESSAGES, DkgShares.from_obj),
            dkg_complaints=_decode_list(obj, "dkg_complaints", MAX_COMPLAINTS, DkgComplaint.from_obj),
            roll=_decode_list(obj, "roll", MAX_TRANSCRIPT_ITEMS, RollEntry.from_obj),
            ballots=_decode_list(obj, "ballots", MAX_TRANSCRIPT_ITEMS, decode_ballot),
            decryption_batches=_decode_list(
                obj, "decryption_batches", MAX_TRANSCRIPT_ITEMS, DecryptionBatch.from_obj
            ),
            result=None if result_obj is None else AnnouncedResult.from_obj(result_obj),
            election_key=None if key_obj is None else _point_from_obj(key_obj, "the election key"),
            verification_keys=verification_keys,
            roll_digest=_digest_from_obj(obj["roll_digest"], "roll_digest"),
            ballot_digest=_digest_from_obj(obj["ballot_digest"], "ballot_digest"),
            dkg_hashes=_indexed_from_obj(obj["dkg_hashes"], "dkg_hashes") if seeded else None,
            dkg_salts=_indexed_from_obj(obj["dkg_salts"], "dkg_salts") if seeded else None,
            ready_proofs=(
                _decode_list(obj, "ready_proofs", MAX_CEREMONY_MESSAGES, partial_from_obj)
                if seeded
                else None
            ),
            ring_seed_shares=(
                _decode_list(obj, "ring_seed_shares", MAX_CEREMONY_MESSAGES, partial_from_obj)
                if seeded
                else None
            ),
        )

    def encode(self) -> bytes:
        """Canonical JSON of :meth:`to_obj`: the bytes to write to a file."""
        try:
            return canonical_bytes(self.to_obj())
        except ValidationError:
            raise
        except MediVoteError as exc:
            raise ValidationError(f"transcript cannot be encoded: {exc}") from exc

    @classmethod
    def decode(
        cls, data: bytes, max_bytes: int = DEFAULT_MAX_TRANSCRIPT_BYTES
    ) -> "ElectionTranscript":
        """Read back :meth:`encode`.  Raises :class:`ValidationError` for anything else.

        The whole value is built in memory before it is checked (roughly 25
        bytes per input byte in the worst case): pass a ``max_bytes`` that
        fits what you expect when the file comes from somewhere untrusted.
        """
        try:
            obj = canonical_loads(data, max_bytes)
        except MediVoteError as exc:
            raise ValidationError(f"election transcript is not canonical JSON: {exc}") from exc
        return cls.from_obj(obj)
