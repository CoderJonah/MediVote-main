"""The public transcript of one election, as a plain data object.

An :class:`ElectionTranscript` holds everything the public record says about
one election, in the order the record accepted it:

    election            the definition (:class:`~medivote.protocol.election.ElectionConfig`)
    dkg_commitments     every key-ceremony commitment
    dkg_shares          every sealed-shares message
    dkg_complaints      every complaint (an honest, finished ceremony has none)
    roll                the voter roll, in the order the entries were added
    ballots             the ballots, in the order they were accepted
    decryption_batches  the trustees' decryption batches, in the order accepted
    result              the announced result (:class:`AnnouncedResult`) or ``None``

It carries no secrets and no chain data (no blocks, heights or signatures of
validators): whoever exports it from a chain is not trusted, and
:func:`medivote.audit.audit_election` recomputes everything from the
content alone.

Wire format (``to_obj``, version 1)
-----------------------------------
::

    {"ballots": [ballot, ...],            RankedBallot or PairwiseBallot, by the election's mode
     "decryption_batches": [batch, ...],  DecryptionBatch.to_obj()
     "dkg_commitments": [...],            DkgCommitment.to_obj()
     "dkg_complaints": [...],             DkgComplaint.to_obj()
     "dkg_shares": [...],                 DkgShares.to_obj()
     "election": {...},                   ElectionConfig.to_obj()
     "result": null | {"ballots": int, "pairwise": [[int, ...], ...], "rule": str,
                       "spoiled": int, "tie_seed": hex, "winner": int | null},
     "roll": [entry, ...],                RollEntry.to_obj()
     "version": 1}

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
from ..crypto.threshold import DkgCommitment
from ..errors import MediVoteError, ValidationError
from ..protocol.ballot import RankedBallot
from ..protocol.decryption import DecryptionBatch
from ..protocol.dkg import DkgComplaint, DkgShares
from ..protocol.election import MODE_ENCRYPTED_RANKING, ElectionConfig
from ..protocol.pairwise import PairwiseBallot
from ..protocol.roll import RollEntry
from ..tally import MAX_BALLOTS, MAX_CANDIDATES

TRANSCRIPT_VERSION = 1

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

_TRANSCRIPT_KEYS = frozenset(
    {
        "ballots",
        "decryption_batches",
        "dkg_commitments",
        "dkg_complaints",
        "dkg_shares",
        "election",
        "result",
        "roll",
        "version",
    }
)
_RESULT_KEYS = frozenset({"ballots", "pairwise", "rule", "spoiled", "tie_seed", "winner"})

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
    * ``tie_seed`` - the seed every exact tie was broken with.

    Constructing one validates nothing.
    """

    rule: str
    winner: int | None
    ballots: int
    spoiled: int
    pairwise: tuple[tuple[int, ...], ...]
    tie_seed: bytes

    def _well_formed(self) -> bool:
        if not isinstance(self.rule, str) or not 1 <= len(self.rule) <= MAX_RULE_CHARS:
            return False
        if self.winner is not None and not _is_int(self.winner, 0, MAX_CANDIDATES - 1):
            return False
        if not _is_int(self.ballots, 0, MAX_BALLOTS) or not _is_int(self.spoiled, 0, MAX_BALLOTS):
            return False
        if not isinstance(self.tie_seed, bytes) or len(self.tie_seed) > MAX_TIE_SEED_BYTES:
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
            "tie_seed": to_hex(self.tie_seed),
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
        return {
            "ballots": ballots,
            "decryption_batches": _encode_list(
                self.decryption_batches, "decryption_batches", DecryptionBatch
            ),
            "dkg_commitments": _encode_list(self.dkg_commitments, "dkg_commitments", DkgCommitment),
            "dkg_complaints": _encode_list(self.dkg_complaints, "dkg_complaints", DkgComplaint),
            "dkg_shares": _encode_list(self.dkg_shares, "dkg_shares", DkgShares),
            "election": election_obj,
            "result": None if self.result is None else self.result.to_obj(),
            "roll": _encode_list(self.roll, "roll", RollEntry),
            "version": TRANSCRIPT_VERSION,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "ElectionTranscript":
        """Strict decoding; raises :class:`ValidationError`.  Verifies nothing.

        Demands the exact key set, version 1, a valid election definition,
        and every item decodable by its own strict ``from_obj`` (ballots
        against this election, so a ballot of another election or with a
        ciphertext of the wrong size is refused here).
        """
        if not isinstance(obj, dict) or set(obj) != _TRANSCRIPT_KEYS:
            raise ValidationError("malformed election transcript")
        version = obj["version"]
        if isinstance(version, bool) or not isinstance(version, int) or version != TRANSCRIPT_VERSION:
            raise ValidationError("unsupported election transcript version")
        election = ElectionConfig.from_obj(obj["election"])
        if election.ballot_mode == MODE_ENCRYPTED_RANKING:

            def decode_ballot(item: Any) -> Ballot:
                return RankedBallot.from_obj(item, election)

        else:

            def decode_ballot(item: Any) -> Ballot:
                return PairwiseBallot.from_obj(item, election)

        result_obj = obj["result"]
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
