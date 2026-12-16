"""An independent recomputation of one election from its public transcript.

The chain computes each election's result itself.  :func:`audit_election` is
the second opinion: it takes an :class:`~medivote.audit.transcript.ElectionTranscript`
and recomputes everything with the protocol and tally layers alone.  It
imports nothing from ``medivote.chain`` and shares no code with the
handlers, so a mistake there is not repeated here.

What is checked, in order (the names are the ``name`` of each
:class:`AuditCheck`):

``definition.valid``       the definition validates; its hash is the election id
``definition.binding``     every ballot names that id (every proof below is
                           verified in a context derived from it)
``ceremony.commitments``   exactly one valid commitment per trustee
``ceremony.shares``        exactly one valid sealed-shares message per trustee
``ceremony.complaints``    the transcript holds no complaint
``ceremony.keys``          the election key and the trustees' verification keys
                           recomputed from the commitments
``roll.entries``           every entry's proof of possession
``roll.distinct``          no key twice, no x-coordinate twice (a key and its negation)
``roll.rings``             the rings recomputed from the whole roll
``ballots.valid``          every ballot verifies against the ring it names and
                           the election key
``ballots.unique``         no key image twice
``ballots.totals``         (``pairwise`` mode) the homomorphic totals recomputed
``decryption.bases``       the list of bases recomputed (see below)
``decryption.batches``     every batch verifies against its trustee's
                           verification key at the positions it names
``decryption.threshold``   every position has shares from ``threshold`` trustees
``decryption.combine``     the shares combined
``result.open``            the ballots opened, or the totals decoded
``result.tally``           the election's rule run on them
``result.rule``, ``result.tie_seed``, ``result.counts``, ``result.pairwise``,
``result.winner``          the announced result compared field by field
``result.announced``       listed only when there is nothing to compare: skipped
                           when no result is announced, failed when what the
                           transcript carries as its result is not a result

A check that could not be made because an earlier one failed is listed with
``passed=False, skipped=True`` and a detail saying what it was waiting for,
so the checks that failed on their own evidence
(:meth:`AuditReport.failures`) point at the cause.

Verdicts: ``"verified"`` when every check passed, ``"failed"`` when any
check failed, ``"incomplete"`` when nothing failed but something could not be
compared (no result announced yet).  Only ``"verified"`` means the announced
result follows from the transcript.

The decryption bases, and what an integrator must align
-------------------------------------------------------
Position 0 is the tie-break base ``H = hash_to_point(tie_base_tag,
election_id, digest of the accepted ballots)``; positions ``1..`` are one
base per ballot (``encrypted_ranking``: the ballot box's ephemeral point, in
ballot order) or one per pairwise total (``pairwise``: the ``a`` component of
each total, in ``pairs(n)`` order; none when there are no ballots).  The
tie-break seed is a hash of the election id and ``x * H``, the combined
shares at position 0 (docs/TALLY_RULES.md, section 6).

The tag, the digest and the seed derivation are fixed by the on-chain
handlers, which were being written at the same time as this module.  They
are therefore parameters (:class:`AuditParams`) with documented defaults; if
the chain's choices differ, an honest transcript fails ``decryption.batches``
(wrong base) or ``result.tie_seed`` (wrong seed derivation) until the
parameters are aligned.

Never raises
------------
:func:`audit_election` returns a report for any argument at all.  Every
verification function it calls returns ``False`` on hostile input; should
anything raise unexpectedly anyway, the phase it happened in is reported as
a failed check (never as a pass) and the audit carries on.

Known limits
------------
* The audit sees one election's transcript, not the chain.  It cannot tell
  whether the transcript is the one the chain holds (a ballot the chain
  accepted may have been left out *together with* the shares and result that
  depend on it, by someone who holds a threshold of trustee shares).  Compare
  the transcript with the chain, or let voters look for their ballots with
  :func:`find_ballot`.
* The voting window and who sent each message are not in the transcript and
  are not checked.
* Any complaint in the transcript fails the ceremony, whatever its verdict:
  the chain accepts only complaints that can be judged, and both verdicts end
  the ceremony.
* In ``pairwise`` mode a total whose ``a`` component is the identity cannot
  be a decryption base and fails ``decryption.bases``.  That needs every
  voter's randomness to cancel, which honest voters never produce.
* A roll with fewer than two keys has no rings and fails ``roll.rings``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from ..codec import canonical_bytes, tagged_hash
from ..crypto import dlog
from ..crypto.elgamal import Ciphertext
from ..crypto.group import Point, hash_to_point
from ..crypto.threshold import DkgCommitment
from ..errors import MediVoteError
from ..protocol.ballot import RankedBallot, open_ranked_ballot, verify_ranked_ballot
from ..protocol.decryption import DecryptionBatch, combine, verify_batch
from ..protocol.dkg import (
    DkgComplaint,
    DkgShares,
    ceremony_result,
    judge_complaint,
    verify_commitment_msg,
    verify_shares_msg,
)
from ..protocol.election import MODE_ENCRYPTED_RANKING, MODE_PAIRWISE, ElectionConfig
from ..protocol.pairwise import (
    PairwiseBallot,
    add_ballots,
    matrix_from_totals,
    pairs,
    verify_pairwise_ballot,
)
from ..protocol.roll import RollEntry, assign_rings, is_ring_index, verify_possession
from ..tally import RULES, TallyResult, rule_needs_rankings, tally
from .transcript import MAX_TIE_SEED_BYTES, AnnouncedResult, Ballot, ElectionTranscript

VERDICT_VERIFIED = "verified"
VERDICT_FAILED = "failed"
VERDICT_INCOMPLETE = "incomplete"

#: ``hash_to_point`` tag of the tie-break base (position 0 of the bases).
DEFAULT_TIE_BASE_TAG = "election/tie-base"
#: ``tagged_hash`` tag of the digest of the accepted ballots.
DEFAULT_BALLOTS_DIGEST_TAG = "medivote/election/ballots"
#: ``tagged_hash`` tag of the tie-break seed.
DEFAULT_TIE_SEED_TAG = "medivote/election/tie-seed"

_MAX_LISTED = 5  # how many offending positions a detail names


def ballots_digest(
    election_id: bytes, ballots: Sequence[Ballot], tag: str = DEFAULT_BALLOTS_DIGEST_TAG
) -> bytes:
    """The default digest of the accepted ballots, in the order they were accepted.

    ``tagged_hash(tag, election_id, e_0, e_1, ...)`` where ``e_k`` is the
    canonical JSON of ballot ``k``'s ``to_obj()``.  It depends on every byte
    of every ballot and on their order, so dropping, adding, changing or
    reordering a ballot moves the tie-break base.
    """
    return tagged_hash(tag, election_id, *(canonical_bytes(ballot.to_obj()) for ballot in ballots))


def tie_break_base(election_id: bytes, digest: bytes, tag: str = DEFAULT_TIE_BASE_TAG) -> Point:
    """The tie-break base ``hash_to_point(tag, election_id, digest)``: position 0."""
    return hash_to_point(tag, election_id, digest)


def tie_seed_from_point(
    election_id: bytes, point: Point, tag: str = DEFAULT_TIE_SEED_TAG
) -> bytes:
    """The default tie-break seed: ``tagged_hash(tag, election_id, encoding of x * H)``."""
    return tagged_hash(tag, election_id, point.to_bytes())


@dataclass(frozen=True)
class AuditParams:
    """The choices the on-chain handlers fix and an integrator must align.

    * ``tie_base_tag`` - the ``hash_to_point`` tag of the tie-break base
      (default :data:`DEFAULT_TIE_BASE_TAG`; ``hash_to_point`` itself prefixes
      ``medivote/h2c/``);
    * ``ballots_digest_tag`` - the tag of the default ballots digest
      (:func:`ballots_digest`);
    * ``tie_seed_tag`` - the tag of the default seed derivation
      (:func:`tie_seed_from_point`);
    * ``ballots_digest`` - if given, replaces the default digest altogether:
      called as ``ballots_digest(election_id, ballots)`` with the verified
      ballots in transcript order, must return ``bytes``;
    * ``tie_seed`` - if given, replaces the default seed derivation: called
      as ``tie_seed(election_id, combined_point)``, must return 1 to 64
      ``bytes``.

    A function that raises or returns something else makes the audit report a
    failed check; it does not make it raise.
    """

    tie_base_tag: str = DEFAULT_TIE_BASE_TAG
    ballots_digest_tag: str = DEFAULT_BALLOTS_DIGEST_TAG
    tie_seed_tag: str = DEFAULT_TIE_SEED_TAG
    ballots_digest: Callable[[bytes, Sequence[Ballot]], bytes] | None = None
    tie_seed: Callable[[bytes, Point], bytes] | None = None


@dataclass(frozen=True)
class AuditCheck:
    """One check: ``(name, passed, detail)``, and whether it was skipped.

    ``skipped`` is True for a check that could not be made (then ``passed``
    is False and ``detail`` says what it was waiting for).
    """

    name: str
    passed: bool
    detail: str
    skipped: bool = False

    def as_tuple(self) -> tuple[str, bool, str]:
        return (self.name, self.passed, self.detail)


@dataclass(frozen=True)
class AuditReport:
    """The outcome of :func:`audit_election`.

    * ``checks`` - every check, in the order it was made;
    * ``verdict`` - :data:`VERDICT_VERIFIED`, :data:`VERDICT_FAILED` or
      :data:`VERDICT_INCOMPLETE`;
    * ``election_id``, ``election_key`` - as recomputed, or ``None``;
    * ``recomputed`` - the result the audit computed itself, or ``None`` if
      it could not get that far;
    * ``rule_winners`` - ``(rule, winner)`` for every rule that can be run on
      this election's ballots; ``differing_rules`` - those whose winner is
      not the winner under the election's own rule.  Information only.
    """

    checks: tuple[AuditCheck, ...]
    verdict: str
    election_id: bytes | None = None
    election_key: Point | None = None
    recomputed: AnnouncedResult | None = None
    rule_winners: tuple[tuple[str, int | None], ...] = ()
    differing_rules: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """True only when the announced result was recomputed and matched."""
        return self.verdict == VERDICT_VERIFIED

    def failures(self) -> tuple[AuditCheck, ...]:
        """The checks that failed on their own evidence (skipped ones left out)."""
        return tuple(check for check in self.checks if not check.passed and not check.skipped)

    def failed_names(self) -> tuple[str, ...]:
        return tuple(check.name for check in self.failures())

    def check(self, name: str) -> AuditCheck | None:
        """The check called ``name``, or ``None`` if the audit did not list it."""
        for item in self.checks:
            if item.name == name:
                return item
        return None

    def to_obj(self) -> dict[str, Any]:
        """A canonical-JSON-safe summary of the report."""
        return {
            "checks": [
                {
                    "detail": check.detail,
                    "name": check.name,
                    "passed": check.passed,
                    "skipped": check.skipped,
                }
                for check in self.checks
            ],
            "differing_rules": list(self.differing_rules),
            "election_id": None if self.election_id is None else self.election_id.hex(),
            "election_key": None if self.election_key is None else self.election_key.to_hex(),
            "recomputed": None if self.recomputed is None else self.recomputed.to_obj(),
            "rule_winners": [[rule, winner] for rule, winner in self.rule_winners],
            "verdict": self.verdict,
        }

    def summary(self) -> str:
        """The report as text, one line per check."""
        lines = [f"verdict: {self.verdict}"]
        for check in self.checks:
            mark = "ok  " if check.passed else ("skip" if check.skipped else "FAIL")
            lines.append(f"{mark} {check.name}: {check.detail}")
        if self.differing_rules:
            lines.append("other rules with a different winner: " + ", ".join(self.differing_rules))
        return "\n".join(lines)


# -- bookkeeping -------------------------------------------------------------------


@dataclass
class _State:
    """What the audit has established so far (``None``: not established)."""

    checks: list[AuditCheck] = field(default_factory=list)
    config: ElectionConfig | None = None
    election_id: bytes | None = None
    election_key: Point | None = None
    verification_keys: tuple[Point, ...] | None = None
    rings: tuple[tuple[Point, ...], ...] | None = None
    ballots: tuple[Ballot, ...] | None = None  # set only when valid and unique
    totals: tuple[Ciphertext, ...] | None = None
    bases: list[Point] | None = None
    combined: list[Point] | None = None
    recomputed: AnnouncedResult | None = None
    rule_winners: list[tuple[str, int | None]] = field(default_factory=list)
    differing_rules: list[str] = field(default_factory=list)

    def ok(self, name: str, detail: str) -> None:
        self.checks.append(AuditCheck(name, True, detail))

    def fail(self, name: str, detail: str) -> None:
        self.checks.append(AuditCheck(name, False, detail))

    def skip(self, name: str, detail: str) -> None:
        self.checks.append(AuditCheck(name, False, "not checked: " + detail, skipped=True))

    def settle(self, name: str, problems: list[str], good: str) -> bool:
        """Record ``name`` as passed if there are no problems, else failed with them."""
        if problems:
            shown = "; ".join(problems[:_MAX_LISTED])
            more = len(problems) - _MAX_LISTED
            self.fail(name, shown + (f"; and {more} more" if more > 0 else ""))
            return False
        self.ok(name, good)
        return True


def _seq(value: object) -> tuple[Any, ...] | None:
    """A transcript field as a tuple, or ``None`` if it is not a plain sequence."""
    if isinstance(value, (tuple, list)):
        return tuple(value)
    return None


def _is_trustee_index(value: object, n: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= n


def _usable(value: object) -> bool:
    return isinstance(value, Point) and not value.is_infinity


def _key_image(ballot: object) -> Point | None:
    """The ballot's key image if it has a usable one; never raises."""
    signature = getattr(ballot, "signature", None)
    image = getattr(signature, "key_image", None)
    return image if isinstance(image, Point) and not image.is_infinity else None


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# -- 1. the definition ---------------------------------------------------------------


def _check_definition(transcript: ElectionTranscript, st: _State) -> None:
    config = transcript.election
    if not isinstance(config, ElectionConfig):
        st.fail("definition.valid", "the transcript has no election definition")
        return
    try:
        election_id = config.election_id  # validates every rule of the definition
    except MediVoteError as exc:
        st.fail("definition.valid", f"the definition is invalid: {exc}")
        return
    st.config, st.election_id = config, election_id
    st.ok(
        "definition.valid",
        f"election {election_id.hex()}: {config.n_candidates} candidates, mode "
        f"{config.ballot_mode}, rule {config.tally_rule}, threshold {config.threshold} of "
        f"{len(config.trustees)} trustees",
    )
    ballots = _seq(transcript.ballots)
    if ballots is None:
        st.fail("definition.binding", "the transcript's ballots are not a sequence")
        return
    problems = [
        f"ballot {position} names another election"
        for position, ballot in enumerate(ballots)
        if getattr(ballot, "election_id", None) != election_id
    ]
    st.settle(
        "definition.binding",
        problems,
        f"all {len(ballots)} ballots name this election; every proof is checked in its context",
    )


# -- 2. the key ceremony -------------------------------------------------------------


def _check_ceremony(transcript: ElectionTranscript, st: _State) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    n, threshold = len(config.trustees), config.threshold
    transport_keys = [trustee.transport_key for trustee in config.trustees]

    commitments: dict[int, DkgCommitment] = {}
    problems: list[str] = []
    raw = _seq(transcript.dkg_commitments)
    if raw is None:
        problems.append("the commitments are not a sequence")
    for position, item in enumerate(raw or ()):
        if not isinstance(item, DkgCommitment) or not _is_trustee_index(item.index, n):
            problems.append(f"commitment {position} is not from one of the {n} trustees")
        elif item.index in commitments:
            problems.append(f"commitment {position}: a second commitment from trustee {item.index}")
        elif not verify_commitment_msg(election_id, threshold, n, item):
            problems.append(f"commitment {position} (trustee {item.index}) does not verify")
        else:
            commitments[item.index] = item
    problems += [
        f"no valid commitment from trustee {i}" for i in range(1, n + 1) if i not in commitments
    ]
    commitments_ok = st.settle(
        "ceremony.commitments", problems, f"one valid commitment from each of {n} trustees"
    )

    shares: dict[int, DkgShares] = {}
    problems = []
    raw = _seq(transcript.dkg_shares)
    if raw is None:
        problems.append("the shares messages are not a sequence")
    for position, item in enumerate(raw or ()):
        if not isinstance(item, DkgShares) or not _is_trustee_index(item.dealer, n):
            problems.append(f"shares message {position} is not from one of the {n} trustees")
        elif item.dealer in shares:
            problems.append(f"shares message {position}: a second message from trustee {item.dealer}")
        elif not verify_shares_msg(election_id, transport_keys, item):
            problems.append(f"shares message {position} (trustee {item.dealer}) does not verify")
        else:
            shares[item.dealer] = item
    problems += [
        f"no valid shares message from trustee {i}" for i in range(1, n + 1) if i not in shares
    ]
    st.settle("ceremony.shares", problems, f"one valid shares message from each of {n} trustees")

    problems = []
    raw = _seq(transcript.dkg_complaints)
    if raw is None:
        problems.append("the complaints are not a sequence")
    for position, item in enumerate(raw or ()):
        verdict: str | None = None
        if isinstance(item, DkgComplaint) and _is_trustee_index(item.dealer, n):
            verdict = judge_complaint(
                election_id,
                threshold,
                transport_keys,
                commitments.get(item.dealer),  # type: ignore[arg-type]
                shares.get(item.dealer),  # type: ignore[arg-type]
                item,
            )
        if verdict is None:
            problems.append(f"complaint {position} cannot be judged: not a complaint a chain accepts")
        else:
            problems.append(
                f"complaint {position} is decided against the {verdict}: the ceremony is void"
            )
    st.settle("ceremony.complaints", problems, "no complaints")

    if not commitments_ok:
        st.skip("ceremony.keys", "needs one valid commitment per trustee")
        return
    try:
        key, verification_keys = ceremony_result(
            threshold, n, list(commitments.values()), election_id=election_id
        )
    except MediVoteError as exc:
        st.fail("ceremony.keys", f"the commitments do not give a key: {exc}")
        return
    st.election_key, st.verification_keys = key, verification_keys
    st.ok("ceremony.keys", f"election key {key.to_hex()} and {n} verification keys recomputed")


# -- 3. the roll ---------------------------------------------------------------------


def _check_roll(transcript: ElectionTranscript, st: _State) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    entries = _seq(transcript.roll)
    if entries is None:
        st.fail("roll.entries", "the roll is not a sequence")
        st.skip("roll.distinct", "needs a roll")
        st.skip("roll.rings", "needs a roll")
        return

    problems: list[str] = []
    keys: list[Point] = []
    for position, entry in enumerate(entries):
        if not isinstance(entry, RollEntry) or not _usable(entry.public):
            problems.append(f"entry {position} is not a roll entry")
            continue
        keys.append(entry.public)
        if not verify_possession(entry.public, entry.proof, election_id):
            problems.append(f"entry {position}: the proof of possession does not verify")
    entries_usable = len(keys) == len(entries)
    st.settle("roll.entries", problems, f"all {len(entries)} proofs of possession verify")

    problems = []
    seen_keys: dict[Point, int] = {}
    seen_x: dict[int, int] = {}
    for position, key in enumerate(keys):
        if key in seen_keys:
            problems.append(f"entry {position} repeats the key of entry {seen_keys[key]}")
        elif key.x in seen_x:
            problems.append(
                f"entry {position} has the x-coordinate of entry {seen_x[key.x]} (its negation)"
            )
        seen_keys.setdefault(key, position)
        seen_x.setdefault(key.x, position)
    distinct = st.settle("roll.distinct", problems, f"{len(keys)} distinct keys and x-coordinates")

    if not entries_usable or len(seen_keys) != len(keys):
        st.skip("roll.rings", "needs a roll of distinct, usable keys")
        return
    try:
        rings = assign_rings(election_id, keys, config.ring_size)
    except MediVoteError as exc:
        st.fail("roll.rings", f"the roll cannot be split into rings: {exc}")
        return
    st.rings = rings
    sizes = sorted({len(ring) for ring in rings})
    st.ok(
        "roll.rings",
        f"{len(rings)} rings of {sizes[0]} to {sizes[-1]} keys recomputed from {len(keys)} keys"
        + ("" if distinct else " (the roll itself failed a check)"),
    )


# -- 4. the ballots ------------------------------------------------------------------


def _check_ballots(transcript: ElectionTranscript, st: _State) -> None:
    config = st.config
    assert config is not None
    ballots = _seq(transcript.ballots)
    pairwise_mode = config.ballot_mode == MODE_PAIRWISE
    if ballots is None:
        st.fail("ballots.valid", "the transcript's ballots are not a sequence")
        st.skip("ballots.unique", "needs ballots")
        if pairwise_mode:
            st.skip("ballots.totals", "needs ballots")
        return

    valid = False
    key, rings = st.election_key, st.rings
    if key is None or rings is None:
        st.skip("ballots.valid", "needs the election key and the rings")
    else:
        problems: list[str] = []
        for position, ballot in enumerate(ballots):
            named: Any = getattr(ballot, "ring_index", None)
            if not is_ring_index(named) or named >= len(rings):
                problems.append(f"ballot {position} names a ring the roll does not have")
                continue
            ring = rings[named]
            if pairwise_mode:
                verified = verify_pairwise_ballot(config, key, ring, ballot)
            else:
                verified = verify_ranked_ballot(config, key, ring, ballot)
            if not verified:
                problems.append(f"ballot {position} does not verify")
        valid = st.settle(
            "ballots.valid",
            problems,
            f"all {len(ballots)} ballots verify against their ring and the election key",
        )

    problems = []
    seen: dict[Point, int] = {}
    for position, ballot in enumerate(ballots):
        image = _key_image(ballot)
        if image is None:
            problems.append(f"ballot {position} has no usable key image")
        elif image in seen:
            problems.append(f"ballot {position} repeats the key image of ballot {seen[image]}")
        else:
            seen[image] = position
    unique = st.settle("ballots.unique", problems, f"{len(ballots)} distinct key images")

    accepted = valid and unique
    if pairwise_mode:
        if not accepted:
            st.skip("ballots.totals", "needs valid ballots with distinct key images")
            return
        try:
            st.totals = add_ballots(config, ballots)
        except MediVoteError as exc:
            st.fail("ballots.totals", f"the ballots cannot be added: {exc}")
            return
        st.ok("ballots.totals", f"{len(st.totals)} pairwise totals recomputed")
    if accepted:
        st.ballots = ballots


# -- 5. the decryption ---------------------------------------------------------------

_DECRYPTION_CHECKS = (
    "decryption.bases",
    "decryption.batches",
    "decryption.threshold",
    "decryption.combine",
)
_RESULT_CHECKS = ("result.open", "result.tally")


def _recompute_bases(st: _State, params: AuditParams) -> list[Point] | None:
    config, election_id, ballots = st.config, st.election_id, st.ballots
    assert config is not None and election_id is not None and ballots is not None
    try:
        if params.ballots_digest is not None:
            digest = params.ballots_digest(election_id, ballots)
        else:
            digest = ballots_digest(election_id, ballots, params.ballots_digest_tag)
    except Exception as exc:  # a caller-supplied function may raise anything
        st.fail("decryption.bases", f"the ballots digest failed: {type(exc).__name__}")
        return None
    if not isinstance(digest, bytes) or not isinstance(params.tie_base_tag, str):
        st.fail("decryption.bases", "the ballots digest must be bytes and the tie-base tag a string")
        return None
    bases = [tie_break_base(election_id, digest, params.tie_base_tag)]
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        bases += [ballot.box.ephemeral for ballot in ballots]  # type: ignore[union-attr]
    elif ballots:
        assert st.totals is not None
        bases += [total.a for total in st.totals]
    unusable = [position for position, base in enumerate(bases) if not _usable(base)]
    if unusable:
        st.fail(
            "decryption.bases",
            f"the base at position {unusable[0]} is the identity: nothing can be decrypted from it",
        )
        return None
    what = "ballot" if config.ballot_mode == MODE_ENCRYPTED_RANKING else "pairwise total"
    st.ok(
        "decryption.bases",
        f"{len(bases)} bases: the tie-break base {bases[0].to_hex()} (ballots digest "
        f"{digest.hex()}) and one per {what}",
    )
    return bases


def _check_decryption(transcript: ElectionTranscript, st: _State, params: AuditParams) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    verification_keys = st.verification_keys
    if st.ballots is None or verification_keys is None:
        for name in _DECRYPTION_CHECKS:
            st.skip(name, "needs accepted ballots and the trustees' verification keys")
        return
    batches = _seq(transcript.decryption_batches)
    if batches is not None and not batches and transcript.result is None:
        for name in _DECRYPTION_CHECKS:
            st.skip(name, "no decryption shares have been published")
        return

    bases = _recompute_bases(st, params)
    if bases is None:
        for name in _DECRYPTION_CHECKS[1:]:
            st.skip(name, "needs the bases")
        return
    st.bases = bases

    n, threshold = len(config.trustees), config.threshold
    # shares[position][trustee] is that trustee's proven point for the position.
    shares: list[dict[int, Point]] = [{} for _ in bases]
    problems: list[str] = []
    if batches is None:
        problems.append("the decryption batches are not a sequence")
    for number, batch in enumerate(batches or ()):
        if not isinstance(batch, DecryptionBatch) or not _is_trustee_index(batch.trustee, n):
            problems.append(f"batch {number} is not from one of the {n} trustees")
            continue
        first, points = batch.first_position, batch.points
        if (
            not _is_plain_int(first)
            or first < 0
            or not isinstance(points, tuple)
            or not points
            or first + len(points) > len(bases)
        ):
            problems.append(
                f"batch {number} (trustee {batch.trustee}) covers positions outside the "
                f"{len(bases)} bases"
            )
            continue
        key = verification_keys[batch.trustee - 1]
        if not verify_batch(election_id, key, bases[first : first + len(points)], batch):
            problems.append(
                f"batch {number} (trustee {batch.trustee}, positions {first}.."
                f"{first + len(points) - 1}) does not verify against the trustee's key"
            )
            continue
        for offset, point in enumerate(points):
            shares[first + offset][batch.trustee] = point
    batches_ok = st.settle(
        "decryption.batches",
        problems,
        f"all {len(batches or ())} batches verify against their trustee's verification key",
    )

    if not batches_ok:
        # The transcript claims these batches were accepted; with one of them
        # invalid, a shortfall of shares would only repeat the same finding.
        st.skip("decryption.threshold", "a batch in the transcript does not verify")
        st.skip("decryption.combine", "a batch in the transcript does not verify")
        return
    short = [position for position, have in enumerate(shares) if len(have) < threshold]
    if short:
        st.fail(
            "decryption.threshold",
            f"{len(short)} of {len(bases)} positions have shares from fewer than {threshold} "
            f"trustees (first: position {short[0]} with {len(shares[short[0]])})",
        )
        st.skip("decryption.combine", "needs the threshold at every position")
        return
    st.ok(
        "decryption.threshold",
        f"every one of {len(bases)} positions has proven shares from at least {threshold} trustees",
    )

    # Positions covered by the same trustees are combined together.
    groups: dict[tuple[int, ...], list[int]] = {}
    for position, have in enumerate(shares):
        groups.setdefault(tuple(sorted(have)[:threshold]), []).append(position)
    combined: list[Point | None] = [None] * len(bases)
    try:
        for trustees, positions in groups.items():
            products = combine(
                threshold, {i: [shares[p][i] for p in positions] for i in trustees}
            )
            for position, product in zip(positions, products):
                combined[position] = product
    except MediVoteError as exc:
        st.fail("decryption.combine", f"the shares do not combine: {exc}")
        return
    st.combined = [point for point in combined if point is not None]
    st.ok("decryption.combine", f"{len(st.combined)} points combined from {threshold} trustees each")


# -- 6. the result -------------------------------------------------------------------


def _open(st: _State) -> tuple[list[tuple[int, ...]] | None, list[list[int]] | None, int] | None:
    """``(rankings, matrix, spoiled)`` for the tally (one of the first two is ``None``)."""
    config, key, ballots, combined = st.config, st.election_key, st.ballots, st.combined
    assert config is not None and key is not None and ballots is not None and combined is not None
    n = config.n_candidates
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        rankings: list[tuple[int, ...]] = []
        spoiled = 0
        try:
            for ballot, shared in zip(ballots, combined[1:]):
                ranking = open_ranked_ballot(config, key, ballot, shared)  # type: ignore[arg-type]
                if ranking is None:
                    spoiled += 1
                else:
                    rankings.append(ranking)
        except MediVoteError as exc:
            st.fail("result.open", f"a ballot cannot be opened: {exc}")
            return None
        st.ok(
            "result.open",
            f"{len(ballots)} ballots opened: {len(rankings)} rankings, {spoiled} spoiled",
        )
        return rankings, None, spoiled
    totals: list[int] = []
    if ballots:
        assert st.totals is not None
        for (i, j), total, shared in zip(pairs(n), st.totals, combined[1:]):
            try:
                totals.append(dlog.solve(total.b - shared, len(ballots)))
            except MediVoteError:
                st.fail(
                    "result.open",
                    f"the total for candidates {i} and {j} is not a count between 0 and "
                    f"{len(ballots)}",
                )
                return None
    else:
        totals = [0] * len(pairs(n))
    try:
        matrix = matrix_from_totals(n, totals, len(ballots))
    except MediVoteError as exc:
        st.fail("result.open", f"the decrypted totals are not a pairwise matrix: {exc}")
        return None
    st.ok("result.open", f"{len(totals)} totals decoded from {len(ballots)} ballots")
    return None, matrix, 0


def _same_matrix(announced: object, recomputed: tuple[tuple[int, ...], ...]) -> bool:
    if not isinstance(announced, (tuple, list)) or len(announced) != len(recomputed):
        return False
    for row, expected in zip(announced, recomputed):
        if not isinstance(row, (tuple, list)) or len(row) != len(expected):
            return False
        if not all(_is_plain_int(cell) and cell == want for cell, want in zip(row, expected)):
            return False
    return True


def _check_result(transcript: ElectionTranscript, st: _State, params: AuditParams) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    announced = transcript.result
    if st.combined is None or st.ballots is None:
        for name in _RESULT_CHECKS:
            st.skip(name, "needs the combined decryption shares")
        if announced is None:
            st.skip("result.announced", "no result is announced")
        else:
            st.skip("result.winner", "the result could not be recomputed")
        return

    opened = _open(st)
    if opened is None:
        st.skip("result.tally", "needs the opened ballots")
        st.skip("result.winner", "the result could not be recomputed")
        return
    rankings, matrix, spoiled = opened

    try:
        if params.tie_seed is not None:
            seed = params.tie_seed(election_id, st.combined[0])
        else:
            seed = tie_seed_from_point(election_id, st.combined[0], params.tie_seed_tag)
    except Exception as exc:  # a caller-supplied function may raise anything
        st.fail("result.tally", f"the tie-break seed derivation failed: {type(exc).__name__}")
        st.skip("result.winner", "the result could not be recomputed")
        return
    if not isinstance(seed, bytes) or not 1 <= len(seed) <= MAX_TIE_SEED_BYTES:
        st.fail("result.tally", f"the tie-break seed must be 1 to {MAX_TIE_SEED_BYTES} bytes")
        st.skip("result.winner", "the result could not be recomputed")
        return

    def run(rule: str) -> TallyResult:
        if rankings is not None:
            return tally(rule, config.n_candidates, rankings=rankings, tie_seed=seed)
        return tally(rule, config.n_candidates, pairwise=matrix, tie_seed=seed)

    try:
        outcome = run(config.tally_rule)
    except MediVoteError as exc:
        st.fail("result.tally", f"the tally cannot be computed: {exc}")
        st.skip("result.winner", "the result could not be recomputed")
        return
    recomputed = AnnouncedResult(
        rule=config.tally_rule,
        winner=outcome.winner,
        ballots=len(st.ballots),
        spoiled=spoiled,
        pairwise=outcome.pairwise,
        tie_seed=seed,
    )
    st.recomputed = recomputed
    winner = "nobody" if outcome.winner is None else f"candidate {outcome.winner}"
    st.ok(
        "result.tally",
        f"rule {config.tally_rule}: the winner is {winner}"
        + (" (a tie was broken by the seed)" if outcome.tie_broken else ""),
    )

    # The other rules that can be run on the same data: information only.
    for rule in RULES:
        if rankings is None and rule_needs_rankings(rule):
            continue
        try:
            other = outcome if rule == config.tally_rule else run(rule)
        except MediVoteError:
            continue
        st.rule_winners.append((rule, other.winner))
        if other.winner != outcome.winner:
            st.differing_rules.append(rule)

    if announced is None:
        st.skip("result.announced", "no result is announced: there is nothing to compare")
        return
    if not isinstance(announced, AnnouncedResult):
        st.fail("result.announced", "what the transcript carries as its result is not a result")
        return

    def compare(name: str, same: bool, what: str, got: object, want: object) -> None:
        if same:
            st.ok(name, f"{what} announced is the one recomputed")
        else:
            st.fail(name, f"{what}: announced {got!r:.200}, recomputed {want!r:.200}")

    compare(
        "result.rule",
        isinstance(announced.rule, str) and announced.rule == recomputed.rule,
        "the rule",
        announced.rule,
        recomputed.rule,
    )
    announced_seed = announced.tie_seed
    compare(
        "result.tie_seed",
        isinstance(announced_seed, bytes) and announced_seed == seed,
        "the tie-break seed",
        announced_seed.hex() if isinstance(announced_seed, bytes) else announced_seed,
        seed.hex(),
    )
    compare(
        "result.counts",
        _is_plain_int(announced.ballots)
        and _is_plain_int(announced.spoiled)
        and (announced.ballots, announced.spoiled) == (recomputed.ballots, recomputed.spoiled),
        "the ballot and spoiled counts",
        (announced.ballots, announced.spoiled),
        (recomputed.ballots, recomputed.spoiled),
    )
    compare(
        "result.pairwise",
        _same_matrix(announced.pairwise, recomputed.pairwise),
        "the pairwise matrix",
        announced.pairwise,
        recomputed.pairwise,
    )
    same_winner = (
        announced.winner is None
        if recomputed.winner is None
        else _is_plain_int(announced.winner) and announced.winner == recomputed.winner
    )
    compare("result.winner", same_winner, "the winner", announced.winner, recomputed.winner)


# -- the entry points ----------------------------------------------------------------


def _guarded(st: _State, phase: str, step: Callable[[], None]) -> None:
    """Run one phase; anything it raises becomes a failed check, never a pass."""
    try:
        step()
    except Exception as exc:  # the audit must not raise on any transcript
        st.fail(
            f"{phase}.error",
            f"the {phase} checks stopped on an unexpected {type(exc).__name__}: not verified",
        )


def audit_election(
    transcript: ElectionTranscript, params: AuditParams | None = None
) -> AuditReport:
    """Recompute one election from its transcript and say whether the result follows.

    Returns an :class:`AuditReport`; never raises, whatever ``transcript``
    is.  ``params`` are the choices that must match the chain's handlers
    (:class:`AuditParams`); the defaults are documented there.

    Cost: dominated by verifying the ballots (one ring signature each, plus
    the box proof or, in ``pairwise`` mode, one 0/1 proof per pair and
    triple of candidates) and the decryption batches.
    """
    st = _State()
    if not isinstance(params, AuditParams):
        params = AuditParams()
    if not isinstance(transcript, ElectionTranscript):
        st.fail("definition.valid", "not an election transcript")
        return _report(st)
    _guarded(st, "definition", lambda: _check_definition(transcript, st))
    if st.config is None or st.election_id is None:
        for name in (
            "ceremony.commitments",
            "roll.entries",
            "ballots.valid",
            *_DECRYPTION_CHECKS,
            *_RESULT_CHECKS,
        ):
            st.skip(name, "needs a valid election definition")
        return _report(st)
    _guarded(st, "ceremony", lambda: _check_ceremony(transcript, st))
    _guarded(st, "roll", lambda: _check_roll(transcript, st))
    _guarded(st, "ballots", lambda: _check_ballots(transcript, st))
    _guarded(st, "decryption", lambda: _check_decryption(transcript, st, params))
    _guarded(st, "result", lambda: _check_result(transcript, st, params))
    return _report(st)


def _report(st: _State) -> AuditReport:
    checks = tuple(st.checks)
    if any(not check.passed and not check.skipped for check in checks):
        verdict = VERDICT_FAILED
    elif any(check.skipped for check in checks) or st.recomputed is None:
        verdict = VERDICT_INCOMPLETE
    else:
        verdict = VERDICT_VERIFIED
    return AuditReport(
        checks=checks,
        verdict=verdict,
        election_id=st.election_id,
        election_key=st.election_key,
        recomputed=st.recomputed,
        rule_winners=tuple(st.rule_winners),
        differing_rules=tuple(st.differing_rules),
    )


def find_ballot(transcript: ElectionTranscript, key_image: Point) -> int | None:
    """Position of the ballot with this key image in ``transcript.ballots``, or ``None``.

    A voter computes their key image with
    ``VoterKey.key_image(election_id)`` and looks their ballot up in the
    transcript that was audited: a position together with a ``"verified"``
    audit of the *same* transcript says the ballot was counted.  If two
    ballots carry the key image (the audit then fails ``ballots.unique``) the
    first position is returned.  Never raises; anything that is not a
    transcript or not a usable key image gives ``None``.
    """
    if not isinstance(transcript, ElectionTranscript) or not _usable(key_image):
        return None
    ballots = _seq(transcript.ballots)
    for position, ballot in enumerate(ballots or ()):
        try:
            if _key_image(ballot) == key_image:
                return position
        except Exception:  # a hostile object in place of a ballot
            continue
    return None
