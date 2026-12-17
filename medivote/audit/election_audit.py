"""An independent recomputation of one election from its public transcript.

The chain computes each election's result itself.  :func:`audit_election` is
the second opinion: it takes an :class:`~medivote.audit.transcript.ElectionTranscript`
and recomputes everything with the protocol and tally layers alone.  It
imports nothing from ``medivote.chain`` and shares no code with the
handlers, so a mistake there is not repeated here.

What is checked, in order (the names are the ``name`` of each
:class:`AuditCheck`):

``record.version``         (records without a ring seed only) refused, or audited
                           under the old rules when ``AuditParams.accept_unseeded``
                           is set; see the limits below
``definition.valid``       the definition validates; its hash is the election id
``definition.binding``     every ballot names that id (every proof below is
                           verified in a context derived from it)
``ceremony.commitments``   exactly one valid commitment per trustee
``ceremony.shares``        exactly one valid sealed-shares message per trustee
``ceremony.complaints``    the transcript holds no complaint
``ceremony.keys``          the election key and the trustees' verification keys
                           recomputed from the commitments, and equal to the
                           keys the record holds (if the transcript gives them)
``roll.entries``           every entry's proof of possession
``roll.distinct``          no key twice, no x-coordinate twice (a key and its negation)
``roll.digest``            the digest the roll was sealed with is the digest of
                           exactly these keys
``roll.rings``             the rings recomputed from the whole roll
``ballots.valid``          every ballot names one of those rings and verifies
                           against it and the election key (signature and proofs)
``ballots.unique``         no key image twice
``ballots.digest``         the running digest of the ballots, recomputed in the
                           transcript's order, is the one the record closed with
``ballots.totals``         (``pairwise`` mode) the homomorphic totals recomputed
``decryption.bases``       the list of bases recomputed (see below)
``decryption.batches``     every batch verifies against its trustee's
                           verification key at the positions it names, and no
                           trustee covers a position twice
``decryption.threshold``   every position has valid shares from ``threshold`` trustees
``decryption.combine``     the shares combined
``result.open``            the ballots opened, or the totals decoded
``result.tally``           the election's rule run on them with the derived seed
``result.rule``, ``result.tie_seed``, ``result.counts``, ``result.pairwise``,
``result.winner``          the announced result compared field by field
``result.announced``       listed only when there is nothing to compare: skipped
                           when no result is announced, failed when what the
                           transcript carries as its result is not a result

A check that could not be made because an earlier one failed, or because the
transcript does not carry what it needs, is listed with ``passed=False,
skipped=True`` and a detail saying what it was waiting for, so the checks
that failed on their own evidence (:meth:`AuditReport.failures`) point at the
cause.

Verdicts: ``"verified"`` when every check passed, ``"failed"`` when any
check failed, ``"incomplete"`` when nothing failed but something could not be
compared (no result announced yet, no recorded digest).  Only ``"verified"``
means the announced result follows from the transcript.

What must match the chain, and where it is written down
-------------------------------------------------------
The audit recomputes every derived value itself and must arrive at the same
bytes as the on-chain handlers, which it does not import:

* the running ballot digest (:func:`ballots_digest`): ``d_0 =
  tagged_hash(DEFAULT_BALLOTS_DIGEST_TAG, election_id)``, then for each
  accepted ballot, in order, ``d = tagged_hash(tag, d, canonical bytes of the
  ballot's to_obj())``;
* the tie-break base (:func:`tie_break_base`): ``hash_to_point(
  DEFAULT_TIE_BASE_TAG, election_id, d)``, position 0 of the bases;
* the other bases: ``encrypted_ranking`` - the box's ephemeral point of
  ballot ``k`` at position ``k + 1``; ``pairwise`` - the ``a`` component of
  each homomorphic total (the component-wise sum of the ballots'
  ciphertexts), in ``pairs(n)`` order, at positions ``1..``;
* batches: at most ``MAX_BATCH`` consecutive positions each, inside the
  bases, a trustee never covering a position twice; a position is decided by
  the first ``threshold`` trustees to cover it, in the order of the record;
* the tie seed (:func:`tie_seed_from_point`): ``tagged_hash(
  DEFAULT_TIE_SEED_TAG, election_id, encoding of the combined point at
  position 0)``;
* a spoiled ballot: an ``encrypted_ranking`` ballot whose opened plaintext
  is not a ranking the election accepts (``open_ranked_ballot`` gives
  ``None``); it is counted in ``ballots`` and ``spoiled`` and not tallied.
  A ``pairwise`` ballot that verifies cannot be spoiled;
* an election without ballots: nothing is decrypted (no bases, no batches)
  and the result is no winner, a zero matrix and no seed.

The three tags are module constants and fields of :class:`AuditParams`; an
integrator whose chain differs changes them in one place.  If they are wrong,
an honest transcript fails ``ballots.digest`` (digest), ``decryption.batches``
(base) or ``result.tie_seed`` (seed).

Bounded work
------------
The audit sizes nothing by a number the transcript states.  Every count it
uses is one it made itself (the ballots it verified, the bases it computed);
an announced count, a batch's positions, a ring index or a matrix is only
ever compared.  Its time is linear in the items actually present: one
verification per roll entry, ballot and batch, at most one commitment and
one shares message per trustee, at most a handful of complaints, and no
verification at all for a ballot that repeats a key image or a batch that
repeats a position.  Its memory beyond the transcript is one entry per item
and a fixed number of findings per check.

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
* The trustees' "my shares verify" declarations carry no content and are not
  in the transcript.
* More than ``threshold`` trustees may have published shares; the audit
  verifies every batch but combines only the first ``threshold`` at each
  position (any ``threshold`` proven shares give the same point).
* In ``pairwise`` mode a running total with a component at infinity fails
  ``ballots.totals``, as the chain refuses the ballot that completes one.
  That needs voters whose randomness cancels, which honest voters never
  produce.
* A roll with fewer than two keys has no rings and fails ``roll.rings``.
* A record of the older form (version 1: no commitment hashes, no proofs of
  the shares, no ring seed) is refused with a failed ``record.version``.  Only
  ``AuditParams(accept_unseeded=True)`` audits one, and then ``record.version``
  passes with a detail that says what such an audit cannot cover.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from ..codec import canonical_bytes, tagged_hash
from ..crypto import dlog
from ..crypto.elgamal import Ciphertext
from ..crypto.group import Point, hash_to_point
from ..crypto.threshold import DkgCommitment, PartialDecryption, combine_partials, verify_partial
from ..errors import MediVoteError
from ..protocol.ballot import RankedBallot, open_ranked_ballot, verify_ranked_ballot
from ..protocol.decryption import MAX_BATCH, DecryptionBatch, combine, verify_batch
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
    matrix_from_totals,
    pairs,
    verify_pairwise_ballot,
)
from ..protocol.roll import (
    RollEntry,
    assign_rings,
    is_ring_index,
    roll_digest,
    verify_possession,
)
from ..tally import RULES, TallyResult, rule_needs_rankings, tally
from .transcript import MAX_TIE_SEED_BYTES, AnnouncedResult, Ballot, ElectionTranscript

VERDICT_VERIFIED = "verified"
VERDICT_FAILED = "failed"
VERDICT_INCOMPLETE = "incomplete"

# -- what must match the chain, byte for byte ---------------------------------------
# These three tags are the only names this module shares with the on-chain
# handlers (which it must not import).  Correct them here, or pass an
# AuditParams, if the handlers' constants change.

#: ``hash_to_point`` tag of the tie-break base (position 0 of the bases).
DEFAULT_TIE_BASE_TAG = "election/tie-break-base"
#: ``tagged_hash`` tag of the running digest of the accepted ballots.
DEFAULT_BALLOTS_DIGEST_TAG = "medivote/election/ballot-digest"
#: ``tagged_hash`` tag of the tie-break seed.
DEFAULT_TIE_SEED_TAG = "medivote/election/tie-seed"

# The commit-then-reveal ceremony and the ring seed (round 4 chains).  The
# audit's own copies of the tags; tests compare each derivation below with
# the protocol's on random inputs.
#: ``tagged_hash`` tag of the hash a trustee publishes before its commitment.
TAG_COMMITMENT_HASH = "medivote/dkg/commitment-hash"
#: ``hash_to_point`` tag of the base of the proof a trustee sends with ``dkg_ready``.
TAG_SHARE_BASE = "election/share-proof-base"
#: ``hash_to_point`` tag of the base the trustees multiply to make the ring seed.
TAG_RING_BASE = "election/ring-seed-base"
#: ``tagged_hash`` tag of the ring seed.
TAG_RING_SEED = "medivote/election/ring-seed"
#: ``tagged_hash`` tag of the context of both kinds of proof, and their purposes.
TAG_BEACON_CONTEXT = "medivote/beacon/context"
PURPOSE_RING_SEED = b"ring-seed"
PURPOSE_READY = b"dkg-ready"

_MAX_LISTED = 5  # how many offending positions a detail names


def commitment_hash(election_id: bytes, salt: bytes, commitment: DkgCommitment) -> bytes:
    """The hash a trustee publishes before its commitment (``dkg_precommit``)."""
    return tagged_hash(
        TAG_COMMITMENT_HASH, election_id, salt, canonical_bytes(commitment.to_obj())
    )


def share_proof_base(election_id: bytes) -> Point:
    """The base of the proof of a share that comes with ``dkg_ready``."""
    return hash_to_point(TAG_SHARE_BASE, election_id)


def ring_seed_base(election_id: bytes, roll_digest_: bytes) -> Point:
    """The base the trustees multiply by their shares to make the ring seed."""
    return hash_to_point(TAG_RING_BASE, election_id, roll_digest_)


def beacon_context(purpose: bytes, election_id: bytes, base: Point) -> bytes:
    """The context of a ready proof or of a part of the ring seed."""
    return tagged_hash(TAG_BEACON_CONTEXT, purpose, election_id, base.to_bytes())


def ring_seed_from_point(election_id: bytes, shared: Point) -> bytes:
    """The ring seed: ``tagged_hash(TAG_RING_SEED, election_id, encoding of x * base)``."""
    return tagged_hash(TAG_RING_SEED, election_id, shared.to_bytes())


def ballots_digest(
    election_id: bytes, ballots: Sequence[Ballot], tag: str = DEFAULT_BALLOTS_DIGEST_TAG
) -> bytes:
    """The running digest of the accepted ballots, in the order they were accepted.

    A hash chain: ``d_0 = tagged_hash(tag, election_id)`` and
    ``d_(k+1) = tagged_hash(tag, d_k, e_k)`` where ``e_k`` is the canonical
    JSON of ballot ``k``'s ``to_obj()``; the digest is the last ``d``.  It
    depends on every byte of every ballot and on their order, so dropping,
    adding, changing or reordering a ballot changes it, and with it the
    tie-break base.
    """
    digest = tagged_hash(tag, election_id)
    for ballot in ballots:
        digest = tagged_hash(tag, digest, canonical_bytes(ballot.to_obj()))
    return digest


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

    * ``accept_unseeded`` - :func:`audit_election` refuses a record of the
      older form (wire version 1: no commitment hashes, no proofs of the
      trustees' shares, no ring seed) unless this is ``True``.  No chain of
      this code base produces such a record: every election has a
      commit-then-reveal ceremony and rings made from the trustees' seed.
      With ``True`` the record is audited under the old rules (rings without
      a seed) and the report says so in ``record.version``; the count is
      checked in full, the fairness of the key ceremony and of the rings is
      not.  :func:`~medivote.audit.audit_chain` never uses this.
    """

    tie_base_tag: str = DEFAULT_TIE_BASE_TAG
    ballots_digest_tag: str = DEFAULT_BALLOTS_DIGEST_TAG
    tie_seed_tag: str = DEFAULT_TIE_SEED_TAG
    ballots_digest: Callable[[bytes, Sequence[Ballot]], bytes] | None = None
    tie_seed: Callable[[bytes, Point], bytes] | None = None
    accept_unseeded: bool = False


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
      it could not get that far; ``announced`` - the result the transcript
      announces, next to it (``None`` if it announces none, or something
      that is not a result); ``tie_broken`` - whether the recomputed tally
      says the seed was used to break an exact tie;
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
    announced: AnnouncedResult | None = None
    tie_broken: bool = False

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
        announced: dict[str, Any] | None = None
        if self.announced is not None:
            try:
                announced = self.announced.to_obj()
            except MediVoteError:  # a hand-built result that has no encoding
                announced = None
        return {
            "announced": announced,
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
            "tie_broken": self.tie_broken,
            "verdict": self.verdict,
        }

    def summary(self) -> str:
        """The report as text, one line per check."""
        lines = [f"verdict: {self.verdict}"]
        for label, result in (("announced", self.announced), ("recomputed", self.recomputed)):
            if result is not None:
                lines.append(
                    f"{label}: rule {result.rule!r:.40}, winner {result.winner!r:.40}, "
                    f"{result.ballots!r:.40} ballots, {result.spoiled!r:.40} spoiled"
                )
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
    ring_seed: bytes | None = None
    roll_keys: tuple[Point, ...] | None = None  # set only when distinct and usable
    roll_digest: bytes | None = None  # of those keys, recomputed
    outcome: TallyResult | None = None
    spoiled: int = 0
    ballots: tuple[Ballot, ...] | None = None  # set only when valid and unique
    digest: bytes | None = None  # of those ballots, recomputed
    tie_broken: bool = False
    totals: tuple[Ciphertext, ...] | None = None
    bases: list[Point] | None = None
    combined: list[Point] | None = None
    recomputed: AnnouncedResult | None = None
    rule_winners: list[tuple[str, int | None]] = field(default_factory=list)
    differing_rules: list[str] = field(default_factory=list)
    announced: AnnouncedResult | None = None

    def ok(self, name: str, detail: str) -> None:
        self.checks.append(AuditCheck(name, True, detail))

    def fail(self, name: str, detail: str) -> None:
        self.checks.append(AuditCheck(name, False, detail))

    def skip(self, name: str, detail: str) -> None:
        self.checks.append(AuditCheck(name, False, "not checked: " + detail, skipped=True))

    def settle(self, name: str, problems: "_Problems", good: str) -> bool:
        """Record ``name`` as passed if there are no problems, else failed with them."""
        if problems.count:
            more = problems.count - len(problems.shown)
            self.fail(name, "; ".join(problems.shown) + (f"; and {more} more" if more > 0 else ""))
            return False
        self.ok(name, good)
        return True


class _Problems:
    """What is wrong under one check: the first few findings and how many in all.

    Keeps a fixed number of texts however many items of a transcript are bad.
    """

    def __init__(self) -> None:
        self.shown: list[str] = []
        self.count = 0

    def append(self, text: str) -> None:
        self.count += 1
        if len(self.shown) < _MAX_LISTED:
            self.shown.append(text)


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
    problems = _Problems()
    for position, ballot in enumerate(ballots):
        if getattr(ballot, "election_id", None) != election_id:
            problems.append(f"ballot {position} names another election")
    st.settle(
        "definition.binding",
        problems,
        f"all {len(ballots)} ballots name this election; every proof is checked in its context",
    )


# -- 2. the key ceremony -------------------------------------------------------------


def _same_points(recorded: object, recomputed: Sequence[Point]) -> bool:
    return (
        isinstance(recorded, (tuple, list))
        and len(recorded) == len(recomputed)
        and all(isinstance(a, Point) and a == b for a, b in zip(recorded, recomputed))
    )


def _check_ceremony(transcript: ElectionTranscript, st: _State) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    n, threshold = len(config.trustees), config.threshold
    transport_keys = [trustee.transport_key for trustee in config.trustees]

    # At most n commitments and n shares messages are verified: an index out
    # of range or seen before is refused before any proof is looked at.
    commitments: dict[int, DkgCommitment] = {}
    problems = _Problems()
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
    for i in range(1, n + 1):
        if i not in commitments:
            problems.append(f"no valid commitment from trustee {i}")
    commitments_ok = st.settle(
        "ceremony.commitments", problems, f"one valid commitment from each of {n} trustees"
    )

    shares: dict[int, DkgShares] = {}
    problems = _Problems()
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
    for i in range(1, n + 1):
        if i not in shares:
            problems.append(f"no valid shares message from trustee {i}")
    st.settle("ceremony.shares", problems, f"one valid shares message from each of {n} trustees")

    problems = _Problems()
    raw = _seq(transcript.dkg_complaints)
    if raw is None:
        problems.append("the complaints are not a sequence")
    for position, item in enumerate(raw or ()):
        if position >= _MAX_LISTED:
            # Every complaint voids the ceremony whatever its verdict, so only
            # the first few are judged (judging costs public-key work).
            problems.append(f"complaint {position}")
            continue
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

    seeded = bool(getattr(transcript, "seeded", False))
    if seeded:
        # Every commitment as published, verified or not: a commitment that does
        # not open its hash is a finding of its own.
        published: dict[int, DkgCommitment] = {}
        for item in _seq(transcript.dkg_commitments) or ():
            if isinstance(item, DkgCommitment) and _is_trustee_index(item.index, n):
                published.setdefault(item.index, item)
        _check_precommits(transcript, st, published, n)

    if not commitments_ok:
        st.skip("ceremony.keys", "needs one valid commitment per trustee")
        if seeded:
            st.skip("ceremony.ready", "needs the verification keys")
        return
    try:
        key, verification_keys = ceremony_result(
            threshold, n, list(commitments.values()), election_id=election_id
        )
    except MediVoteError as exc:
        st.fail("ceremony.keys", f"the commitments do not give a key: {exc}")
        if seeded:
            st.skip("ceremony.ready", "needs the verification keys")
        return
    # Everything below is verified against the recomputed keys, whatever the
    # record says its keys are.
    st.election_key, st.verification_keys = key, verification_keys
    problems = _Problems()
    recorded_key = transcript.election_key
    if recorded_key is not None and not (isinstance(recorded_key, Point) and recorded_key == key):
        problems.append(
            "the election key the record holds is not the one the ceremony gives "
            f"({key.to_hex()})"
        )
    recorded_keys = transcript.verification_keys
    if recorded_keys is not None and not _same_points(recorded_keys, verification_keys):
        problems.append(
            "the verification keys the record holds are not the ones the ceremony gives"
        )
    compared = [
        what
        for what, recorded in (("election key", recorded_key), ("verification keys", recorded_keys))
        if recorded is not None
    ]
    st.settle(
        "ceremony.keys",
        problems,
        f"election key {key.to_hex()} and {n} verification keys recomputed"
        + (
            f"; the recorded {' and '.join(compared)} match"
            if compared
            else "; the transcript records no key to compare"
        ),
    )
    if seeded:
        _check_ready(transcript, st, n)


def _indexed(raw: object, n: int, what: str, problems: _Problems) -> dict[int, bytes]:
    """``(trustee, 32 bytes)`` pairs as a mapping; a bad or repeated one is a problem."""
    found: dict[int, bytes] = {}
    items = _seq(raw)
    if items is None:
        problems.append(f"the {what} are not a sequence")
        return found
    for position, item in enumerate(items):
        if (
            not isinstance(item, (tuple, list))
            or len(item) != 2
            or not _is_trustee_index(item[0], n)
            or not isinstance(item[1], bytes)
            or len(item[1]) != 32
        ):
            problems.append(f"{what} {position} is not 32 bytes from one of the {n} trustees")
        elif item[0] in found:
            problems.append(f"{what} {position}: a second one from trustee {item[0]}")
        else:
            found[item[0]] = item[1]
    return found


def _check_precommits(
    transcript: ElectionTranscript, st: _State, commitments: dict[int, DkgCommitment], n: int
) -> None:
    """Commit, then reveal: every commitment opens the hash its trustee published first."""
    election_id = st.election_id
    assert election_id is not None
    problems = _Problems()
    hashes = _indexed(transcript.dkg_hashes, n, "commitment hash", problems)
    salts = _indexed(transcript.dkg_salts, n, "commitment salt", problems)
    for i in range(1, n + 1):
        if i not in hashes:
            problems.append(f"no commitment hash from trustee {i}")
            continue
        commitment = commitments.get(i)
        if commitment is None:
            continue  # reported by ceremony.commitments
        if i not in salts:
            problems.append(f"no salt for the commitment of trustee {i}")
            continue
        try:
            opened = commitment_hash(election_id, salts[i], commitment) == hashes[i]
        except (MediVoteError, TypeError, AttributeError, ValueError):
            opened = False  # a hand-built commitment that has no encoding
        if not opened:
            problems.append(
                f"the commitment of trustee {i} and its salt do not open the hash the trustee "
                "published before any commitment was visible"
            )
    st.settle(
        "ceremony.precommit",
        problems,
        f"each of {n} commitments opens the hash its trustee published first",
    )


def _check_ready(transcript: ElectionTranscript, st: _State, n: int) -> None:
    """Every trustee proved that it holds the share behind its verification key."""
    election_id, keys = st.election_id, st.verification_keys
    assert election_id is not None and keys is not None
    base = share_proof_base(election_id)
    context = beacon_context(PURPOSE_READY, election_id, base)
    problems = _Problems()
    proven: set[int] = set()
    proofs = _seq(transcript.ready_proofs)
    if proofs is None:
        problems.append("the proofs of the shares are not a sequence")
    for position, proof in enumerate(proofs or ()):
        if not isinstance(proof, PartialDecryption) or not _is_trustee_index(proof.index, n):
            problems.append(f"proof {position} is not from one of the {n} trustees")
        elif proof.index in proven:
            problems.append(f"proof {position}: a second proof from trustee {proof.index}")
        elif not verify_partial(keys[proof.index - 1], base, proof, context):
            problems.append(
                f"proof {position}: trustee {proof.index} did not prove the share behind its "
                "verification key"
            )
        else:
            proven.add(proof.index)
    for i in range(1, n + 1):
        if i not in proven:
            problems.append(f"no valid proof of its share from trustee {i}")
    st.settle("ceremony.ready", problems, f"each of {n} trustees proved that it holds its share")


# -- 3. the roll ---------------------------------------------------------------------


def _check_roll(transcript: ElectionTranscript, st: _State) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    entries = _seq(transcript.roll)
    if entries is None:
        st.fail("roll.entries", "the roll is not a sequence")
        st.skip("roll.distinct", "needs a roll")
        st.skip("roll.digest", "needs a roll")
        st.skip("roll.rings", "needs a roll")
        return

    problems = _Problems()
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

    problems = _Problems()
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

    usable = entries_usable and len(seen_keys) == len(keys)
    recorded = transcript.roll_digest
    if not usable:
        st.skip("roll.digest", "needs a roll of distinct, usable keys")
    elif recorded is None:
        st.skip("roll.digest", "the transcript does not say which digest the roll was sealed with")
    else:
        try:
            digest: bytes | None = roll_digest(keys)
        except MediVoteError:
            digest = None
        if digest is None:
            st.fail("roll.digest", "the roll has no digest")
        elif isinstance(recorded, bytes) and recorded == digest:
            st.ok("roll.digest", f"the roll was sealed with the digest of these keys, {digest.hex()}")
        else:
            st.fail(
                "roll.digest",
                f"the roll was sealed with another digest than the one of these {len(keys)} "
                f"keys ({digest.hex()}): the roll is not the sealed roll",
            )

    seeded = bool(getattr(transcript, "seeded", False))
    if not usable:
        if seeded:
            st.skip("ring.seed", "needs a roll of distinct, usable keys")
        st.skip("roll.rings", "needs a roll of distinct, usable keys")
        return
    st.roll_keys = tuple(keys)
    seed: bytes | None = None
    if seeded:
        seed = _check_ring_seed(transcript, st, keys)
        if seed is None:
            st.skip("roll.rings", "needs the ring seed: without it the roll has no rings")
            return
    try:
        rings = assign_rings(election_id, keys, config.ring_size, seed=seed)
    except MediVoteError as exc:
        st.fail("roll.rings", f"the roll cannot be split into rings: {exc}")
        return
    st.rings = rings
    sizes = sorted({len(ring) for ring in rings})
    st.ok(
        "roll.rings",
        f"{len(rings)} rings of {sizes[0]} to {sizes[-1]} keys recomputed from {len(keys)} keys"
        + (
            " and the ring seed"
            if seeded
            else " (the record carries no ring seed: assigned as a chain without one does)"
        )
        + ("" if distinct else " (the roll itself failed a check)"),
    )


def _check_ring_seed(
    transcript: ElectionTranscript, st: _State, keys: Sequence[Point]
) -> bytes | None:
    """The ring seed recomputed from the trustees' parts, or ``None`` (reported)."""
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    verification_keys = st.verification_keys
    if verification_keys is None:
        st.skip("ring.seed", "needs the trustees' verification keys")
        return None
    n, threshold = len(config.trustees), config.threshold
    try:
        digest = roll_digest(keys)
    except MediVoteError as exc:
        st.fail("ring.seed", f"the roll has no digest: {exc}")
        return None
    st.roll_digest = digest
    base = ring_seed_base(election_id, digest)
    context = beacon_context(PURPOSE_RING_SEED, election_id, base)
    problems = _Problems()
    parts: dict[int, PartialDecryption] = {}
    raw = _seq(transcript.ring_seed_shares)
    if raw is None:
        problems.append("the parts of the ring seed are not a sequence")
    for position, part in enumerate(raw or ()):
        if not isinstance(part, PartialDecryption) or not _is_trustee_index(part.index, n):
            problems.append(f"part {position} is not from one of the {n} trustees")
        elif part.index in parts:
            problems.append(f"part {position}: a second part from trustee {part.index}")
        elif len(parts) >= threshold:
            problems.append(
                f"part {position}: the seed is made from the first {threshold} parts and no "
                "record accepts another"
            )
        elif not verify_partial(verification_keys[part.index - 1], base, part, context):
            problems.append(
                f"part {position} (trustee {part.index}) does not verify against the trustee's "
                "verification key and the sealed roll"
            )
        else:
            parts[part.index] = part
    if problems.count:
        st.settle("ring.seed", problems, "")
        return None
    if len(parts) < threshold:
        st.skip(
            "ring.seed",
            f"{len(parts)} of the {threshold} parts needed: the ring seed was never made, so "
            "the roll has no rings",
        )
        return None
    try:
        shared = combine_partials(list(parts.values()), threshold)
    except MediVoteError as exc:
        st.fail("ring.seed", f"the parts do not combine: {exc}")
        return None
    if not _usable(shared):
        st.fail("ring.seed", "the parts combine to the identity")
        return None
    seed = ring_seed_from_point(election_id, shared)
    st.ring_seed = seed
    st.ok(
        "ring.seed",
        f"{threshold} proven parts combine to the ring seed {seed.hex()} "
        f"(base from the sealed roll's digest {digest.hex()})",
    )
    return seed


# -- 4. the ballots ------------------------------------------------------------------


def _check_ballots(transcript: ElectionTranscript, st: _State, params: AuditParams) -> None:
    config, election_id = st.config, st.election_id
    assert config is not None and election_id is not None
    ballots = _seq(transcript.ballots)
    pairwise_mode = config.ballot_mode == MODE_PAIRWISE
    if ballots is None:
        st.fail("ballots.valid", "the transcript's ballots are not a sequence")
        st.skip("ballots.unique", "needs ballots")
        st.skip("ballots.digest", "needs ballots")
        if pairwise_mode:
            st.skip("ballots.totals", "needs ballots")
        return

    # Key images first: they cost nothing, and a ballot that repeats an
    # earlier key image is refused without its proofs being verified, so
    # copies of one ballot cannot buy verification time.
    repeats = _Problems()
    seen: dict[Point, int] = {}
    repeated: set[int] = set()
    for position, ballot in enumerate(ballots):
        image = _key_image(ballot)
        if image is None:
            repeats.append(f"ballot {position} has no usable key image")
        elif image in seen:
            repeats.append(f"ballot {position} repeats the key image of ballot {seen[image]}")
            repeated.add(position)
        else:
            seen[image] = position

    valid = False
    key, rings = st.election_key, st.rings
    if key is None or rings is None:
        st.skip("ballots.valid", "needs the election key and the rings")
    else:
        problems = _Problems()
        for position, ballot in enumerate(ballots):
            if position in repeated:
                continue  # reported by ballots.unique
            named: Any = getattr(ballot, "ring_index", None)
            if not is_ring_index(named) or named >= len(rings):
                problems.append(f"ballot {position} names a ring the sealed roll does not have")
                continue
            ring = rings[named]
            if pairwise_mode:
                verified = verify_pairwise_ballot(config, key, ring, ballot)
            else:
                verified = verify_ranked_ballot(config, key, ring, ballot)
            if not verified:
                problems.append(
                    f"ballot {position} does not verify against ring {named} of the sealed roll "
                    "and the election key (its signature or one of its proofs is invalid)"
                )
        valid = st.settle(
            "ballots.valid",
            problems,
            f"all {len(ballots)} ballots verify against their ring and the election key",
        )
    unique = st.settle("ballots.unique", repeats, f"{len(ballots)} distinct key images")

    accepted = valid and unique
    if accepted:
        st.ballots = ballots
    recorded = transcript.ballot_digest
    if not accepted:
        st.skip("ballots.digest", "needs valid ballots with distinct key images")
    else:
        try:
            if params.ballots_digest is not None:
                digest = params.ballots_digest(election_id, ballots)
            else:
                digest = ballots_digest(election_id, ballots, params.ballots_digest_tag)
        except Exception as exc:  # a caller-supplied function may raise anything
            digest = None
            st.fail("ballots.digest", f"the ballots digest failed: {type(exc).__name__}")
        if digest is not None and not isinstance(digest, bytes):
            digest = None
            st.fail("ballots.digest", "the ballots digest must be bytes")
        if digest is not None:
            st.digest = digest
            if recorded is None:
                st.skip(
                    "ballots.digest",
                    "the transcript does not say which ballot digest the record closed with "
                    f"(these ballots give {digest.hex()})",
                )
            elif isinstance(recorded, bytes) and recorded == digest:
                st.ok(
                    "ballots.digest",
                    f"these {len(ballots)} ballots in this order give the digest the record "
                    f"closed with, {digest.hex()}",
                )
            else:
                st.fail(
                    "ballots.digest",
                    f"these {len(ballots)} ballots in this order give the digest {digest.hex()}, "
                    "not the one the record closed with: a ballot was added, dropped, changed "
                    "or reordered",
                )

    if pairwise_mode:
        if not accepted:
            st.skip("ballots.totals", "needs valid ballots with distinct key images")
            return
        if not ballots:
            st.totals = ()
            st.ok("ballots.totals", "no ballots: no totals")
            return
        # The running sums, ballot by ballot as the record accepted them.  A sum
        # with a component at infinity is not a ciphertext (it has no decryption
        # base), and the chain refuses the ballot that would complete one.
        width = len(pairs(config.n_candidates))
        running: list[Ciphertext] = []
        for position, ballot in enumerate(ballots):
            added = getattr(ballot, "ciphertexts", None)
            if not isinstance(added, tuple) or len(added) != width:
                st.ballots = None
                st.fail("ballots.totals", f"ballot {position} cannot be added to the totals")
                return
            running = (
                list(added) if position == 0 else [total + ct for total, ct in zip(running, added)]
            )
            if any(total.a.is_infinity or total.b.is_infinity for total in running):
                st.ballots = None
                st.fail(
                    "ballots.totals",
                    f"with ballot {position} a running total has a component at infinity: "
                    "no record accepts the ballot that completes such a sum",
                )
                return
        st.totals = tuple(running)
        st.ok("ballots.totals", f"{len(st.totals)} pairwise totals recomputed")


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
    digest = st.digest
    if digest is None:
        st.skip("decryption.bases", "needs the digest of the accepted ballots")
        return None
    if not isinstance(params.tie_base_tag, str):
        st.fail("decryption.bases", "the tie-base tag must be a string")
        return None
    bases = [tie_break_base(election_id, digest, params.tie_base_tag)]
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        bases += [ballot.box.ephemeral for ballot in ballots]  # type: ignore[union-attr]
    else:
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
    if not st.ballots:
        # Without ballots nothing is decrypted: there is no base, no share and no seed.
        st.ok("decryption.bases", "no ballots: there is nothing to decrypt and no tie-break base")
        if batches is None or batches:
            st.fail(
                "decryption.batches",
                "the transcript holds decryption batches for an election without ballots",
            )
            st.skip("decryption.threshold", "a batch in the transcript cannot belong here")
            st.skip("decryption.combine", "a batch in the transcript cannot belong here")
            return
        st.ok("decryption.batches", "no batches, and none are needed")
        st.ok("decryption.threshold", "no positions")
        st.ok("decryption.combine", "nothing to combine")
        st.bases, st.combined = [], []
        return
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
    # shares[position] maps a trustee to its proven point for the position, in
    # the order the batches were accepted (a dict keeps insertion order).
    shares: list[dict[int, Point]] = [{} for _ in bases]
    problems = _Problems()
    if batches is None:
        problems.append("the decryption batches are not a sequence")
    for number, batch in enumerate(batches or ()):
        if not isinstance(batch, DecryptionBatch) or not _is_trustee_index(batch.trustee, n):
            problems.append(f"batch {number} is not from one of the {n} trustees")
            continue
        first, points = batch.first_position, batch.points
        # The positions a batch claims are checked against the bases the
        # audit computed itself before anything is sized or sliced by them.
        if (
            not _is_plain_int(first)
            or first < 0
            or not isinstance(points, tuple)
            or not 1 <= len(points) <= MAX_BATCH
            or first + len(points) > len(bases)
        ):
            problems.append(
                f"batch {number} (trustee {batch.trustee}) is empty, larger than {MAX_BATCH} "
                f"points or covers positions outside the {len(bases)} bases"
            )
            continue
        again = [p for p in range(first, first + len(points)) if batch.trustee in shares[p]]
        if again:
            problems.append(
                f"batch {number}: trustee {batch.trustee} covers position {again[0]} a second time"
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
            f"{len(short)} of {len(bases)} positions have valid shares from fewer than "
            f"{threshold} trustees (first: position {short[0]} with {len(shares[short[0]])})",
        )
        st.skip("decryption.combine", "needs the threshold at every position")
        return
    st.ok(
        "decryption.threshold",
        f"every one of {len(bases)} positions has proven shares from at least {threshold} trustees",
    )

    # A position is decided by the first `threshold` trustees to cover it, in
    # the order of the transcript.  (Any `threshold` proven shares combine to
    # the same point.)  Positions decided by the same trustees go together.
    groups: dict[tuple[int, ...], list[int]] = {}
    for position, have in enumerate(shares):
        groups.setdefault(tuple(list(have)[:threshold]), []).append(position)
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
    assert st.totals is not None
    for (i, j), total, shared in zip(pairs(n), st.totals, combined[1:]):
        try:
            # The bound is the number of ballots the audit verified, not a count read anywhere.
            totals.append(dlog.solve(total.b - shared, len(ballots)))
        except MediVoteError:
            st.fail(
                "result.open",
                f"the total for candidates {i} and {j} is not a count between 0 and "
                f"{len(ballots)}",
            )
            return None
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


def _compare(st: _State, announced: object, recomputed: AnnouncedResult) -> None:
    """Compare the announced result with the recomputed one, field by field."""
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

    def shown(seed: object) -> object:
        return seed.hex() if isinstance(seed, bytes) else seed

    compare(
        "result.rule",
        isinstance(announced.rule, str) and announced.rule == recomputed.rule,
        "the rule",
        announced.rule,
        recomputed.rule,
    )
    announced_seed, seed = announced.tie_seed, recomputed.tie_seed
    compare(
        "result.tie_seed",
        announced_seed is None
        if seed is None
        else isinstance(announced_seed, bytes) and announced_seed == seed,
        "the tie-break seed",
        shown(announced_seed),
        shown(seed),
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

    if not st.ballots:
        # What the record announces when nobody voted: no winner, an empty
        # matrix and no seed, because nothing was decrypted.
        n = config.n_candidates
        st.ok("result.open", "no ballots to open")
        st.recomputed = AnnouncedResult(
            rule=config.tally_rule,
            winner=None,
            ballots=0,
            spoiled=0,
            pairwise=tuple(tuple(0 for _ in range(n)) for _ in range(n)),
            tie_seed=None,
        )
        st.ok("result.tally", f"rule {config.tally_rule}: no ballots were cast, so nobody wins")
        _compare(st, announced, st.recomputed)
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
    st.outcome, st.spoiled = outcome, spoiled
    st.tie_broken = bool(outcome.tie_broken)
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

    _compare(st, announced, recomputed)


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
    if isinstance(transcript.result, AnnouncedResult):
        st.announced = transcript.result
    if not _is_seeded(transcript):
        # The older form of a record.  Its rings were assigned without the
        # trustees' seed and its ceremony had no commit-then-reveal: auditing
        # it under those rules and calling the outcome "verified" would say
        # more than was checked, so that is done only for a caller who asks.
        if params.accept_unseeded is not True:
            st.fail(
                "record.version",
                "refused: this record is of the older form (version 1), without the trustees' "
                "commitment hashes, the proofs of their shares and the ring seed.  No chain makes "
                "such a record, and without them the audit cannot check that the key ceremony "
                "and the rings were fair.  Audit the chain itself (audit_chain, 'medivote audit "
                "verify'); AuditParams(accept_unseeded=True) audits the count alone",
            )
            return _report(st)
        st.ok(
            "record.version",
            "a record of the older form (version 1), audited under the old rules as the caller "
            "asked: the count is checked in full; NOT checked, because the record does not hold "
            "them: that every trustee fixed its commitment before seeing another's, that each "
            "proved its share, and that the rings came from a seed nobody could choose",
        )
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
    _guarded(st, "ballots", lambda: _check_ballots(transcript, st, params))
    _guarded(st, "decryption", lambda: _check_decryption(transcript, st, params))
    _guarded(st, "result", lambda: _check_result(transcript, st, params))
    return _report(st)


def _is_seeded(transcript: object) -> bool:
    """Whether a record carries the commit-then-reveal and ring seed fields; never raises."""
    try:
        return getattr(transcript, "seeded", False) is True
    except Exception:  # a hostile object in place of a transcript
        return False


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
        announced=st.announced,
        tie_broken=st.tie_broken,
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
