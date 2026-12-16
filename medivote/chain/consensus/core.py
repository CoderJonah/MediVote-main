"""The Tendermint consensus algorithm as a pure, deterministic state machine.

This is Algorithm 1 of "The latest gossip on BFT consensus" (Buchman, Kwon,
Milosevic, 2018).  Comments of the form ``[L22-27]`` name the lines of that
pseudocode a piece of code implements.

One :class:`ConsensusCore` decides one height.  It has no threads, sockets or
clocks: the caller feeds it messages and expired timeouts and carries out the
actions it returns (:class:`Broadcast`, :class:`ScheduleTimeout`,
:class:`Decide`).  A message the core broadcasts is also applied to the core
itself, so the caller must not feed it back (doing so is harmless).

Safety rests on three things, all enforced here:

* a validator signs at most one prevote and one precommit per round, and at
  most one proposal per round (the :class:`SignGuard` is asked before every
  signature, and persists the record first when it is backed by a file);
* the locking rule: after precommitting a value in round ``r`` a validator
  prevotes a different value only if it is shown a quorum of prevotes for it
  from a round ``>= r`` [L22-33];
* a value is decided only on precommits from a quorum for that exact value in
  a single round [L49-54].

Points where this implementation is deliberately more specific than the
pseudocode, none of which weakens the rules above:

* **Voting power.**  ``2f+1`` is ``validators.quorum_power`` and ``f+1`` is
  "power greater than ``validators.max_faulty_power``".
* **Round skipping** [L55].  The core remembers, per validator, the highest
  round in which it saw a validly signed message, and moves to the highest
  round ``R`` such that validators with power above the fault bound were seen
  at rounds ``>= R``.  This covers the pseudocode rule (messages from exactly
  one round) and keeps working for rounds beyond the tracking window, with
  one integer of state per validator.  Each validator counts once, so power
  at or below the fault bound can never move the core.
* **Equivocation.**  A validator's first vote in a ``(round, type)`` slot is
  the one counted towards "any value" totals; a second, different vote is
  recorded as evidence.  The second vote is additionally counted towards the
  quorum *for its own value* only once that value already has first votes
  from more than the fault bound of power (analysed under (a) below).  Two
  different proposals for one round are recorded as evidence too.
* **Bounded memory.**  Only rounds up to ``max_round_lookahead`` ahead of the
  current round are tracked, values are capped at ``max_value_bytes`` and at
  most :data:`MAX_PROPOSALS_PER_ROUND` proposals are kept per round (more only
  for a value that already has a quorum behind it).  Rounds behind the current
  one are kept whole unless ``max_round_lookbehind`` is given (see "Pruning").
* **Restart.**  With a write-ahead log (``wal=``) the core continues where it
  stopped.  Without one, if the sign guard shows that this validator already
  signed at this height, the core starts one round after the last signed
  round and assumes it may be locked on a value it no longer remembers
  (analysed under (b) below).
* **The application.**  ``value_id`` and ``validate_value`` see bytes chosen
  by a possibly hostile proposer.  If either raises one of the package's
  "this is invalid" errors instead of returning ``None``/``False``, the value
  is treated as malformed or invalid; the exception does not escape.

Safety analysis of two design decisions
---------------------------------------
Write ``f`` for ``max_faulty_power`` and "quorum" for power of at least
``quorum_power``.  Two quorums of one validator set overlap in more than ``f``
power, so they share a correct validator whenever at most ``f`` power is
faulty.  The agreement proof of the paper uses votes in exactly three ways:

P1. a correct validator signs at most one prevote and one precommit per round;
P2. a correct validator precommits a value ``v`` in round ``r`` only after it
    saw a quorum of prevotes for ``v`` in ``r`` [L36];
P3. a correct validator that precommitted ``v`` in round ``r`` prevotes a value
    ``v' != v`` in a round ``r' > r`` only after it saw a quorum of prevotes
    for ``v'`` in some round ``vr`` with ``r <= vr < r'`` (that is what [L22]
    and [L28] with ``lockedRound <= vr`` amount to, and what a new lock by
    [L36] rests on).

From these: if a correct validator decides ``v`` in round ``r``, more than
``f`` correct power precommitted ``v`` in ``r``, no other value has a quorum of
prevotes in ``r`` (P1, P2 and overlap), and by induction over the rounds none
gets one later (P3, and too little power is left without those validators), so
nobody can decide anything else.  "A quorum of prevotes for ``v``" means votes
from *distinct* validators that together hold a quorum; Byzantine validators
may be among them and may have signed other things as well.

**(a) Counting an equivocator's second vote.**  The power this core counts for
a value in a ``(round, type)`` slot is the power of a set of distinct
validators each of which validly signed a vote for exactly that value in
exactly that slot: every vote is verified before it is counted, a first vote
is entered once, and a second vote is entered only if that validator is not
yet in the set for its value (``_VoteSet.counted``).  So whenever the core
sees "a quorum for ``v``", a quorum of distinct validators did sign ``v``,
which is all that P2, P3 and the decision rule ask for.  The paper itself
counts a Byzantine sender's vote for ``v`` towards ``v`` whatever else that
sender signed; this core counts a subset of that.  The "any value" totals
[L34, L47] use first votes only, hence distinct validators, and only ever
start a timer.  **The decision is safe: no rule fires here that the paper's
process would not fire on the same messages.**

The condition "the value already has first votes above ``f``" is not needed
for safety.  It bounds memory (at most three values per slot can ever qualify,
so an equivocator cannot make the core store a vote per value it invents) and
costs no liveness: a quorum that any correct validator acted on contains more
than ``f`` correct power, whose votes are first votes everywhere, so every
correct validator admits the remaining votes of that quorum once it has those
(a second vote that came too early is dropped and has to be sent again, which
the gossip layer does).  Dropping second votes altogether, on the other hand,
lets one equivocating proposer hide a proof of lock from part of the network
for ever; a test in ``test_consensus_sim.py`` shows that halt.

**(b) Restart with the sign guard only.**  Let ``(rs, step, digest)`` be the
guard's record for this height.  The guard authorizes only positions later
than its record, so the record is the latest position this validator ever
signed at: all its signatures are in rounds ``<= rs``, and in round ``rs``
none is later than ``step``.

* *No double signing (P1).*  The core starts in round ``rs + 1`` and rounds
  only grow, so it signs only in rounds where nothing was signed.  (The guard
  enforces the same thing independently.)
* *The lock (P3).*  The core sets ``lockedRound = L`` and a locked value that
  equals no value, where ``L = rs`` if the record is a precommit for a value
  and ``L = rs - 1`` otherwise.  Every value precommit ``(t, v)`` this
  validator ever released has ``t <= L``: it was authorized by the guard, so
  ``t <= rs``; and if ``t = rs`` that precommit is the last position of the
  round, so it *is* the record and ``L = rs``.  With that state the core
  prevotes a value ``v'`` only through [L28-29] with ``vr >= L >= t`` and a
  quorum of prevotes for ``v'`` in ``vr`` (the branch ``lockedValue = v``
  never applies, and [L22] applies only if ``L = -1``, when no value
  precommit was ever released).  That is P3, for every earlier precommit.
  Prevoting nil instead of a value it would have been allowed to prevote
  cannot hurt: nil votes support no value.
* *New locks (P2).*  [L36] is unchanged: the core precommits a value only on
  a quorum of prevotes in its current round.
* *Repeated restarts.*  The second record has ``rs' >= rs + 1`` unless nothing
  was signed in between, so the new ``L' >= rs' - 1 >= rs >= L``: the assumed
  lock never moves backwards.

**So (b) cannot violate agreement either.  It can cost liveness:** the
restarted validator has forgotten its valid value, refuses even the value it
is really locked on unless it comes with a proof of lock from round ``L`` or
later, and nobody may be left who can produce one.  If validators with more
than ``f`` power restart after locking in the same round, the height can
stall for ever (``test_consensus_wal.py`` shows it).  The write-ahead log
exists to remove that.

Write-ahead log (``wal=``)
--------------------------
With a :class:`WriteAheadLog` the core records its own state changes (round
entered, proposal signed or accepted, quorum of prevotes that set the valid
and locked value, vote signed) and has each record on disk before it releases
the message that depends on it.  The order for a signature is: sign guard,
sign, log, release; the lock is logged before the guard is asked for the
precommit.  On construction the core replays the log: round, step,
lockedValue/lockedRound, validValue/validRound, its own votes and proposals
(so their slots are taken) and the prevotes that justify the lock (so it can
re-propose the value and prove it to others).  ``start()`` then continues in
that round and hands out again what it signed there, in case the crash came
between writing and sending.  Everything read from the log is verified again;
a log that does not verify raises :class:`StorageError`.

If the log cannot be written, the core stops signing for good (it still
follows and decides): a log with a gap is worse than a silent validator.  If
the sign guard shows a signature the log does not hold (a crash between the
two writes, or a log that lost its end), the core keeps to what the log says
where the two agree and otherwise falls back to the reasoning of (b) for that
signature.  An empty log with a guard record is exactly case (b), and the
assumed lock is written to the log so that it survives the next restart.

Pruning (``max_round_lookbehind=K``)
------------------------------------
Rounds more than ``K`` behind the current round keep exactly:

* precommits for values (never nil): a commit can still complete in any
  round, and a validator that decided there has stopped voting;
* prevotes for ``(round, value)`` pairs that are a proof of lock in use: this
  core's locked and valid value in their rounds, and the ``valid_round`` and
  value of every proposal held for a round that is not far behind;
* a proposal if precommits from more than ``f`` power back its value in that
  round, or if it is the locked or valid value's own proposal.

Everything else there is dropped when the round falls behind and refused when
it arrives later: nil votes and other prevotes before any signature check;
other proposals before any hashing if no value has a precommit in their round,
and otherwise after hashing the value (to learn which value it is) and before
the signature check.  Votes that are kept are still accepted, so
no commit and no proof of lock that exists can be missed; a proof that was
dropped and is needed again arrives with the gossip of the proposer that
refers to it.  With pruning on, at most
:data:`MAX_EVIDENCE_PER_VALIDATOR` pieces of evidence are kept per validator.
Without the argument nothing is ever dropped, as before.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional, Union

from ...codec import tagged_hash
from ...crypto.sigs import SigningKey
from ...errors import ChainError, ConsensusError, CryptoError, EncodingError, StorageError, ValidationError
from ..commit import HASH_BYTES, PRECOMMIT, PREVOTE, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from ..validators import ValidatorSet
from .app import ConsensusApp
from .evidence import DuplicateProposalEvidence, DuplicateVoteEvidence
from .messages import (
    DEFAULT_MAX_VALUE_BYTES,
    MAX_HEIGHT,
    MAX_ROUND,
    PROPOSE,
    SIG_TAG_PROPOSAL,
    STEPS,
    Message,
    Proposal,
    ProposalHeader,
    Vote,
    proposal_sign_bytes,
    proposal_well_formed,
    verify_proposal,
    verify_proposal_header,
    verify_vote,
    vote_well_formed,
)
from .signguard import SignGuard
from .wal import (
    PolkaSeen,
    ProposalLogged,
    RoundEntered,
    UnknownLock,
    ValueLogged,
    VoteSigned,
    WalRecord,
    WriteAheadLog,
)

DEFAULT_MAX_ROUND_LOOKAHEAD = 16
MAX_PROPOSALS_PER_ROUND = 4
MAX_EVIDENCE_PER_VALIDATOR = 4  # only enforced when pruning is on

_STEP_INDEX = {step: index for index, step in enumerate(STEPS)}
_PROPOSE, _PREVOTE, _PRECOMMIT = 0, 1, 2

# What an application may raise to say "these bytes are not a valid value".
_APP_REJECTS = (ChainError, CryptoError, EncodingError, ValidationError)


# -- timeouts, actions and results ---------------------------------------------


@dataclass(frozen=True)
class Timeout:
    """A timer the caller runs; ``step`` is ``"propose"``, ``"prevote"`` or ``"precommit"``."""

    height: int
    round: int
    step: str


@dataclass(frozen=True)
class TimeoutConfig:
    """Timeout lengths in milliseconds.  Each grows by ``delta_ms`` per round, which is
    what lets rounds eventually outlast any (finite) network delay."""

    propose_ms: int = 3000
    prevote_ms: int = 1000
    precommit_ms: int = 1000
    delta_ms: int = 500

    def __post_init__(self) -> None:
        for value in (self.propose_ms, self.prevote_ms, self.precommit_ms, self.delta_ms):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ConsensusError("timeouts must be positive integers of milliseconds")

    def delay_ms(self, step: str, round_: int) -> int:
        base = {PROPOSE: self.propose_ms, PREVOTE: self.prevote_ms, PRECOMMIT: self.precommit_ms}
        if step not in base or round_ < 0:
            raise ConsensusError("unknown timeout step or negative round")
        return base[step] + round_ * self.delta_ms


@dataclass(frozen=True)
class Decision:
    """The value decided at a height, with the commit that proves it."""

    height: int
    round: int
    value: bytes
    commit: Commit


@dataclass(frozen=True)
class Broadcast:
    """Send ``message`` to every other validator."""

    message: Message


@dataclass(frozen=True)
class ScheduleTimeout:
    """Call ``on_timeout(timeout)`` after ``delay_ms`` milliseconds."""

    timeout: Timeout
    delay_ms: int


@dataclass(frozen=True)
class Decide:
    """The height is decided; store the value and commit and move to the next height."""

    decision: Decision


Action = Union[Broadcast, ScheduleTimeout, Decide]


# -- internal bookkeeping ------------------------------------------------------


def _value_sort_key(value_id: Optional[bytes]) -> tuple[int, bytes]:
    return (0, b"") if value_id is None else (1, value_id)


class _VoteSet:
    """The votes of one type in one round."""

    __slots__ = ("first", "by_value", "power", "first_power", "total")

    def __init__(self) -> None:
        self.first: dict[bytes, Vote] = {}  # validator -> its first vote
        self.by_value: dict[Optional[bytes], dict[bytes, Vote]] = {}  # counted votes per value
        self.power: dict[Optional[bytes], int] = {}  # counted power per value
        self.first_power: dict[Optional[bytes], int] = {}  # power of first votes per value
        self.total = 0  # power of validators that voted at all

    def counted(self, validator: bytes, value_id: Optional[bytes]) -> bool:
        return validator in self.by_value.get(value_id, {})

    def _count(self, vote: Vote, power: int) -> None:
        self.by_value.setdefault(vote.value_id, {})[vote.validator] = vote
        self.power[vote.value_id] = self.power.get(vote.value_id, 0) + power

    def add_first(self, vote: Vote, power: int) -> None:
        self.first[vote.validator] = vote
        self.first_power[vote.value_id] = self.first_power.get(vote.value_id, 0) + power
        self.total += power
        self._count(vote, power)

    def add_conflicting(self, vote: Vote, power: int) -> None:
        self._count(vote, power)

    def retain(self, keep: Callable[[Optional[bytes]], bool], power_of: Callable[[bytes], int]) -> None:
        """Forget every vote for a value that ``keep`` rejects (pruning)."""
        self.by_value = {value_id: votes for value_id, votes in self.by_value.items() if keep(value_id)}
        self.power = {value_id: self.power[value_id] for value_id in self.by_value}
        self.first = {validator: vote for validator, vote in self.first.items() if vote.value_id in self.by_value}
        self.first_power = {}
        self.total = 0
        for validator, vote in self.first.items():
            power = power_of(validator)
            self.first_power[vote.value_id] = self.first_power.get(vote.value_id, 0) + power
            self.total += power


class _StoredProposal:
    __slots__ = ("proposal", "value_id", "valid")

    def __init__(self, proposal: Proposal, value_id: bytes) -> None:
        self.proposal = proposal
        self.value_id = value_id
        self.valid: Optional[bool] = None  # result of validate_value, computed when needed


class _RoundState:
    __slots__ = ("proposals", "prevotes", "precommits", "prevote_timeout", "precommit_timeout", "polka_seen")

    def __init__(self) -> None:
        self.proposals: dict[bytes, _StoredProposal] = {}  # value id -> proposal, in arrival order
        self.prevotes = _VoteSet()
        self.precommits = _VoteSet()
        self.prevote_timeout = False  # [L34] fired
        self.precommit_timeout = False  # [L47] fired
        self.polka_seen = False  # [L36] fired

    def votes(self, vote_type: str) -> _VoteSet:
        return self.prevotes if vote_type == PREVOTE else self.precommits

    def empty(self) -> bool:
        return not (self.proposals or self.prevotes.by_value or self.precommits.by_value)


def sign_digest(tag: str, sign_bytes: bytes) -> bytes:
    """The digest a :class:`SignGuard` records for a message signed under ``tag``."""
    return tagged_hash("medivote/consensus/sign-digest", tag.encode("utf-8"), sign_bytes)


# -- the state machine ---------------------------------------------------------


class ConsensusCore:
    """Tendermint consensus for one height.  See the module docstring."""

    def __init__(
        self,
        *,
        chain_id: str,
        height: int,
        validators: ValidatorSet,
        key: Optional[SigningKey],
        app: ConsensusApp,
        sign_guard: Optional[SignGuard] = None,
        timeouts: TimeoutConfig = TimeoutConfig(),
        max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES,
        max_round_lookahead: int = DEFAULT_MAX_ROUND_LOOKAHEAD,
        wal: Optional[WriteAheadLog] = None,
        max_round_lookbehind: Optional[int] = None,
    ) -> None:
        if not isinstance(chain_id, str) or not chain_id:
            raise ConsensusError("a chain id is required")
        if isinstance(height, bool) or not isinstance(height, int) or not 0 <= height <= MAX_HEIGHT:
            raise ConsensusError("height out of range")
        if not isinstance(validators, ValidatorSet):
            raise ConsensusError("a ValidatorSet is required")
        if key is not None and not isinstance(key, SigningKey):
            raise ConsensusError("key must be a SigningKey or None")
        if sign_guard is not None and not isinstance(sign_guard, SignGuard):
            raise ConsensusError("sign_guard must be a SignGuard or None")
        if not isinstance(timeouts, TimeoutConfig):
            raise ConsensusError("timeouts must be a TimeoutConfig")
        for bound in (max_value_bytes, max_round_lookahead):
            if isinstance(bound, bool) or not isinstance(bound, int) or bound < 1:
                raise ConsensusError("size and round limits must be positive integers")
        if wal is not None and not isinstance(wal, WriteAheadLog):
            raise ConsensusError("wal must be a WriteAheadLog or None")
        if max_round_lookbehind is not None and (
            isinstance(max_round_lookbehind, bool)
            or not isinstance(max_round_lookbehind, int)
            or max_round_lookbehind < 1
        ):
            raise ConsensusError("max_round_lookbehind must be a positive integer or None")

        self._chain_id = chain_id
        self._height = height
        self._validators = validators
        self._app = app
        self._timeouts = timeouts
        self._max_value_bytes = max_value_bytes
        self._lookahead = max_round_lookahead
        self._lookbehind = max_round_lookbehind
        self._quorum = validators.quorum_power
        self._fault_bound = validators.max_faulty_power
        # A key that is not in the validator set never signs: the node is an observer.
        self._key = key if key is not None and key.public_key in validators else None
        self._guard = sign_guard if sign_guard is not None else SignGuard(None)

        self._started = False
        self._round = -1
        self._step = _PROPOSE
        self._locked_round = -1
        self._locked_value: Optional[bytes] = None
        self._locked_id: Optional[bytes] = None  # None with locked_round >= 0: locked, value unknown
        self._valid_round = -1
        self._valid_value: Optional[bytes] = None
        self._valid_id: Optional[bytes] = None

        self._rounds: dict[int, _RoundState] = {}
        self._seen_round: dict[bytes, int] = {}  # validator -> highest round of a verified message
        self._highest_seen = -1
        self._commit_rounds: set[int] = set()  # rounds with a precommit quorum for a value
        self._timeouts_pending: set[tuple[int, str]] = set()
        self._evidence: list[DuplicateVoteEvidence] = []
        self._evidence_slots: set[tuple[bytes, int, str]] = set()
        self._proposal_evidence: list[DuplicateProposalEvidence] = []
        self._proposal_evidence_rounds: set[int] = set()
        self._evidence_count: dict[bytes, int] = {}
        self._decision: Optional[Decision] = None
        self._out: list[Action] = []

        # The write-ahead log.  An observer signs nothing and locks nothing that matters: no log.
        self._wal = wal if self._key is not None else None
        self._wal_ok = True  # False once an append failed: nothing is signed any more
        self._wal_buffer: list[WalRecord] = []  # records that go out with the next write
        self._wal_values: set[bytes] = set()  # ids of the values the log holds
        self._wal_proposals: set[tuple[int, bytes]] = set()  # (round, value id) of logged headers
        self._wal_polkas: set[tuple[int, bytes, bool]] = set()
        self._restored = False  # the log held state: start() continues instead of starting
        self._enter_round: Optional[int] = None  # start() begins this round afresh
        if self._wal is not None:
            assert self._key is not None
            self._restore(self._wal.begin(chain_id, height, self._key.public_key))

    # -- read-only views ---------------------------------------------------------

    @property
    def height(self) -> int:
        return self._height

    @property
    def round(self) -> int:
        """The current round, or ``-1`` before :meth:`start` (with a write-ahead log
        that held state: the round it will continue in)."""
        return self._round

    @property
    def step(self) -> str:
        return STEPS[self._step]

    @property
    def locked_round(self) -> int:
        return self._locked_round

    @property
    def locked_value(self) -> Optional[bytes]:
        return self._locked_value

    @property
    def valid_round(self) -> int:
        return self._valid_round

    @property
    def valid_value(self) -> Optional[bytes]:
        return self._valid_value

    @property
    def decided(self) -> Optional[Decision]:
        return self._decision

    @property
    def evidence(self) -> tuple[DuplicateVoteEvidence, ...]:
        return tuple(self._evidence)

    @property
    def proposal_evidence(self) -> tuple[DuplicateProposalEvidence, ...]:
        """Evidence of proposers that signed two different proposals for one round."""
        return tuple(self._proposal_evidence)

    @property
    def wal_failed(self) -> bool:
        """True once the write-ahead log could not be written: the core no longer signs."""
        return not self._wal_ok

    def messages(self) -> tuple[Message, ...]:
        """Every proposal and counted vote this core holds, in a deterministic order.

        This is what a gossip layer re-sends to peers that are behind.
        """
        out: list[Message] = []
        for round_ in sorted(self._rounds):
            state = self._rounds[round_]
            out.extend(stored.proposal for stored in state.proposals.values())
            for votes in (state.prevotes, state.precommits):
                for value_id in sorted(votes.by_value, key=_value_sort_key):
                    by_validator = votes.by_value[value_id]
                    out.extend(by_validator[validator] for validator in sorted(by_validator))
        return tuple(out)

    # -- entry points --------------------------------------------------------------

    def start(self) -> list[Action]:
        """[L10] Begin the height.  Messages received earlier are applied now.

        Normally this starts round 0.  With a write-ahead log that held state
        it continues in the logged round instead (module docstring, "Write-ahead
        log").  Without one, if the sign guard holds a record for this same
        height, this validator ran before and lost its memory, so:

        * it starts at the round after the last signed one, where nothing it
          signs can conflict with what it signed before; and
        * if it may have precommitted a value (which means it was locked on
          it), it treats itself as locked on an unknown value in that round:
          it prevotes only nil, or a value proposed with a proof-of-lock
          round that is not older than the forgotten lock [L28-29], until it
          sees a new quorum of prevotes itself.

        The module docstring argues under (b) why that is safe.
        """
        if self._started:
            return []
        self._started = True
        if self._wal is not None:
            if self._enter_round is not None:
                self._start_round(self._enter_round)
            elif self._restored:
                self._resume_round()
            else:
                self._start_round(0)
        else:
            first_round = 0
            last = self._guard.last
            if self._key is not None and last is not None and last.height == self._height:
                first_round = min(last.round + 1, MAX_ROUND)
                if last.step == PRECOMMIT and last.digest != self._vote_digest(PRECOMMIT, last.round, None):
                    self._locked_round = last.round
                else:
                    self._locked_round = last.round - 1  # no value was precommitted in last.round
            self._start_round(first_round)
        self._run()
        return self._flush()

    def on_proposal(self, proposal: Proposal) -> list[Action]:
        if self._accept_proposal(proposal):
            self._run()
        return self._flush()

    def on_vote(self, vote: Vote) -> list[Action]:
        if self._accept_vote(vote):
            self._run()
        return self._flush()

    def on_timeout(self, timeout: Timeout) -> list[Action]:
        """[L57-67] A timer scheduled by this core has expired."""
        if not self._started or self._decision is not None or not isinstance(timeout, Timeout):
            return []
        key = (timeout.round, timeout.step)
        if timeout.height != self._height or key not in self._timeouts_pending:
            return []  # for another height, never scheduled, or already delivered
        self._timeouts_pending.discard(key)
        if timeout.round == self._round:
            if timeout.step == PROPOSE and self._step == _PROPOSE:  # [L57-60]
                self._cast_vote(PREVOTE, None)
                self._step = _PREVOTE
            elif timeout.step == PREVOTE and self._step == _PREVOTE:  # [L61-64]
                self._cast_vote(PRECOMMIT, None)
                self._step = _PRECOMMIT
            elif timeout.step == PRECOMMIT and self._round < MAX_ROUND:  # [L65-67]
                self._start_round(self._round + 1)
        self._run()
        return self._flush()

    # -- message intake: nothing changes before every check has passed ----------------

    def _window_end(self) -> int:
        return max(self._round, 0) + self._lookahead

    def _far_behind(self, round_: int) -> bool:
        return self._lookbehind is not None and round_ < self._round - self._lookbehind

    def _note_round(self, validator: bytes, round_: int) -> None:
        if round_ > self._seen_round.get(validator, -1):
            self._seen_round[validator] = round_
            self._highest_seen = max(self._highest_seen, round_)

    def _evidence_room(self, validator: bytes) -> bool:
        return self._lookbehind is None or self._evidence_count.get(validator, 0) < MAX_EVIDENCE_PER_VALIDATOR

    def _accept_vote(self, vote: Vote) -> bool:
        """Verify and store ``vote``.  True iff state changed in a way rules may react to."""
        if not vote_well_formed(vote) or vote.height != self._height:
            return False
        power = self._validators.power_of(vote.validator)
        if power == 0:
            return False  # not a validator
        if vote.round > self._window_end():
            # Too far ahead to store; it still counts as a sighting for round skipping.
            if vote.round <= self._seen_round.get(vote.validator, -1):
                return False
            if not verify_vote(vote, self._chain_id):
                return False
            self._note_round(vote.validator, vote.round)
            return True
        if self._far_behind(vote.round) and not (
            vote.value_id is not None
            and (vote.type == PRECOMMIT or self._proof_wanted(vote.round, vote.value_id))
        ):
            return False  # pruned: nothing in a round that far back can use this vote
        state = self._rounds.get(vote.round)
        votes = state.votes(vote.type) if state is not None else None
        if votes is not None and votes.counted(vote.validator, vote.value_id):
            return False  # we already have this validator's vote for this value
        existing = votes.first.get(vote.validator) if votes is not None else None
        if votes is None or existing is None:
            if not verify_vote(vote, self._chain_id):
                return False
            votes = self._round_state(vote.round).votes(vote.type)
            votes.add_first(vote, power)
            self._note_round(vote.validator, vote.round)
            self._note_precommit_quorum(vote, votes)
            return True
        # A second, different vote in the same slot: equivocation.
        slot = (vote.validator, vote.round, vote.type)
        new_evidence = slot not in self._evidence_slots and self._evidence_room(vote.validator)
        admit = votes.first_power.get(vote.value_id, 0) > self._fault_bound
        if not new_evidence and not admit:
            return False
        if not verify_vote(vote, self._chain_id):
            return False
        if new_evidence:
            self._evidence_slots.add(slot)
            self._evidence.append(DuplicateVoteEvidence.of(existing, vote))
            self._evidence_count[vote.validator] = self._evidence_count.get(vote.validator, 0) + 1
        if not admit:
            return False
        votes.add_conflicting(vote, power)
        self._note_precommit_quorum(vote, votes)
        return True

    def _note_precommit_quorum(self, vote: Vote, votes: _VoteSet) -> None:
        if (
            vote.type == PRECOMMIT
            and vote.value_id is not None
            and votes.power.get(vote.value_id, 0) >= self._quorum
        ):
            self._commit_rounds.add(vote.round)

    def _accept_proposal(self, proposal: Proposal) -> bool:
        """Verify and store ``proposal``.  True iff state changed in a way rules may react to."""
        if self._decision is not None:
            return False
        if not proposal_well_formed(proposal, self._max_value_bytes):
            return False
        if proposal.height != self._height:
            return False
        if proposal.proposer != self._validators.proposer(self._height, proposal.round):
            return False  # only the proposer of a round may propose in it
        far = proposal.round > self._window_end()
        if far and proposal.round <= self._seen_round.get(proposal.proposer, -1):
            return False
        state = self._rounds.get(proposal.round)
        old = self._far_behind(proposal.round)
        if old and (state is None or not state.precommits.power):
            return False  # pruned: no value has precommits there, so nothing could be decided
        value_id = self._value_id(proposal.value)
        if value_id is None:
            return False  # malformed value: its signature cannot even be checked
        if state is not None:
            known = state.proposals.get(value_id)
            if known is not None:
                if known.proposal.valid_round != proposal.valid_round:
                    # the same value under another proof-of-lock round: a second signed proposal
                    self._note_second_proposal(known, proposal, value_id)
                return False  # duplicate
            if old and state.precommits.power.get(value_id, 0) <= self._fault_bound:
                return False  # pruned (see the module docstring)
            if len(state.proposals) >= MAX_PROPOSALS_PER_ROUND and not (
                state.prevotes.power.get(value_id, 0) >= self._quorum
                or state.precommits.power.get(value_id, 0) >= self._quorum
            ):
                return False  # an equivocating proposer cannot fill memory
        if not verify_proposal(proposal, self._chain_id, value_id, self._max_value_bytes):
            return False
        self._note_round(proposal.proposer, proposal.round)
        if not far:
            state = self._round_state(proposal.round)
            for earlier in state.proposals.values():
                self._record_proposal_evidence(earlier, proposal, value_id)
                break
            state.proposals[value_id] = _StoredProposal(proposal, value_id)
        return True

    def _note_second_proposal(self, known: _StoredProposal, proposal: Proposal, value_id: bytes) -> None:
        if proposal.round in self._proposal_evidence_rounds or not self._evidence_room(proposal.proposer):
            return
        if verify_proposal(proposal, self._chain_id, value_id, self._max_value_bytes):
            self._record_proposal_evidence(known, proposal, value_id)

    def _record_proposal_evidence(self, earlier: _StoredProposal, proposal: Proposal, value_id: bytes) -> None:
        """``earlier`` and ``proposal`` are verified, for one round, and say different things."""
        if proposal.round in self._proposal_evidence_rounds or not self._evidence_room(proposal.proposer):
            return
        self._proposal_evidence_rounds.add(proposal.round)
        self._proposal_evidence.append(
            DuplicateProposalEvidence.of(
                ProposalHeader.of(earlier.proposal, earlier.value_id), ProposalHeader.of(proposal, value_id)
            )
        )
        self._evidence_count[proposal.proposer] = self._evidence_count.get(proposal.proposer, 0) + 1

    # -- helpers ---------------------------------------------------------------------

    def _round_state(self, round_: int) -> _RoundState:
        state = self._rounds.get(round_)
        if state is None:
            state = self._rounds[round_] = _RoundState()
        return state

    def _flush(self) -> list[Action]:
        if self._wal_buffer:
            self._persist()  # nothing waits for these records, but they belong on disk
        out, self._out = self._out, []
        return out

    def _value_id(self, value: bytes) -> Optional[bytes]:
        """The application's id of ``value``, or ``None`` if it has none that can be used."""
        try:
            value_id = self._app.value_id(value)
        except _APP_REJECTS:
            return None
        if not isinstance(value_id, bytes) or len(value_id) != HASH_BYTES:
            return None
        return value_id

    def _is_valid(self, stored: _StoredProposal) -> bool:
        if stored.valid is None:
            try:
                stored.valid = bool(
                    self._app.validate_value(self._height, stored.proposal.round, stored.proposal.value)
                )
            except _APP_REJECTS:
                stored.valid = False
        return stored.valid

    def _schedule(self, step: str, round_: int) -> None:
        self._timeouts_pending.add((round_, step))
        self._out.append(
            ScheduleTimeout(Timeout(self._height, round_, step), self._timeouts.delay_ms(step, round_))
        )

    def _vote_digest(self, vote_type: str, round_: int, value_id: Optional[bytes]) -> bytes:
        return sign_digest(
            SIG_TAG_VOTE, vote_sign_bytes(self._chain_id, self._height, round_, vote_type, value_id)
        )

    def _may_sign(self, step: str, round_: int, tag: str, sign_bytes: bytes) -> bool:
        """Ask the sign guard; the record is durable before this returns True."""
        try:
            return self._guard.authorize(self._height, round_, step, sign_digest(tag, sign_bytes))
        except StorageError:
            return False  # the record could not be written, so the signature is not released

    def _persist(self, *records: WalRecord) -> bool:
        """Write the buffered records and ``records`` to the log.  True iff they are on disk
        (or there is no log).  After one failure nothing is written, or signed, again."""
        if self._wal is None:
            return True
        if not self._wal_ok:
            self._wal_buffer.clear()  # it will never be written: do not let it grow
            return False
        batch = self._wal_buffer + list(records)
        self._wal_buffer = []
        if not batch:
            return True
        try:
            self._wal.append(*batch)
        except StorageError:
            self._wal_ok = False
            return False
        return True

    def _log_proposal(self, stored: _StoredProposal) -> None:
        """Buffer the value and header of ``stored`` for the log, unless it holds them."""
        if self._wal is None:
            return
        key = (stored.proposal.round, stored.value_id)
        if key in self._wal_proposals:
            return
        if stored.value_id not in self._wal_values:
            self._wal_values.add(stored.value_id)
            self._wal_buffer.append(ValueLogged(stored.proposal.value))
        self._wal_proposals.add(key)
        self._wal_buffer.append(ProposalLogged(ProposalHeader.of(stored.proposal, stored.value_id)))

    def _cast_vote(self, vote_type: str, value_id: Optional[bytes]) -> None:
        """Sign, broadcast and count our own vote for the current round, if we may."""
        if self._key is None:
            return
        me = self._key.public_key
        votes = self._round_state(self._round).votes(vote_type)
        if me in votes.first:
            return  # a vote of ours for this slot is already out; never sign a second one
        if not self._wal_ok:
            return  # what we sign could not be logged: sign nothing
        sign_bytes = vote_sign_bytes(self._chain_id, self._height, self._round, vote_type, value_id)
        if not self._may_sign(vote_type, self._round, SIG_TAG_VOTE, sign_bytes):
            return
        vote = Vote(
            type=vote_type,
            height=self._height,
            round=self._round,
            value_id=value_id,
            validator=me,
            signature=self._key.sign(SIG_TAG_VOTE, sign_bytes),
        )
        if not self._persist(VoteSigned(vote)):
            return  # not in the log, so not released
        votes.add_first(vote, self._validators.power_of(me))
        self._note_precommit_quorum(vote, votes)
        self._out.append(Broadcast(vote))

    def _propose(self) -> bool:
        """[L14-19] Broadcast our proposal for the current round.  False if none went out."""
        assert self._key is not None
        state = self._round_state(self._round)
        if state.proposals:
            return False  # a proposal of ours for this round already exists; never sign another
        if not self._wal_ok:
            return False
        if self._valid_value is not None and self._valid_id is not None:
            value, value_id, valid_round = self._valid_value, self._valid_id, self._valid_round
        else:
            value = self._app.make_value(self._height, self._round)
            if not isinstance(value, bytes) or len(value) > self._max_value_bytes:
                return False
            made_id = self._value_id(value)
            if made_id is None:
                return False
            value_id, valid_round = made_id, -1
        sign_bytes = proposal_sign_bytes(self._chain_id, self._height, self._round, value_id, valid_round)
        if not self._may_sign(PROPOSE, self._round, SIG_TAG_PROPOSAL, sign_bytes):
            return False
        proposal = Proposal(
            height=self._height,
            round=self._round,
            value=value,
            valid_round=valid_round,
            proposer=self._key.public_key,
            signature=self._key.sign(SIG_TAG_PROPOSAL, sign_bytes),
        )
        stored = _StoredProposal(proposal, value_id)
        self._log_proposal(stored)
        if not self._persist():
            return False  # not in the log, so not released
        state.proposals[value_id] = stored
        self._out.append(Broadcast(proposal))
        return True

    def _start_round(self, round_: int) -> None:
        """[L11-21] StartRound."""
        self._round = round_
        self._step = _PROPOSE
        self._round_state(round_)
        self._timeouts_pending = {entry for entry in self._timeouts_pending if entry[0] >= round_}
        self._prune()
        self._persist(RoundEntered(round_))  # on disk before anything is signed in this round
        self._open_round()

    def _open_round(self) -> None:
        """[L14-21] Propose, or wait for the proposal with a timer."""
        proposed = False
        if (
            self._key is not None
            and self._validators.proposer(self._height, self._round) == self._key.public_key
        ):
            proposed = self._propose()
        if not proposed:
            # Also when we are the proposer but could not propose: never wait without a timer.
            self._schedule(PROPOSE, self._round)

    def _lock_permits(self, value_id: bytes, valid_round: int) -> bool:
        """The locking rule of [L23] (``valid_round == -1``) and [L29]."""
        if self._locked_round == -1:
            return True
        if valid_round >= 0 and self._locked_round <= valid_round:
            return True
        return self._locked_id is not None and self._locked_id == value_id

    def _prevote_quorum(self, round_: int, value_id: Optional[bytes]) -> bool:
        state = self._rounds.get(round_)
        return state is not None and state.prevotes.power.get(value_id, 0) >= self._quorum

    # -- pruning -----------------------------------------------------------------------

    def _proof_wanted(self, round_: int, value_id: bytes) -> bool:
        """Is a quorum of prevotes for ``value_id`` in ``round_`` a proof of lock in use?"""
        if (round_, value_id) in ((self._locked_round, self._locked_id), (self._valid_round, self._valid_id)):
            return True
        assert self._lookbehind is not None
        for near in range(max(self._round - self._lookbehind, 0), self._window_end() + 1):
            state = self._rounds.get(near)
            if state is not None:
                for stored in state.proposals.values():
                    if stored.proposal.valid_round == round_ and stored.value_id == value_id:
                        return True
        return False

    def _prune(self) -> None:
        """Cut the rounds that are far behind down to what the module docstring lists."""
        if self._lookbehind is None:
            return
        own = ((self._locked_round, self._locked_id), (self._valid_round, self._valid_id))
        power_of = self._validators.power_of
        for round_ in [r for r in self._rounds if self._far_behind(r)]:
            state = self._rounds[round_]
            wanted = {value_id for value_id in state.prevotes.by_value if value_id is not None}
            wanted = {value_id for value_id in wanted if self._proof_wanted(round_, value_id)}
            state.prevotes.retain(lambda value_id: value_id in wanted, power_of)
            state.precommits.retain(lambda value_id: value_id is not None, power_of)
            backing = state.precommits.power
            state.proposals = {
                value_id: stored
                for value_id, stored in state.proposals.items()
                if backing.get(value_id, 0) > self._fault_bound or (round_, value_id) in own
            }
            if state.empty():
                del self._rounds[round_]

    # -- the write-ahead log: replay ----------------------------------------------------

    def _restore_vote(self, vote: Vote) -> None:
        power = self._validators.power_of(vote.validator)
        if vote.height != self._height or power == 0 or not verify_vote(vote, self._chain_id):
            raise StorageError("the write-ahead log holds a vote that does not verify")
        votes = self._round_state(vote.round).votes(vote.type)
        if votes.counted(vote.validator, vote.value_id):
            return
        if vote.validator in votes.first:
            votes.add_conflicting(vote, power)
        else:
            votes.add_first(vote, power)
        self._note_precommit_quorum(vote, votes)

    def _restore(self, records: tuple[WalRecord, ...]) -> None:
        """Rebuild this validator's own state from its log.  Raises :class:`StorageError`
        if the log does not verify or contradicts itself or the sign guard."""
        assert self._key is not None
        me = self._key.public_key
        values: dict[bytes, bytes] = {}
        signed: dict[tuple[int, int], bytes] = {}  # (round, step) -> digest of what we signed there
        polkas: dict[int, PolkaSeen] = {}
        round_ = -1
        for record in records:
            if isinstance(record, UnknownLock):
                if record.round >= self._locked_round:
                    self._locked_round, self._locked_id, self._locked_value = record.round, None, None
                continue
            if isinstance(record, ValueLogged):
                value_id = self._value_id(record.value) if len(record.value) <= self._max_value_bytes else None
                if value_id is None:
                    raise StorageError("the write-ahead log holds a value the application cannot name")
                values[value_id] = record.value
                self._wal_values.add(value_id)
                continue
            if isinstance(record, RoundEntered):
                if record.round <= round_:
                    raise StorageError("rounds do not increase in the write-ahead log")
                round_ = record.round
                continue
            # Everything else happens in the round that was entered last.
            if isinstance(record, ProposalLogged):
                header = record.header
                value = values.get(header.value_id)
                if (
                    value is None
                    or header.height != self._height
                    or header.round != round_
                    or header.proposer != self._validators.proposer(self._height, header.round)
                    or not verify_proposal_header(header, self._chain_id)
                ):
                    raise StorageError("the write-ahead log holds a proposal that does not verify")
                state = self._round_state(round_)
                if header.proposer == me:
                    if state.proposals:
                        raise StorageError("the write-ahead log holds two proposals of ours for one round")
                    signed[(round_, _PROPOSE)] = sign_digest(
                        SIG_TAG_PROPOSAL,
                        proposal_sign_bytes(
                            self._chain_id, self._height, round_, header.value_id, header.valid_round
                        ),
                    )
                state.proposals.setdefault(
                    header.value_id, _StoredProposal(header.with_value(value), header.value_id)
                )
                self._wal_proposals.add((round_, header.value_id))
            elif isinstance(record, VoteSigned):
                vote = record.vote
                if vote.validator != me or vote.round != round_:
                    raise StorageError("the write-ahead log holds a vote that is not ours or out of place")
                earlier = self._round_state(round_).votes(vote.type).first.get(me)
                if earlier is not None and earlier != vote:
                    raise StorageError("the write-ahead log holds two votes of ours for one slot")
                self._restore_vote(vote)
                signed[(round_, _STEP_INDEX[vote.type])] = self._vote_digest(vote.type, round_, vote.value_id)
            elif isinstance(record, PolkaSeen):
                state = self._round_state(round_)
                stored = state.proposals.get(record.value_id)
                if record.round != round_ or stored is None:
                    raise StorageError("the write-ahead log holds a quorum without its proposal")
                for vote in record.prevotes:
                    if (vote.type, vote.round, vote.value_id) != (PREVOTE, round_, record.value_id):
                        raise StorageError("the write-ahead log holds a quorum with a foreign vote")
                    self._restore_vote(vote)
                if state.prevotes.power.get(record.value_id, 0) < self._quorum:
                    raise StorageError("the write-ahead log holds a quorum that is none")
                self._valid_round, self._valid_id = round_, record.value_id
                self._valid_value = stored.proposal.value
                if record.locked:
                    self._locked_round, self._locked_id = round_, record.value_id
                    self._locked_value = stored.proposal.value
                polkas[round_] = record
                self._wal_polkas.add((round_, record.value_id, record.locked))
            else:  # pragma: no cover - record_from_obj returns nothing else
                raise StorageError("unknown write-ahead log record")
        if round_ >= 0:
            self._restored = True
            self._round = round_
            state = self._round_state(round_)
            if me in state.precommits.first:
                self._step = _PRECOMMIT
            elif me in state.prevotes.first:
                self._step = _PREVOTE
            polka = polkas.get(round_)
            # [L36] has fired in this round, unless the lock was logged and the precommit that
            # goes with it was not: then the rule fires again and completes it.
            state.polka_seen = polka is not None and (not polka.locked or me in state.precommits.first)
        self._reconcile_with_guard(signed, round_)
        self._prune()

    def _reconcile_with_guard(self, signed: dict[tuple[int, int], bytes], restored_round: int) -> None:
        """Compare the sign guard's record with the log (module docstring, "Write-ahead log")."""
        last = self._guard.last
        if last is None or last.height != self._height:
            return
        position = (last.round, _STEP_INDEX[last.step])
        logged = signed.get(position)
        if logged is not None:
            if logged != last.digest:
                raise StorageError("the sign guard and the write-ahead log disagree")
            return
        # The guard authorized a signature that the log does not hold: reason as without a log.
        # (Also when the log knows later signatures than this guard, which no crash explains.)
        value_precommit = last.step == PRECOMMIT and last.digest != self._vote_digest(
            PRECOMMIT, last.round, None
        )
        gap = last.round > restored_round  # whole rounds are missing from the log (or all of it)
        if gap:
            self._enter_round = min(last.round + 1, MAX_ROUND)
        if value_precommit:
            if (
                self._locked_id is not None
                and self._locked_round == last.round
                and last.digest == self._vote_digest(PRECOMMIT, last.round, self._locked_id)
            ):
                return  # the precommit of the very lock the log holds: nothing is unknown
            unknown = last.round
        elif gap:
            unknown = last.round - 1  # no value was precommitted in last.round
        else:
            return
        if unknown > self._locked_round or (
            value_precommit and unknown == self._locked_round and self._locked_id is not None
        ):
            self._locked_round, self._locked_id, self._locked_value = unknown, None, None
            self._wal_buffer.append(UnknownLock(unknown))

    def _resume_round(self) -> None:
        """Continue in the round the log left off in.  What we signed there goes out again:
        the crash may have come after it was written and before it was sent."""
        assert self._key is not None
        me = self._key.public_key
        state = self._round_state(self._round)
        proposer = self._validators.proposer(self._height, self._round) == me
        again: list[tuple[str, str, bytes, Message]] = []
        if proposer:
            for stored in state.proposals.values():
                header = stored.proposal
                sign_bytes = proposal_sign_bytes(
                    self._chain_id, self._height, self._round, stored.value_id, header.valid_round
                )
                again.append((PROPOSE, SIG_TAG_PROPOSAL, sign_bytes, header))
        for vote_type, votes in ((PREVOTE, state.prevotes), (PRECOMMIT, state.precommits)):
            vote = votes.first.get(me)
            if vote is not None:
                sign_bytes = vote_sign_bytes(self._chain_id, self._height, self._round, vote_type, vote.value_id)
                again.append((vote_type, SIG_TAG_VOTE, sign_bytes, vote))
        for step, tag, sign_bytes, message in again:
            # These were authorized before they were logged.  Asking again brings a guard that
            # does not remember (one kept in memory) up to date; its answer changes nothing.
            self._may_sign(step, self._round, tag, sign_bytes)
            self._out.append(Broadcast(message))
        if self._step == _PROPOSE:
            self._open_round()

    # -- the "upon" rules ------------------------------------------------------------

    def _run(self) -> None:
        """Fire enabled rules until none is enabled.  Every rule moves the state forward
        (a later step, a later round, a one-time flag or the decision), so this ends."""
        if not self._started:
            return
        while self._decision is None:
            if not (
                self._rule_decide()
                or self._rule_prevote()
                or self._rule_polka()
                or self._rule_nil_polka()
                or self._rule_prevote_timeout()
                or self._rule_precommit_timeout()
                or self._rule_skip_round()
            ):
                break

    def _rule_prevote(self) -> bool:
        """[L22-27] and [L28-33]: prevote on the proposal of the current round."""
        if self._step != _PROPOSE:
            return False
        for stored in self._rounds[self._round].proposals.values():
            valid_round = stored.proposal.valid_round
            if valid_round >= 0 and not self._prevote_quorum(valid_round, stored.value_id):
                continue  # [L28] needs the quorum of prevotes from valid_round first
            if self._lock_permits(stored.value_id, valid_round) and self._is_valid(stored):
                self._log_proposal(stored)  # goes to disk with the vote
                self._cast_vote(PREVOTE, stored.value_id)
            else:
                self._cast_vote(PREVOTE, None)
            self._step = _PREVOTE
            return True
        return False

    def _rule_polka(self) -> bool:
        """[L36-43]: a quorum of prevotes for the proposed value of the current round."""
        state = self._rounds[self._round]
        if self._step < _PREVOTE or state.polka_seen:
            return False
        for stored in state.proposals.values():
            if not self._prevote_quorum(self._round, stored.value_id) or not self._is_valid(stored):
                continue
            state.polka_seen = True
            locking = self._step == _PREVOTE
            self._log_polka(stored, state, locking)
            if locking:
                self._locked_value = stored.proposal.value
                self._locked_id = stored.value_id
                self._locked_round = self._round
                self._persist()  # the lock is on disk before the precommit is even signed
                self._cast_vote(PRECOMMIT, stored.value_id)
                self._step = _PRECOMMIT
            self._valid_value = stored.proposal.value
            self._valid_id = stored.value_id
            self._valid_round = self._round
            return True
        return False

    def _log_polka(self, stored: _StoredProposal, state: _RoundState, locking: bool) -> None:
        if self._wal is None:
            return
        key = (self._round, stored.value_id, locking)
        if key in self._wal_polkas:
            return  # the rule fires a second time after a restart: the log has this already
        self._wal_polkas.add(key)
        self._log_proposal(stored)
        prevotes = state.prevotes.by_value[stored.value_id]
        self._wal_buffer.append(
            PolkaSeen(
                round=self._round,
                value_id=stored.value_id,
                locked=locking,
                prevotes=tuple(prevotes[validator] for validator in sorted(prevotes)),
            )
        )

    def _rule_nil_polka(self) -> bool:
        """[L44-46]: a quorum of prevotes for nil."""
        if self._step != _PREVOTE or not self._prevote_quorum(self._round, None):
            return False
        self._cast_vote(PRECOMMIT, None)
        self._step = _PRECOMMIT
        return True

    def _rule_prevote_timeout(self) -> bool:
        """[L34-35]: a quorum of prevotes for anything, while waiting in the prevote step."""
        state = self._rounds[self._round]
        if self._step != _PREVOTE or state.prevote_timeout or state.prevotes.total < self._quorum:
            return False
        state.prevote_timeout = True
        self._schedule(PREVOTE, self._round)
        return True

    def _rule_precommit_timeout(self) -> bool:
        """[L47-48]: a quorum of precommits for anything in the current round."""
        state = self._rounds[self._round]
        if state.precommit_timeout or state.precommits.total < self._quorum:
            return False
        state.precommit_timeout = True
        self._schedule(PRECOMMIT, self._round)
        return True

    def _rule_decide(self) -> bool:
        """[L49-54]: a proposal and a quorum of precommits for it, in any round."""
        for round_ in sorted(self._commit_rounds):
            state = self._rounds.get(round_)
            if state is None:
                continue
            for stored in state.proposals.values():
                if state.precommits.power.get(stored.value_id, 0) < self._quorum:
                    continue
                if not self._is_valid(stored):  # [L50]
                    continue
                signers = state.precommits.by_value[stored.value_id]
                commit = Commit(
                    height=self._height,
                    round=round_,
                    block_hash=stored.value_id,
                    signatures=tuple(
                        CommitSig(validator, signers[validator].signature) for validator in sorted(signers)
                    ),
                )
                self._decision = Decision(self._height, round_, stored.proposal.value, commit)
                self._out.append(Decide(self._decision))
                return True
        return False

    def _rule_skip_round(self) -> bool:
        """[L55-56]: validators with more than the fault bound of power are in a later round."""
        if self._highest_seen <= self._round:
            return False
        power = 0
        sightings = sorted(
            ((round_, self._validators.power_of(validator)) for validator, round_ in self._seen_round.items()),
            reverse=True,
        )
        for round_, validator_power in sightings:
            if round_ <= self._round:
                break
            power += validator_power
            if power > self._fault_bound:
                self._start_round(round_)
                return True
        return False
