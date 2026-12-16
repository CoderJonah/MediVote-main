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
  one integer of state per validator.
* **Equivocation.**  A validator's first vote in a ``(round, type)`` slot is
  the one counted towards "any value" totals; a second, different vote is
  recorded as evidence.  The second vote is additionally counted towards the
  quorum *for its own value* only once that value already has first votes
  from more than the fault bound of power.  Algorithm 1 counts distinct
  senders per value, so this never counts more than the paper does; and
  without it a single equivocating validator can leave honest validators
  permanently unable to see a proof of lock that others acted on.
* **Bounded memory.**  Only rounds up to ``max_round_lookahead`` ahead of the
  current round are tracked, values are capped at ``max_value_bytes`` and at
  most :data:`MAX_PROPOSALS_PER_ROUND` proposals are kept per round (more only
  for a value that already has a quorum behind it).
* **Restart.**  If the sign guard shows that this validator already signed at
  this height, the core starts one round after the last signed round and
  assumes it may be locked on a value it no longer remembers (see
  :meth:`ConsensusCore.start`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Union

from ...codec import tagged_hash
from ...crypto.sigs import SigningKey
from ...errors import ConsensusError, StorageError
from ..commit import HASH_BYTES, PRECOMMIT, PREVOTE, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from ..validators import ValidatorSet
from .app import ConsensusApp
from .evidence import DuplicateVoteEvidence
from .messages import (
    DEFAULT_MAX_VALUE_BYTES,
    MAX_HEIGHT,
    MAX_ROUND,
    PROPOSE,
    SIG_TAG_PROPOSAL,
    STEPS,
    Message,
    Proposal,
    Vote,
    proposal_sign_bytes,
    proposal_well_formed,
    verify_proposal,
    verify_vote,
    vote_well_formed,
)
from .signguard import SignGuard

DEFAULT_MAX_ROUND_LOOKAHEAD = 16
MAX_PROPOSALS_PER_ROUND = 4

_STEP_INDEX = {step: index for index, step in enumerate(STEPS)}
_PROPOSE, _PREVOTE, _PRECOMMIT = 0, 1, 2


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

        self._chain_id = chain_id
        self._height = height
        self._validators = validators
        self._app = app
        self._timeouts = timeouts
        self._max_value_bytes = max_value_bytes
        self._lookahead = max_round_lookahead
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
        self._decision: Optional[Decision] = None
        self._out: list[Action] = []

    # -- read-only views ---------------------------------------------------------

    @property
    def height(self) -> int:
        return self._height

    @property
    def round(self) -> int:
        """The current round, or ``-1`` before :meth:`start`."""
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

        Normally this starts round 0.  If the sign guard holds a record for
        this same height, this validator ran before and lost its memory, so:

        * it starts at the round after the last signed one, where nothing it
          signs can conflict with what it signed before; and
        * if it may have precommitted a value (which means it was locked on
          it), it treats itself as locked on an unknown value in that round:
          it prevotes only nil, or a value proposed with a proof-of-lock
          round that is not older than the forgotten lock [L28-29], until it
          sees a new quorum of prevotes itself.
        """
        if self._started:
            return []
        self._started = True
        first_round = 0
        last = self._guard.last
        if self._key is not None and last is not None and last.height == self._height:
            first_round = min(last.round + 1, MAX_ROUND)
            nil_precommit = sign_digest(
                SIG_TAG_VOTE,
                vote_sign_bytes(self._chain_id, self._height, last.round, PRECOMMIT, None),
            )
            if last.step == PRECOMMIT and last.digest != nil_precommit:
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

    def _note_round(self, validator: bytes, round_: int) -> None:
        if round_ > self._seen_round.get(validator, -1):
            self._seen_round[validator] = round_
            self._highest_seen = max(self._highest_seen, round_)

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
        state = self._rounds.get(vote.round)
        votes = state.votes(vote.type) if state is not None else None
        existing = votes.first.get(vote.validator) if votes is not None else None
        if votes is None or existing is None:
            if not verify_vote(vote, self._chain_id):
                return False
            votes = self._round_state(vote.round).votes(vote.type)
            votes.add_first(vote, power)
            self._note_round(vote.validator, vote.round)
            self._note_precommit_quorum(vote, votes)
            return True
        if votes.counted(vote.validator, vote.value_id):
            return False  # we already have this validator's vote for this value
        # A second, different vote in the same slot: equivocation.
        slot = (vote.validator, vote.round, vote.type)
        new_evidence = slot not in self._evidence_slots
        admit = votes.first_power.get(vote.value_id, 0) > self._fault_bound
        if not new_evidence and not admit:
            return False
        if not verify_vote(vote, self._chain_id):
            return False
        if new_evidence:
            self._evidence_slots.add(slot)
            self._evidence.append(DuplicateVoteEvidence.of(existing, vote))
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
        value_id = self._app.value_id(proposal.value)
        if not isinstance(value_id, bytes) or len(value_id) != HASH_BYTES:
            return False  # malformed value: its signature cannot even be checked
        state = self._rounds.get(proposal.round)
        if state is not None:
            if value_id in state.proposals:
                return False  # duplicate
            if len(state.proposals) >= MAX_PROPOSALS_PER_ROUND and not (
                state.prevotes.power.get(value_id, 0) >= self._quorum
                or state.precommits.power.get(value_id, 0) >= self._quorum
            ):
                return False  # an equivocating proposer cannot fill memory
        if not verify_proposal(proposal, self._chain_id, value_id, self._max_value_bytes):
            return False
        self._note_round(proposal.proposer, proposal.round)
        if not far:
            self._round_state(proposal.round).proposals[value_id] = _StoredProposal(proposal, value_id)
        return True

    # -- helpers ---------------------------------------------------------------------

    def _round_state(self, round_: int) -> _RoundState:
        state = self._rounds.get(round_)
        if state is None:
            state = self._rounds[round_] = _RoundState()
        return state

    def _flush(self) -> list[Action]:
        out, self._out = self._out, []
        return out

    def _is_valid(self, stored: _StoredProposal) -> bool:
        if stored.valid is None:
            stored.valid = bool(
                self._app.validate_value(self._height, stored.proposal.round, stored.proposal.value)
            )
        return stored.valid

    def _schedule(self, step: str, round_: int) -> None:
        self._timeouts_pending.add((round_, step))
        self._out.append(
            ScheduleTimeout(Timeout(self._height, round_, step), self._timeouts.delay_ms(step, round_))
        )

    def _may_sign(self, step: str, round_: int, tag: str, sign_bytes: bytes) -> bool:
        """Ask the sign guard; the record is durable before this returns True."""
        try:
            return self._guard.authorize(self._height, round_, step, sign_digest(tag, sign_bytes))
        except StorageError:
            return False  # the record could not be written, so the signature is not released

    def _cast_vote(self, vote_type: str, value_id: Optional[bytes]) -> None:
        """Sign, broadcast and count our own vote for the current round, if we may."""
        if self._key is None:
            return
        me = self._key.public_key
        votes = self._round_state(self._round).votes(vote_type)
        if me in votes.first:
            return  # a vote of ours for this slot is already out; never sign a second one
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
        votes.add_first(vote, self._validators.power_of(me))
        self._note_precommit_quorum(vote, votes)
        self._out.append(Broadcast(vote))

    def _propose(self) -> bool:
        """[L14-19] Broadcast our proposal for the current round.  False if none went out."""
        assert self._key is not None
        state = self._round_state(self._round)
        if state.proposals:
            return False  # a proposal of ours for this round already exists; never sign another
        if self._valid_value is not None and self._valid_id is not None:
            value, value_id, valid_round = self._valid_value, self._valid_id, self._valid_round
        else:
            value = self._app.make_value(self._height, self._round)
            if not isinstance(value, bytes) or len(value) > self._max_value_bytes:
                return False
            made_id = self._app.value_id(value)
            if not isinstance(made_id, bytes) or len(made_id) != HASH_BYTES:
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
        state.proposals[value_id] = _StoredProposal(proposal, value_id)
        self._out.append(Broadcast(proposal))
        return True

    def _start_round(self, round_: int) -> None:
        """[L11-21] StartRound."""
        self._round = round_
        self._step = _PROPOSE
        self._round_state(round_)
        self._timeouts_pending = {entry for entry in self._timeouts_pending if entry[0] >= round_}
        proposed = False
        if self._key is not None and self._validators.proposer(self._height, round_) == self._key.public_key:
            proposed = self._propose()
        if not proposed:
            # Also when we are the proposer but could not propose: never wait without a timer.
            self._schedule(PROPOSE, round_)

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
            if self._step == _PREVOTE:
                self._locked_value = stored.proposal.value
                self._locked_id = stored.value_id
                self._locked_round = self._round
                self._cast_vote(PRECOMMIT, stored.value_id)
                self._step = _PRECOMMIT
            self._valid_value = stored.proposal.value
            self._valid_id = stored.value_id
            self._valid_round = self._round
            return True
        return False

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
            state = self._rounds[round_]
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
