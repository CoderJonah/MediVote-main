"""A deterministic discrete-event simulator for the consensus core.

Test support, not production code: it uses :mod:`random` (seeded) to drive the
network, which is fine for a simulation and would be wrong for secrets.

``Simulation`` runs ``n`` validators on a virtual clock in whole milliseconds:

* Honest validators are real :class:`ConsensusCore` instances.  Their
  broadcasts go through a network that delays every message by a random
  amount (which also reorders them) and, until ``stable_at_ms``, may drop or
  duplicate them.  Partitions block messages between groups until they heal.
* A gossip layer, as a real node would have, periodically re-sends to each
  connected peer the messages that peer does not hold yet
  (``ConsensusCore.messages``).  Tendermint's liveness argument assumes
  exactly this: what one correct process has received, all eventually receive.
* Byzantine validators are scripted :class:`Adversary` objects that hold real
  validator keys and may send anything to anyone.
* Honest validators can crash and restart; with ``guard_dir`` each has a
  persistent :class:`SignGuard`, otherwise a restart forgets what was signed.
  With ``wal_dir`` each also has a :class:`WriteAheadLog`, so a restart
  continues where the validator stopped.  A crash can be scheduled to happen
  in the middle of a step (``mid_step=True``): the node then dies while it is
  handing out the actions of its next step, after everything was written to
  disk and before some or all of it was sent.
* ``step_hook``, if set, is called after every event, which is how the tests
  assert agreement at every step and not only at the end.

The same seed and configuration always produce the same run.
"""

from __future__ import annotations

import hashlib
import heapq
import os
import random
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

from ...codec import tagged_hash
from ...crypto.sigs import SigningKey
from ..commit import PRECOMMIT, PREVOTE, verify_commit
from ..validators import Validator, ValidatorSet
from .core import (
    DEFAULT_MAX_ROUND_LOOKAHEAD,
    Action,
    Broadcast,
    ConsensusCore,
    Decide,
    Decision,
    ScheduleTimeout,
    Timeout,
    TimeoutConfig,
)
from .messages import DEFAULT_MAX_VALUE_BYTES, Message, Proposal, Vote, sign_proposal, sign_vote
from .signguard import SignGuard
from .wal import WriteAheadLog

CORE_OPTIONS = ("max_value_bytes", "max_round_lookahead", "max_round_lookbehind")

SIM_TIMEOUTS = TimeoutConfig(propose_ms=200, prevote_ms=100, precommit_ms=100, delta_ms=50)


# -- the application -----------------------------------------------------------


class SimApp:
    """Values are byte strings starting ``blk:``; only ``blk:ok:`` values are valid."""

    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.made = 0
        self.validated: list[tuple[int, int, bytes, bool]] = []

    def make_value(self, height: int, round_: int) -> bytes:
        self.made += 1  # a new block every time, also after a restart
        return b"blk:ok:%s:%d:%d:%d" % (self.tag.encode(), height, round_, self.made)

    def value_id(self, value: bytes) -> Optional[bytes]:
        if not isinstance(value, bytes) or not value.startswith(b"blk:"):
            return None
        return tagged_hash("medivote/sim/value", value)

    def validate_value(self, height: int, round_: int, value: bytes) -> bool:
        valid = value.startswith(b"blk:ok:")
        self.validated.append((height, round_, value, valid))
        return valid


# -- the network ---------------------------------------------------------------


@dataclass(frozen=True)
class Partition:
    """From ``start_ms`` until ``heal_ms`` nodes in different groups cannot talk.
    A node that is in no group can talk to everyone (a bridge)."""

    groups: tuple[frozenset[int], ...]
    start_ms: int
    heal_ms: int

    def blocks(self, a: int, b: int, now: int) -> bool:
        if not self.start_ms <= now < self.heal_ms:
            return False
        side_a = [i for i, group in enumerate(self.groups) if a in group]
        side_b = [i for i, group in enumerate(self.groups) if b in group]
        return bool(side_a) and bool(side_b) and side_a != side_b


@dataclass(frozen=True)
class NetworkConfig:
    min_delay_ms: int = 1
    max_delay_ms: int = 30  # once stable
    stable_at_ms: int = 0  # before this: longer delays, drops and duplicates
    chaos_max_delay_ms: int = 0  # 0: the same as max_delay_ms
    drop_permille: int = 0
    duplicate_permille: int = 0
    partitions: tuple[Partition, ...] = ()
    gossip_interval_ms: int = 100  # 0 switches the gossip layer off


# -- adversaries ---------------------------------------------------------------


class AdversaryContext:
    """What a Byzantine validator can see and do."""

    def __init__(self, sim: "Simulation", index: int) -> None:
        self._sim = sim
        self.index = index
        self.key = sim.keys[index]
        self.chain_id = sim.chain_id
        self.height = sim.height
        self.validators = sim.validators
        self.app = SimApp(f"byz{index}")
        self.rng = random.Random(f"adversary:{sim.seed}:{index}")
        self.peers = [i for i in range(sim.n) if i != index]
        self.honest_peers = [i for i in range(sim.n) if i not in sim.byzantine]

    def now(self) -> int:
        return self._sim.now

    def is_proposer(self, round_: int) -> bool:
        return self.validators.proposer(self.height, round_) == self.key.public_key

    def vote(self, vote_type: str, round_: int, value_id: Optional[bytes]) -> Vote:
        return sign_vote(self.key, self.chain_id, vote_type, self.height, round_, value_id)

    def proposal(self, round_: int, value: bytes, valid_round: int = -1, value_id: Optional[bytes] = None) -> Proposal:
        real_id = value_id or self.app.value_id(value) or bytes(32)
        return sign_proposal(self.key, self.chain_id, self.height, round_, value, real_id, valid_round)

    def send(self, dst: int, message: Message) -> None:
        self._sim.send_from_adversary(self.index, dst, message)

    def broadcast(self, message: Message) -> None:
        for dst in self.peers:
            self.send(dst, message)

    def split(self, round_: int) -> tuple[list[int], list[int]]:
        """Two halves of the honest validators; the same for every adversary in a run."""
        order = sorted(self.honest_peers)
        random.Random(f"split:{self._sim.seed}:{round_}").shuffle(order)
        half = (len(order) + 1) // 2
        return order[:half], order[half:]


class Adversary:
    """Base class: a Byzantine validator that stays silent."""

    ctx: AdversaryContext

    def bind(self, ctx: AdversaryContext) -> None:
        self.ctx = ctx

    def on_start(self) -> None:
        pass

    def on_message(self, src: int, message: Message) -> None:
        pass

    def on_plan(self, round_: int) -> None:
        pass


class Silent(Adversary):
    """Never sends anything (a crashed validator, or a proposer that withholds)."""


@dataclass(frozen=True)
class SplitPlan:
    """Tell ``group_a`` about ``id_a`` and ``group_b`` about ``id_b``."""

    group_a: tuple[int, ...]
    group_b: tuple[int, ...]
    id_a: Optional[bytes]
    id_b: Optional[bytes]


class Coalition:
    """Byzantine validators that coordinate out of band."""

    def __init__(self) -> None:
        self.members: list[Adversary] = []
        self.plans: dict[int, SplitPlan] = {}

    def join(self, member: Adversary) -> None:
        self.members.append(member)

    def publish(self, round_: int, plan: SplitPlan, author: Adversary) -> None:
        self.plans[round_] = plan
        for member in self.members:
            if member is not author:
                member.on_plan(round_)


def _vote_split(
    ctx: AdversaryContext, round_: int, plan: SplitPlan, vote_types: Sequence[str] = (PREVOTE, PRECOMMIT)
) -> None:
    for group, value_id in ((plan.group_a, plan.id_a), (plan.group_b, plan.id_b)):
        for dst in group:
            for vote_type in vote_types:
                ctx.send(dst, ctx.vote(vote_type, round_, value_id))


class EquivocatingProposer(Adversary):
    """When it is the proposer, sends one value to half of the honest validators and a
    different one to the rest, and backs each with its votes of the given types."""

    def __init__(
        self, coalition: Optional[Coalition] = None, vote_types: Sequence[str] = (PREVOTE, PRECOMMIT)
    ) -> None:
        self.coalition = coalition
        self.vote_types = tuple(vote_types)
        self._done: set[int] = set()
        if coalition is not None:
            coalition.join(self)

    def on_start(self) -> None:
        self._consider(0)

    def on_message(self, src: int, message: Message) -> None:
        self._consider(message.round)

    def _consider(self, round_: int) -> None:
        for candidate in (round_, round_ + 1):
            if candidate not in self._done and self.ctx.is_proposer(candidate):
                self._done.add(candidate)
                self._equivocate(candidate)

    def _equivocate(self, round_: int) -> None:
        ctx = self.ctx
        value_a = b"blk:ok:split-a:%d:%d" % (ctx.index, round_)
        value_b = b"blk:ok:split-b:%d:%d" % (ctx.index, round_)
        group_a, group_b = ctx.split(round_)
        for dst in group_a:
            ctx.send(dst, ctx.proposal(round_, value_a))
        for dst in group_b:
            ctx.send(dst, ctx.proposal(round_, value_b))
        plan = SplitPlan(tuple(group_a), tuple(group_b), ctx.app.value_id(value_a), ctx.app.value_id(value_b))
        _vote_split(ctx, round_, plan, self.vote_types)
        if self.coalition is not None:
            self.coalition.publish(round_, plan, self)


class EquivocatingVoter(Adversary):
    """Prevotes and precommits one value to half of the honest validators and another
    value (or nil) to the rest.  In a coalition it follows the proposer's split."""

    def __init__(self, coalition: Optional[Coalition] = None) -> None:
        self.coalition = coalition
        self._done: set[int] = set()
        if coalition is not None:
            coalition.join(self)

    def on_plan(self, round_: int) -> None:
        assert self.coalition is not None
        if round_ not in self._done:
            self._done.add(round_)
            _vote_split(self.ctx, round_, self.coalition.plans[round_])

    def on_message(self, src: int, message: Message) -> None:
        ctx, round_ = self.ctx, message.round
        if round_ in self._done:
            return
        if self.coalition is not None and round_ in self.coalition.plans:
            self.on_plan(round_)
            return
        value_id = ctx.app.value_id(message.value) if isinstance(message, Proposal) else message.value_id
        if value_id is None:
            return  # wait until a value is on the table
        self._done.add(round_)
        other = ctx.rng.choice([None, ctx.app.value_id(b"blk:ok:other:%d:%d" % (ctx.index, round_))])
        group_a, group_b = ctx.split(round_)
        _vote_split(ctx, round_, SplitPlan(tuple(group_a), tuple(group_b), value_id, other))


class InvalidVoter(Adversary):
    """Prevotes and precommits, in every round it hears of, for a value that fails validation."""

    def __init__(self) -> None:
        self._done: set[int] = set()

    def on_start(self) -> None:
        self._act(0)

    def on_message(self, src: int, message: Message) -> None:
        self._act(message.round)

    def _act(self, round_: int) -> None:
        if round_ in self._done:
            return
        self._done.add(round_)
        bad_id = self.ctx.app.value_id(b"blk:bad:%d:%d" % (self.ctx.index, round_))
        self.ctx.broadcast(self.ctx.vote(PREVOTE, round_, bad_id))
        self.ctx.broadcast(self.ctx.vote(PRECOMMIT, round_, bad_id))


class InvalidProposer(Adversary):
    """When it is the proposer, proposes a value that fails validation (and one that is
    not even well formed), and votes for it."""

    def __init__(self) -> None:
        self._done: set[int] = set()

    def on_start(self) -> None:
        self._consider(0)

    def on_message(self, src: int, message: Message) -> None:
        self._consider(message.round)

    def _consider(self, round_: int) -> None:
        ctx = self.ctx
        for candidate in (round_, round_ + 1):
            if candidate in self._done or not ctx.is_proposer(candidate):
                continue
            self._done.add(candidate)
            bad = b"blk:bad:%d:%d" % (ctx.index, candidate)
            ctx.broadcast(ctx.proposal(candidate, b"garbage", value_id=hashlib.sha256(b"garbage").digest()))
            ctx.broadcast(ctx.proposal(candidate, bad))
            ctx.broadcast(ctx.vote(PREVOTE, candidate, ctx.app.value_id(bad)))
            ctx.broadcast(ctx.vote(PRECOMMIT, candidate, ctx.app.value_id(bad)))


class RandomAdversary(Adversary):
    """A fuzzer: answers what it sees with random, validly signed votes and proposals
    (any round near the current one, any known or invented value, any subset of peers)."""

    def __init__(self, intensity: int = 2) -> None:
        self.intensity = intensity
        self._values: dict[bytes, bytes] = {}
        self._ids: list[Optional[bytes]] = [None]

    def on_start(self) -> None:
        self._act(0)

    def on_message(self, src: int, message: Message) -> None:
        ctx = self.ctx
        if isinstance(message, Proposal):
            value_id = ctx.app.value_id(message.value)
            if value_id is not None and value_id not in self._values:
                self._values[value_id] = message.value
                self._ids.append(value_id)
        elif message.value_id is not None and message.value_id not in self._ids:
            self._ids.append(message.value_id)
        self._act(message.round)

    def _targets(self) -> list[int]:
        peers = self.ctx.peers
        return self.ctx.rng.sample(peers, self.ctx.rng.randint(0, len(peers)))

    def _act(self, seen_round: int) -> None:
        ctx, rng = self.ctx, self.ctx.rng
        for _ in range(rng.randint(0, self.intensity)):
            round_ = max(0, seen_round + rng.choice([-1, 0, 0, 0, 1, 1, 2]))
            choice = rng.randrange(10)
            if choice < 6:
                value_id = rng.choice(self._ids)
            elif choice < 8:
                value_id = ctx.app.value_id(b"blk:bad:%d" % rng.randrange(4))
            else:
                value_id = ctx.app.value_id(b"blk:ok:invented:%d" % rng.randrange(4))
            vote = ctx.vote(rng.choice([PREVOTE, PRECOMMIT]), round_, value_id)
            for dst in self._targets():
                ctx.send(dst, vote)
        for round_ in (seen_round, seen_round + 1):
            if ctx.is_proposer(round_) and rng.randrange(2):
                known = sorted(self._values.values())
                options = [b"blk:ok:fuzz:%d:%d:%d" % (ctx.index, round_, rng.randrange(3)), b"blk:bad:fuzz:%d" % round_]
                value = rng.choice(options + known)
                proposal = ctx.proposal(round_, value, valid_round=rng.randint(-1, round_ - 1))
                for dst in self._targets():
                    ctx.send(dst, proposal)


# -- the simulation --------------------------------------------------------------


@dataclass
class SimNode:
    index: int
    key: SigningKey
    app: SimApp
    core: Optional[ConsensusCore] = None
    adversary: Optional[Adversary] = None
    up: bool = True
    epoch: int = 0  # incremented by a crash, so timers of the dead incarnation are dropped
    decision: Optional[Decision] = None
    decided_at: Optional[int] = None
    sent: list[Message] = field(default_factory=list)  # everything this node ever broadcast
    wal: Optional[WriteAheadLog] = None
    crash_pending: bool = False  # dies while handing out the actions of its next step
    restarts: int = 0


_DELIVER, _TIMEOUT, _GOSSIP, _CRASH, _RESTART = range(5)


class Simulation:
    def __init__(
        self,
        n: int,
        *,
        seed: int = 0,
        powers: Optional[Sequence[int]] = None,
        byzantine: Optional[Mapping[int, Adversary]] = None,
        network: Optional[NetworkConfig] = None,
        timeouts: TimeoutConfig = SIM_TIMEOUTS,
        chain_id: str = "sim-chain",
        height: int = 1,
        guard_dir: Optional[str] = None,
        core_options: Optional[Mapping[str, int]] = None,
        wal_dir: Optional[str] = None,
    ) -> None:
        self.n = n
        self.seed = seed
        self.chain_id = chain_id
        self.height = height
        self.network = network or NetworkConfig()
        self.timeouts = timeouts
        self.guard_dir = guard_dir
        self.wal_dir = wal_dir
        self.core_options = dict(core_options or {})
        unknown = sorted(set(self.core_options) - set(CORE_OPTIONS))
        if unknown:
            raise TypeError(f"unknown core options: {unknown}")
        self.rng = random.Random(seed)
        self.keys = [
            SigningKey(hashlib.sha256(b"medivote-sim-key:%d:%d" % (seed, i)).digest()) for i in range(n)
        ]
        weights = list(powers) if powers is not None else [1] * n
        self.validators = ValidatorSet(
            [Validator(key.public_key, weights[i], f"sim{i}") for i, key in enumerate(self.keys)]
        )
        self._index = {key.public_key: i for i, key in enumerate(self.keys)}
        self.byzantine: dict[int, Adversary] = dict(byzantine or {})
        self.nodes = [SimNode(i, self.keys[i], SimApp(f"n{i}")) for i in range(n)]
        self.now = 0
        self.stats = {"sent": 0, "delivered": 0, "dropped": 0, "blocked": 0, "duplicated": 0, "gossiped": 0}
        self.decision_log: list[tuple[int, int, bytes]] = []  # (time, node, value id), every Decide
        # every crash: (time, node, died in the middle of a step, had decided, its locked round)
        self.crash_log: list[tuple[int, int, bool, bool, int]] = []
        self.drop_filter: Optional[Callable[[int, int, Message, int], bool]] = None
        self.step_hook: Optional[Callable[["Simulation"], None]] = None  # called after every event
        self._queue: list[tuple[int, int, int, tuple[object, ...]]] = []
        self._seq = 0
        self._lifecycle_pending = 0  # crashes and restarts that are scheduled but not done
        self._started = False

    # -- set-up ----------------------------------------------------------------------

    def proposer_index(self, round_: int) -> int:
        return self._index[self.validators.proposer(self.height, round_)]

    def power_of(self, indices: Sequence[int]) -> int:
        return sum(self.validators.power_of(self.keys[i].public_key) for i in indices)

    def corrupt(self, index: int, adversary: Adversary) -> None:
        """Make validator ``index`` Byzantine.  Only before the run starts."""
        assert not self._started
        self.byzantine[index] = adversary

    @property
    def honest(self) -> list[int]:
        return [i for i in range(self.n) if i not in self.byzantine]

    def schedule_crash(self, index: int, at_ms: int, *, mid_step: bool = False) -> None:
        """Honest validator ``index`` loses its memory at ``at_ms`` and stays down.

        With ``mid_step`` it dies during the first step after ``at_ms`` that produces
        actions: a random number of them (possibly none) are carried out, the rest are
        lost, although whatever they needed on disk is on disk.
        """
        self._lifecycle_pending += 1
        self._push(at_ms, _CRASH, (index, mid_step))

    def schedule_restart(self, index: int, at_ms: int) -> None:
        """A crashed validator comes back at ``at_ms`` with a new core (and its guard file, if any)."""
        self._lifecycle_pending += 1
        self._push(at_ms, _RESTART, (index,))

    def _new_core(self, index: int) -> ConsensusCore:
        node = self.nodes[index]
        guard = None
        if self.guard_dir is not None:
            guard = SignGuard(os.path.join(self.guard_dir, f"validator-{index}.json"))
        if node.wal is not None:
            node.wal.close()
            node.wal = None
        options = self.core_options
        max_value_bytes = options.get("max_value_bytes", DEFAULT_MAX_VALUE_BYTES)
        if self.wal_dir is not None:
            node.wal = WriteAheadLog(
                os.path.join(self.wal_dir, f"validator-{index}.wal"), max_value_bytes=max_value_bytes
            )
        return ConsensusCore(
            chain_id=self.chain_id,
            height=self.height,
            validators=self.validators,
            key=self.keys[index],
            app=node.app,
            sign_guard=guard,
            timeouts=self.timeouts,
            max_value_bytes=max_value_bytes,
            max_round_lookahead=options.get("max_round_lookahead", DEFAULT_MAX_ROUND_LOOKAHEAD),
            wal=node.wal,
            max_round_lookbehind=options.get("max_round_lookbehind"),
        )

    def close(self) -> None:
        """Close the write-ahead logs (their files stay)."""
        for node in self.nodes:
            if node.wal is not None:
                node.wal.close()
                node.wal = None

    def _start(self) -> None:
        self._started = True
        for index, adversary in sorted(self.byzantine.items()):
            self.nodes[index].adversary = adversary
            adversary.bind(AdversaryContext(self, index))
        for index in self.honest:
            self.nodes[index].core = self._new_core(index)
        if self.network.gossip_interval_ms > 0:
            self._push(self.network.gossip_interval_ms, _GOSSIP, ())
        for index in self.honest:
            core = self.nodes[index].core
            assert core is not None
            self._apply(index, core.start())
        for index in sorted(self.byzantine):
            self.byzantine[index].on_start()

    # -- the event loop ----------------------------------------------------------------

    def _push(self, at_ms: int, kind: int, payload: tuple[object, ...]) -> None:
        self._seq += 1
        heapq.heappush(self._queue, (at_ms, self._seq, kind, payload))

    def run(self, until_ms: int, *, stop_when_decided: bool = True) -> "Simulation":
        """Process events up to virtual time ``until_ms`` (or until every honest node decided)."""
        if not self._started:
            self._start()
        while self._queue:
            if stop_when_decided and self._lifecycle_pending == 0 and self.all_decided():
                break
            at_ms, _, kind, payload = self._queue[0]
            if at_ms > until_ms:
                self.now = until_ms
                break
            heapq.heappop(self._queue)
            self.now = at_ms
            if kind == _DELIVER:
                self._deliver(*payload)  # type: ignore[arg-type]
            elif kind == _TIMEOUT:
                self._fire(*payload)  # type: ignore[arg-type]
            elif kind == _GOSSIP:
                self._gossip()
            elif kind == _CRASH:
                self._crash(*payload)  # type: ignore[arg-type]
            else:
                self._restart(*payload)  # type: ignore[arg-type]
            if self.step_hook is not None:
                self.step_hook(self)
        return self

    def _apply(self, index: int, actions: list[Action]) -> None:
        node = self.nodes[index]
        if node.crash_pending and actions:
            # The node dies part of the way through carrying these out.
            carried_out = self.rng.randrange(len(actions))
            self._apply_actions(node, actions[:carried_out])
            self._kill(node)
            return
        self._apply_actions(node, actions)

    def _apply_actions(self, node: SimNode, actions: list[Action]) -> None:
        index = node.index
        for action in actions:
            if isinstance(action, Broadcast):
                node.sent.append(action.message)
                for dst in range(self.n):
                    if dst != index:
                        self._send(index, dst, action.message)
            elif isinstance(action, ScheduleTimeout):
                self._push(self.now + action.delay_ms, _TIMEOUT, (index, node.epoch, action.timeout))
            elif isinstance(action, Decide):
                node.decision = action.decision
                node.decided_at = self.now
                self.decision_log.append((self.now, index, action.decision.commit.block_hash))

    def _blocked(self, src: int, dst: int) -> bool:
        return any(partition.blocks(src, dst, self.now) for partition in self.network.partitions)

    def _send(self, src: int, dst: int, message: Message) -> None:
        net = self.network
        self.stats["sent"] += 1
        if self._blocked(src, dst):
            self.stats["blocked"] += 1
            return
        if self.drop_filter is not None and self.drop_filter(src, dst, message, self.now):
            self.stats["dropped"] += 1
            return
        chaos = self.now < net.stable_at_ms
        if chaos and net.drop_permille and self.rng.randrange(1000) < net.drop_permille:
            self.stats["dropped"] += 1
            return
        max_delay = net.chaos_max_delay_ms if chaos and net.chaos_max_delay_ms else net.max_delay_ms
        self._push(self.now + self.rng.randint(net.min_delay_ms, max_delay), _DELIVER, (dst, src, message))
        if chaos and net.duplicate_permille and self.rng.randrange(1000) < net.duplicate_permille:
            self.stats["duplicated"] += 1
            self._push(self.now + self.rng.randint(net.min_delay_ms, max_delay), _DELIVER, (dst, src, message))

    def send_from_adversary(self, src: int, dst: int, message: Message) -> None:
        assert src in self.byzantine and dst != src
        self._send(src, dst, message)

    def _deliver(self, dst: int, src: int, message: Message) -> None:
        if self._blocked(src, dst):
            self.stats["blocked"] += 1
            return
        node = self.nodes[dst]
        if node.adversary is not None:
            node.adversary.on_message(src, message)
            return
        if not node.up or node.core is None:
            self.stats["dropped"] += 1
            return
        self.stats["delivered"] += 1
        if isinstance(message, Proposal):
            self._apply(dst, node.core.on_proposal(message))
        else:
            self._apply(dst, node.core.on_vote(message))

    def _fire(self, index: int, epoch: int, timeout: Timeout) -> None:
        node = self.nodes[index]
        if node.up and node.core is not None and node.epoch == epoch:
            self._apply(index, node.core.on_timeout(timeout))

    def _gossip(self) -> None:
        """Every live honest node sends each connected peer what that peer does not hold."""
        live = [node for node in self.nodes if node.core is not None and node.up]
        held = {node.index: node.core.messages() for node in live if node.core is not None}
        have = {index: set(messages) for index, messages in held.items()}
        for src in live:
            for dst in live:
                if src.index == dst.index or self._blocked(src.index, dst.index):
                    continue
                missing = have[dst.index]
                for message in held[src.index]:
                    if message not in missing:
                        self.stats["gossiped"] += 1
                        self._send(src.index, dst.index, message)
        self._push(self.now + self.network.gossip_interval_ms, _GOSSIP, ())

    def _kill(self, node: SimNode) -> None:
        if node.core is not None:
            self.crash_log.append(
                (self.now, node.index, node.crash_pending, node.core.decided is not None, node.core.locked_round)
            )
        node.crash_pending = False
        node.up = False
        node.core = None  # everything in memory is lost
        node.epoch += 1
        if node.wal is not None:
            node.wal.close()
            node.wal = None

    def _crash(self, index: int, mid_step: bool = False) -> None:
        self._lifecycle_pending -= 1
        node = self.nodes[index]
        assert node.adversary is None
        if mid_step and node.up and node.core is not None and node.core.decided is None:
            node.crash_pending = True  # dies in _apply
            return
        self._kill(node)

    def _restart(self, index: int) -> None:
        self._lifecycle_pending -= 1
        node = self.nodes[index]
        if node.crash_pending:
            self._kill(node)  # it had nothing to say since; it dies now and comes back
        if node.up:
            return
        node.up = True
        node.restarts += 1
        node.core = self._new_core(index)
        self._apply(index, node.core.start())

    # -- results -------------------------------------------------------------------------

    def decisions(self) -> dict[int, Decision]:
        return {node.index: node.decision for node in self.nodes if node.decision is not None}

    def all_decided(self) -> bool:
        """Every honest node that is up has decided (and at least one is up)."""
        up = [node for node in self.nodes if node.adversary is None and node.up]
        return bool(up) and all(node.decision is not None for node in up)

    def decided_values(self) -> set[bytes]:
        """Distinct value ids decided by honest nodes.  More than one is a fork."""
        return {value_id for _, _, value_id in self.decision_log}

    def agreement(self) -> bool:
        return len(self.decided_values()) <= 1

    def commits_verify(self) -> bool:
        return all(
            verify_commit(decision.commit, self.validators, self.chain_id)
            and decision.commit.block_hash == self.nodes[index].app.value_id(decision.value)
            for index, decision in self.decisions().items()
        )

    def validity(self) -> bool:
        """Every decided value was validated, and found valid, by the node that decided it."""
        for index, decision in self.decisions().items():
            checks = [ok for _, _, value, ok in self.nodes[index].app.validated if value == decision.value]
            if not checks or not all(checks):
                return False
        return True

    def double_signs(self) -> list[tuple[Message, Message]]:
        """Pairs of conflicting messages signed by one honest validator (should be empty)."""
        conflicts: list[tuple[Message, Message]] = []
        for index in self.honest:
            slots: dict[tuple[str, int, int], Message] = {}
            for message in self.nodes[index].sent:
                kind = message.type if isinstance(message, Vote) else "proposal"
                previous = slots.setdefault((kind, message.height, message.round), message)
                if previous != message:
                    conflicts.append((previous, message))
        return conflicts

    def evidence_against(self) -> set[int]:
        """Validators that some honest node holds equivocation evidence against."""
        accused: set[int] = set()
        for node in self.nodes:
            if node.core is not None:
                accused.update(self._index[evidence.validator] for evidence in node.core.evidence)
        return accused

    def proposal_evidence_against(self) -> set[int]:
        """Validators that some honest node holds proposer-equivocation evidence against."""
        accused: set[int] = set()
        for node in self.nodes:
            if node.core is not None:
                accused.update(self._index[evidence.validator] for evidence in node.core.proposal_evidence)
        return accused

    def fingerprint(self) -> str:
        """A digest of what happened, to check that runs are reproducible."""
        h = hashlib.sha256()
        h.update(repr((self.now, sorted(self.stats.items()))).encode())
        for at_ms, index, value_id in self.decision_log:
            h.update(b"%d:%d:%s;" % (at_ms, index, value_id.hex().encode()))
        for node in self.nodes:
            h.update(b"%d:%d;" % (node.index, len(node.sent)))
        return h.hexdigest()
