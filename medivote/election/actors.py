"""The people of an election: what each one sends to the chain, built from the public record and their own key.

Four roles, one class each.  Every one talks to a node through a
:class:`~medivote.client.http.NodeClient` that holds the genesis document,
and can say what its next step is (``next_step``) without doing it.

    Administrator   creates an election from its definition
    Registrar       adds voters' keys (with their proofs of possession) and seals the roll
    Trustee         the key ceremony, its part of the ring seed, its decryption shares
    Voter           finds its ring, casts a ballot in the election's mode, checks it afterwards

Every step is safe to repeat
----------------------------
Before an actor sends anything it reads the chain and skips what is already
there, so running the same step twice (or after a crash) sends nothing
twice.  A :class:`Step` says what was done: ``sent`` (a transaction went into
a block in this call), ``waiting`` (nothing to do until someone else acts
or time passes) or ``done`` (this actor owes this election nothing more).

What an actor believes
----------------------
Everything an actor *acts on* is read through
:class:`~medivote.client.http.VerifiedState`: single state keys with a
Merkle proof under the state root of a block that a quorum of the genesis
validators committed.  A lying node can therefore not make

* a trustee check its shares against forged commitments (which would end in
  a complaint that publishes a good share), publish a part of the ring seed
  for a roll that was not sealed, or decrypt anything that is not a
  decryption base of a closed election (the bases are read from a state at
  or after the block that closed it);
* a voter seal a ranking to a key that is not the election's, or sign in a
  ring that is not theirs.

What a lying node *can* do is withhold: say that something is not on the
chain yet (the state tree proves presence only).  Then an actor waits, or
sends something the chain refuses; it never sends anything it would not
send to an honest node.  Two reads are the node's word because nothing
better exists: the list of the roll's keys when the registrar seals (a wrong
list gives a digest the chain refuses) and the hint for which ring holds a
voter's key (the ring itself is then verified).

A trustee's secrets
-------------------
A trustee's polynomial, the shares message it dealt and its final share
live in one file per election (:class:`Trustee`, ``state_path``): the
package's key file format (:mod:`medivote.crypto.keystore`: scrypt and
AES-256-GCM, written atomically with mode 0600), kind
:data:`TRUSTEE_STATE_KIND`.  The rules that keep a trustee from contradicting
itself:

* the file is written *before* anything derived from it is published;
* a file that exists is always used and its polynomial is never replaced;
* the commitment is a function of the file, so a restarted program
  publishes the same hash and the same commitment; the sealed shares are
  made once, stored in the file and sent again byte for byte;
* if the chain holds a hash or a commitment under this trustee's index that
  is not the file's, or holds a hash while the file is gone, the trustee
  stops with an error instead of publishing a second one;
* one program at a time: a step holds an exclusive lock (``flock`` on
  ``<state file>.lock``) from before it reads the file until after it has
  sent, so a second program started by mistake stops instead of dealing a
  second set of shares.

Nothing here prints or logs a secret, and no exception raised here carries
one: not a key, a password, a polynomial, a share or a salt, and not a
voter's ranking.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
from dataclasses import dataclass
from typing import Any, Iterator, Optional, Sequence

from ..chain.tx import Tx, unsigned_tx
from ..client.http import (
    DEFAULT_POLL_S,
    DEFAULT_WAIT_BLOCKS,
    DEFAULT_WAIT_S,
    NodeClient,
    TxLocation,
    TxRefused,
    VerifiedState,
)
from ..codec import canonical_bytes, canonical_loads
from ..crypto import keystore
from ..crypto.group import Point, base_mul
from ..crypto.sigs import SigningKey
from ..errors import CryptoError, EncodingError, MediVoteError, StorageError, ValidationError
from ..protocol import beacon
from ..protocol.ballot import RankedBallot
from ..protocol.decryption import make_batch
from ..protocol.dkg import DkgShares, TrusteeSession, verify_shares_msg
from ..protocol.election import MODE_ENCRYPTED_RANKING, ElectionConfig
from ..protocol.pairwise import PairwiseBallot
from ..protocol.roll import RollEntry, max_ring_members, roll_digest, roll_key_id, verify_possession
from ..protocol.voter import VoterKey, cast_ballot
from . import queries, schema, txs
from .handlers import election_tx_cost

__all__ = [
    "Administrator",
    "Registrar",
    "Step",
    "Trustee",
    "VoteCheck",
    "Voter",
    "ballot_cost",
    "check_chain_can_run",
    "decrypt_batch_size",
    "decrypt_share_cost",
    "ranking_from_names",
    "roll_add_size",
    "verified_result",
    "BACKUP_NOTICE",
    "ROLL_ADD_CHUNK",
    "STATE_VERSION",
    "TRUSTEE_STATE_KIND",
]

#: The ``kind`` of a trustee's state file.
TRUSTEE_STATE_KIND = "trustee-session"
STATE_VERSION = 1
#: Roll keys per ``roll_add`` transaction (the chain allows ``schema.MAX_ROLL_ADD``).
ROLL_ADD_CHUNK = 100

_STATE_KEYS = frozenset({"election_id", "index", "session", "shares", "version"})

#: What a trustee is told when its commitment hash goes onto the chain: from then on the state file
#: cannot be made again.  (A copy made at that moment is enough for every later step: the sealed
#: shares can be made again from the polynomial in it and the final share from the public ceremony.)
BACKUP_NOTICE = (
    "back up the state file now and keep its password: from here on this trustee cannot go on without it, "
    "and a new one cannot be made"
)

ROLE_ADMIN = "administrator"
ROLE_REGISTRAR = "registrar"
ROLE_TRUSTEE = "trustee"
ROLE_VOTER = "voter"

ACTION_NOTHING = "nothing"
ACTION_WAIT = "wait"


@dataclass(frozen=True)
class Step:
    """What an actor did, or (from ``next_step``) what it would do next.

    ``action`` is a transaction type (``dkg_commit``, ``roll_seal``, ...),
    ``"wait"`` or ``"nothing"``; ``detail`` one sentence for a person.
    ``sent`` is true when this call put a transaction into a block (then
    ``tx_id`` and ``height`` say which and where).  ``waiting``: nothing to
    do until someone else acts or time passes.  ``done``: this actor owes the
    election nothing more.
    """

    role: str
    action: str
    detail: str
    sent: bool = False
    tx_id: Optional[bytes] = None
    height: Optional[int] = None
    waiting: bool = False
    done: bool = False

    def to_obj(self) -> dict[str, Any]:
        """JSON-ready, with the transaction id in hex."""
        return {
            "action": self.action,
            "detail": self.detail,
            "done": self.done,
            "height": self.height,
            "role": self.role,
            "sent": self.sent,
            "tx_id": None if self.tx_id is None else self.tx_id.hex(),
            "waiting": self.waiting,
        }


@dataclass(frozen=True)
class VoteCheck:
    """What the chain says about one voter's ballot (:meth:`Voter.check`).  All of it verified.

    ``on_chain``: a ballot with this key's image was accepted, as number
    ``ballot_index`` in transaction ``tx_id``.  ``status`` is the election's
    stored status.  Once there is a result: ``ballots_in_result`` is its
    ballot count and ``included_in_result`` whether that count covers this
    ballot.  In ``encrypted_ranking`` mode, once the ballot was opened,
    ``spoiled`` says whether it opened to a ranking the election accepts,
    and ``matches`` (only when the caller gave the ranking it expects)
    whether it opened to exactly that ranking.  ``None`` means "not known
    yet" (or, for ``spoiled`` and ``matches``, "never public": ``pairwise``
    mode opens no single ballot).
    """

    on_chain: bool
    ballot_index: Optional[int]
    tx_id: Optional[bytes]
    status: str
    result_published: bool
    ballots_in_result: Optional[int]
    included_in_result: Optional[bool]
    spoiled: Optional[bool]
    matches: Optional[bool]

    def to_obj(self) -> dict[str, Any]:
        return {
            "ballot_index": self.ballot_index,
            "ballots_in_result": self.ballots_in_result,
            "included_in_result": self.included_in_result,
            "matches": self.matches,
            "on_chain": self.on_chain,
            "result_published": self.result_published,
            "spoiled": self.spoiled,
            "status": self.status,
            "tx_id": None if self.tx_id is None else self.tx_id.hex(),
        }


def ranking_from_names(config: ElectionConfig, names: Sequence[str]) -> tuple[int, ...]:
    """A ranking given as candidate names, best first, as candidate indices.

    The names must be candidates of the election, each at most once.  Whether
    a short ranking is allowed is the election's rule and is checked when
    the ballot is built.  The error does not repeat what was given.
    """
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    if isinstance(names, (str, bytes)) or not isinstance(names, Sequence):
        raise ValidationError("a ranking is a list of candidate names")
    position = {name: index for index, name in enumerate(config.candidates)}
    ranking: list[int] = []
    for name in names:
        if not isinstance(name, str) or name not in position:
            raise ValidationError("the ranking names someone who is not a candidate of this election")
        if position[name] in ranking:
            raise ValidationError("the ranking names a candidate twice")
        ranking.append(position[name])
    return tuple(ranking)


def verified_result(client: NodeClient, election_id: bytes) -> tuple[str, Optional[dict[str, Any]], Optional[dict[str, Any]]]:
    """``(stored status, result, failure)`` of an election, read with proofs.

    ``result`` is the stored result (docs/TRANSACTIONS.md, section 7) once
    the election is tallied, else ``None``; ``failure`` the failure record
    of a failed election.  Raises ``ValidationError`` for an election the
    node does not show.
    """
    eid = schema.check_id(election_id)
    view = client.verified_view()
    meta = queries.get_meta(view, eid)
    if meta is None:
        raise ValidationError("the node shows no such election")
    status = str(meta.get("status"))
    failure = meta.get("failure") if isinstance(meta.get("failure"), dict) else None
    result = None
    if status == schema.STATUS_TALLIED:
        view.min_height = _height(meta.get("finished_height"))
        result = queries.get_result(view, eid)
        if result is None:
            raise ValidationError("the node withholds the result of a tallied election; ask another node")
    return status, result, failure


class _Definition:
    """A read-only state that holds one election's definition and nothing else.

    It is what :func:`medivote.election.handlers.election_tx_cost` reads to
    price a transaction of that election, so the price worked out here is the
    chain's own arithmetic, not a copy of it.
    """

    __slots__ = ("_key", "_stored")

    def __init__(self, config: ElectionConfig) -> None:
        self._key = schema.k_config(config.election_id)
        self._stored = canonical_bytes(config.to_obj())

    def get(self, key: str) -> Any | None:
        return canonical_loads(self._stored) if key == self._key else None

    def has(self, key: str) -> bool:
        return key == self._key

    def iter_prefix(self, prefix: str) -> Iterator[tuple[str, Any]]:
        return iter(())


def _cost(config: ElectionConfig, tx_type: str, payload: dict[str, Any]) -> int:
    """The chain's price (``handlers.election_tx_cost``) for a transaction of this election with a payload of that shape."""
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    body = dict(payload, election_id=config.election_id.hex())
    return election_tx_cost(_Definition(config), unsigned_tx(config.chain_id, tx_type, body))


def roll_add_size(config: ElectionConfig, block_cost_limit: int) -> int:
    """How many roll entries the registrar of this election puts into one ``roll_add`` on a chain with that work limit.

    At most :data:`ROLL_ADD_CHUNK`, and no more than cost half of what a
    whole block may (one entry where half a block takes none but a whole
    block one).  ``ValidationError`` where one entry costs more than a block.
    """
    if not schema.is_int(block_cost_limit, 1, 10**12):
        raise ValidationError("a block's work limit is a positive integer")

    def price(entries: int) -> int:
        return _cost(config, schema.TX_ROLL_ADD, {"entries": [0] * entries})

    if price(1) > block_cost_limit:
        raise ValidationError(_too_costly("add a voter to the roll of this election", price(1), block_cost_limit, "fewer trustees"))
    size = 1
    while size < ROLL_ADD_CHUNK and price(size + 1) <= block_cost_limit // 2:
        size += 1
    return size


def _too_costly(what: str, cost: int, limit: int, otherwise: str) -> str:
    return (
        f"this chain cannot take the transactions that {what}: one costs {cost} units of work and a whole block may "
        f"cost {limit} (max_block_cost in the genesis document, or max_txs_per_block where that is not set). The "
        f"limit of a chain cannot be changed afterwards: run the election on a chain whose genesis document sets "
        f"max_block_cost to at least {2 * cost}, or define it with {otherwise}"
    )


def decrypt_share_cost(config: ElectionConfig, points: int) -> int:
    """What the chain counts a ``decrypt_share`` of ``points`` positions of this election towards a block's work limit.

    The number is ``handlers.election_tx_cost`` for such a transaction of
    this election, once its definition is in the committed state (which it is
    long before anything is decrypted).  It grows with ``points``.
    """
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    if not schema.is_int(points, 1, schema.CHUNK):
        raise ValidationError(f"a decryption batch holds 1 to {schema.CHUNK} positions")
    return _cost(config, schema.TX_DECRYPT_SHARE, {"batch": {"points": [0] * points}})


def decrypt_batch_size(config: ElectionConfig, block_cost_limit: int) -> int:
    """How many positions a trustee of this election puts into one ``decrypt_share`` on a chain with that work limit.

    The largest number (at most ``schema.CHUNK``) whose cost is no more than
    *half* of what a whole block may cost: such a transaction always fits a
    block together with other traffic, two trustees' batches fit one block,
    and a proposer never has to leave it out for long.  Where not even one
    position fits half a block but one fits a whole block, the answer is 1
    (such a batch needs a block almost to itself).  Where one position costs
    more than a whole block may, the chain can never take a decryption share
    of this election: ``ValidationError``, saying what would have to change.

    The answer depends only on the definition and the limit, so every trustee
    of an election cuts its batches at the same places.
    """
    if not schema.is_int(block_cost_limit, 1, 10**12):
        raise ValidationError("a block's work limit is a positive integer")
    one = decrypt_share_cost(config, 1)
    if one > block_cost_limit:
        raise ValidationError(
            f"this chain cannot take a decryption share of this election: a share for a single position costs {one} "
            f"units of work and a whole block may cost {block_cost_limit} (max_block_cost in the genesis document, or "
            f"max_txs_per_block where that is not set). The limit of a chain cannot be changed afterwards: run the "
            f"election on a chain whose genesis document sets max_block_cost to at least {2 * one}, or define it "
            f"with fewer trustees or a lower threshold"
        )
    budget = block_cost_limit // 2
    if one > budget:
        return 1
    low, high = 1, schema.CHUNK  # cost(low) <= budget; find the largest such number
    while low < high:
        middle = (low + high + 1) // 2
        if decrypt_share_cost(config, middle) <= budget:
            low = middle
        else:
            high = middle - 1
    return low


def ballot_cost(config: ElectionConfig) -> int:
    """What the chain counts the most expensive ballot of this election towards a block's work limit.

    That is a ballot signed in the largest ring the election can have
    (``roll.max_ring_members``), priced by ``handlers.election_tx_cost``.
    """
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    members = max_ring_members(config.ring_size)
    return _cost(config, schema.TX_BALLOT_CAST, {"ballot": {"signature": {"s": [0] * members}}})


def check_chain_can_run(config: ElectionConfig, block_cost_limit: int) -> None:
    """``ValidationError`` if a chain with that work limit could never take this election's transactions.

    A transaction that costs more than a whole block may is refused by every
    node, always.  What a transaction costs depends on how the election is
    defined: the key ceremony on the number of trustees and the threshold, a
    ballot on the ring (and in ``pairwise`` mode on the number of
    candidates), a decryption share on the threshold.  An election that
    fails this check could be created, perhaps set up and voted in, and then
    never be counted; so it is refused before it is created.

    Checked: every message of the key ceremony, a ``roll_add`` of one voter,
    the most expensive ballot, a decryption share for one position.  Not
    checked, because their cost grows with the roll, which does not exist
    yet: ``roll_seal`` (1 unit per 100 voters) and ``ring_seed_share`` (1
    unit per 80 voters).  On a chain with the default limit of 2,000 every
    election that ``ElectionConfig.validate`` accepts passes.
    """
    n, t = len(config.trustees), config.threshold
    ceremony = {
        schema.TX_DKG_PRECOMMIT: {},
        schema.TX_DKG_COMMIT: {"commitment": {"coefficients": [0] * t}},
        schema.TX_DKG_SHARES: {"shares": {"boxes": [0] * n}},
        schema.TX_DKG_COMPLAINT: {},
        schema.TX_DKG_READY: {},
    }
    if not schema.is_int(block_cost_limit, 1, 10**12):
        raise ValidationError("a block's work limit is a positive integer")
    cost, tx_type = max((_cost(config, tx_type, payload), tx_type) for tx_type, payload in ceremony.items())
    if cost > block_cost_limit:  # the dearest of them, so that the advice holds for all five
        raise ValidationError(
            _too_costly(f"make up the key ceremony of this election ({tx_type})", cost, block_cost_limit, "fewer trustees")
        )
    roll_add_size(config, block_cost_limit)
    decrypt_batch_size(config, block_cost_limit)
    most = ballot_cost(config)
    if most > block_cost_limit:
        raise ValidationError(
            f"this chain cannot take the ballots of this election: a ballot can cost {most} units of work and a "
            f"whole block may cost {block_cost_limit} (max_block_cost in the genesis document, or max_txs_per_block "
            f"where that is not set). The limit of a chain cannot be changed afterwards: run the election on a chain "
            f"whose genesis document sets max_block_cost to at least {2 * most}, or define it with fewer candidates "
            f"(in pairwise mode) or a smaller ring_size"
        )


def _cut(runs: Sequence[tuple[int, int]], size: int) -> list[tuple[int, int]]:
    """``runs`` (``(first, count)``, none across a chunk boundary) cut at every multiple of ``size`` within its chunk.

    The places to cut are fixed by ``size`` alone (counted from the start of
    each chunk), not by what is covered already: every trustee's batches
    cover the same ranges, which is what the chain's price for them assumes.
    """
    if not schema.is_int(size, 1, schema.CHUNK):
        raise ValidationError(f"a decryption batch holds 1 to {schema.CHUNK} positions")
    pieces: list[tuple[int, int]] = []
    for first, count in runs:
        end = first + count
        while first < end:
            offset = first % schema.CHUNK
            stop = min(end, first - offset + (offset // size + 1) * size)
            pieces.append((first, stop - first))
            first = stop
    return pieces


def _height(value: object) -> int:
    """A stored block height, or 0 for anything that is not one."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


class _Actor:
    """What the four roles share: a client with the genesis document, verified reads, sending and waiting."""

    role = ""

    def __init__(
        self,
        client: NodeClient,
        *,
        max_blocks: int = DEFAULT_WAIT_BLOCKS,
        timeout_s: float = DEFAULT_WAIT_S,
        poll_s: float = DEFAULT_POLL_S,
    ) -> None:
        if not isinstance(client, NodeClient) or client.genesis is None:
            raise ValidationError("an actor needs a NodeClient that holds the genesis document")
        self._client = client
        self._genesis = client.genesis
        self._chain_id = client.genesis.chain_id
        self._max_blocks = max_blocks
        self._timeout_s = timeout_s
        self._poll_s = poll_s

    def _view(self, min_height: int = 0) -> VerifiedState:
        return self._client.verified_view(min_height=min_height)

    def _election(self, view: VerifiedState, election_id: bytes) -> tuple[bytes, ElectionConfig, dict[str, Any]]:
        """The id, the definition and the mutable record of an election, both verified."""
        eid = schema.check_id(election_id)
        config = queries.get_config(view, eid)
        meta = queries.get_meta(view, eid)
        if config is None or meta is None:
            raise ValidationError("the node shows no such election on this chain")
        if config.chain_id != self._chain_id:
            raise ValidationError("the election is defined for another chain")
        return eid, config, meta

    def _send(self, tx: Tx) -> TxLocation:
        return self._client.submit_and_wait(
            tx, max_blocks=self._max_blocks, timeout_s=self._timeout_s, poll_s=self._poll_s
        )

    def _did(self, action: str, detail: str, where: TxLocation, *, done: bool = False) -> Step:
        return Step(self.role, action, detail, sent=True, tx_id=where.tx_id, height=where.height, done=done)

    def _nothing(self, detail: str, *, done: bool = True) -> Step:
        return Step(self.role, ACTION_NOTHING, detail, done=done)

    def _wait(self, detail: str) -> Step:
        return Step(self.role, ACTION_WAIT, detail, waiting=True)

    def _would(self, action: str, detail: str) -> Step:
        return Step(self.role, action, detail)


def _over(meta: dict[str, Any]) -> Optional[str]:
    """A sentence if the election is finished one way or the other, else ``None``."""
    status = meta.get("status")
    if status == schema.STATUS_FAILED:
        failure = meta.get("failure")
        reason = failure.get("reason") if isinstance(failure, dict) else None
        return f"the election has failed ({reason if isinstance(reason, str) else 'no reason recorded'})"
    if status == schema.STATUS_TALLIED:
        return "the election is tallied"
    return None


# -- the administrator -----------------------------------------------------------------


class Administrator(_Actor):
    """Creates elections.  ``key`` must be one of the chain's administrators (``genesis.admins``)."""

    role = ROLE_ADMIN

    def __init__(self, client: NodeClient, key: SigningKey, **waiting: Any) -> None:
        super().__init__(client, **waiting)
        if not isinstance(key, SigningKey):
            raise ValidationError("an administrator needs its signing key")
        if key.public_key not in self._genesis.admins:
            raise ValidationError("this key is not an administrator of the chain")
        self._key = key

    def _exists(self, config: ElectionConfig) -> bool:
        if not isinstance(config, ElectionConfig):
            raise ValidationError("not an election definition")
        config.validate()
        if config.chain_id != self._chain_id:
            raise ValidationError("the election is defined for another chain")
        if queries.get_config(self._view(), config.election_id) is not None:
            return True
        # Before it is created: an election whose decryption shares cost more than a block of this
        # chain may could be set up and voted in, and then never be counted.
        check_chain_can_run(config, self._genesis.params.block_cost_limit)
        return False

    def next_step(self, config: ElectionConfig) -> Step:
        """Whether :meth:`create` would send something."""
        if self._exists(config):
            return self._nothing("the election is on the chain")
        return self._would(schema.TX_ELECTION_CREATE, "would create the election")

    def create(self, config: ElectionConfig) -> Step:
        """Put the definition on the chain (``election_create``), unless it is there already."""
        if self._exists(config):
            return self._nothing("the election is on the chain already")
        where = self._send(txs.election_create(config, self._key))
        return self._did(schema.TX_ELECTION_CREATE, f"created the election in block {where.height}", where, done=True)


# -- the registrar ---------------------------------------------------------------------


class Registrar(_Actor):
    """Adds voters' keys to the roll and seals it.  ``key`` must be the election's ``registrar``."""

    role = ROLE_REGISTRAR

    def __init__(self, client: NodeClient, key: SigningKey, **waiting: Any) -> None:
        super().__init__(client, **waiting)
        if not isinstance(key, SigningKey):
            raise ValidationError("a registrar needs its signing key")
        self._key = key

    def _own(self, view: VerifiedState, election_id: bytes) -> tuple[bytes, ElectionConfig, dict[str, Any]]:
        eid, config, meta = self._election(view, election_id)
        if config.registrar != self._key.public_key:
            raise ValidationError("this key is not the registrar of the election")
        return eid, config, meta

    def _missing(self, view: VerifiedState, eid: bytes, entries: Sequence[RollEntry]) -> list[RollEntry]:
        """The entries that are not on the roll yet, each checked; ``ValidationError`` for one that never can be."""
        if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
            raise ValidationError("the entries are a list of roll entries")
        seen: dict[bytes, Point] = {}
        missing: list[RollEntry] = []
        for number, entry in enumerate(entries, start=1):
            if not isinstance(entry, RollEntry):
                raise ValidationError(f"entry {number} is not a roll entry")
            if not verify_possession(entry.public, entry.proof, eid):
                raise ValidationError(f"entry {number}: the proof of possession is not valid for this election")
            x = roll_key_id(entry.public)
            if x in seen:
                if seen[x] != entry.public:
                    raise ValidationError(f"entry {number} is the negation of an earlier entry")
                continue  # the same key twice in the list: once is enough
            seen[x] = entry.public
            stored = view.get(schema.k_roll(eid, x.hex()))
            if stored is None:
                missing.append(entry)
            elif stored != entry.public.to_hex():
                raise ValidationError(f"entry {number}: the negation of this key is on the roll")
        return missing

    def next_step(self, election_id: bytes, entries: Sequence[RollEntry] = ()) -> Step:
        """What the registrar would do next, given the entries it still wants on the roll."""
        view = self._view()
        eid, _, meta = self._own(view, election_id)
        over = _over(meta)
        if over is not None:
            return self._nothing(over)
        if meta["roll_sealed"]:
            return self._nothing("the roll is sealed")
        missing = self._missing(view, eid, entries)
        if missing:
            return self._would(schema.TX_ROLL_ADD, f"would add {len(missing)} key(s) to the roll")
        return self._would(schema.TX_ROLL_SEAL, f"would seal the roll of {int(meta['roll_count'])} key(s)")

    def add(self, election_id: bytes, entries: Sequence[RollEntry]) -> Step:
        """Add the entries that are not on the roll yet (``roll_add``; at most 100 keys a transaction, and no
        more than cost half of the chain's work limit for a block: :func:`roll_add_size`)."""
        view = self._view()
        eid, config, meta = self._own(view, election_id)
        missing = self._missing(view, eid, entries)
        if not missing:
            return self._nothing("every one of these keys is on the roll already", done=False)
        over = _over(meta)
        if over is not None:
            raise ValidationError(f"{over}: its roll takes no more keys")
        if meta["roll_sealed"]:
            raise ValidationError("the roll is sealed: it takes no more keys")
        where: Optional[TxLocation] = None
        size = roll_add_size(config, self._genesis.params.block_cost_limit)  # at most 100, less on a tight chain
        for start in range(0, len(missing), size):
            chunk = list(missing[start : start + size])
            where = self._send(txs.roll_add(self._chain_id, eid, chunk, self._key))
        assert where is not None
        return self._did(schema.TX_ROLL_ADD, f"added {len(missing)} key(s) to the roll", where)

    def seal(self, election_id: bytes, *, expected_count: Optional[int] = None) -> Step:
        """Seal the roll as it is on the chain (``roll_seal``), unless it is sealed.

        ``expected_count``, if given, is how many keys the registrar means to
        seal; any other number on the chain is refused.  The list of keys is
        the node's word; the chain itself refuses a seal whose digest or
        count is not the roll's.
        """
        view = self._view()
        eid, _, meta = self._own(view, election_id)
        if meta["roll_sealed"]:
            return self._nothing("the roll is sealed already")
        over = _over(meta)
        if over is not None:
            raise ValidationError(f"{over}: its roll cannot be sealed")
        count = int(meta["roll_count"])
        if expected_count is not None and expected_count != count:
            raise ValidationError(f"the roll on the chain has {count} key(s), not the {expected_count} expected")
        if count < 2:
            raise ValidationError("a roll needs at least 2 voters before it can be sealed")
        listed = self._client.roll(eid).data["keys"]
        try:
            keys = [schema.point_from_hex(item) for item in listed]
        except (CryptoError, TypeError, AttributeError) as exc:
            raise ValidationError("the node's list of the roll is malformed") from exc
        if len(keys) != count:
            raise ValidationError("the node's list of the roll does not have as many keys as the chain counts")
        where = self._send(txs.roll_seal(self._chain_id, eid, roll_digest(keys), count, self._key))
        return self._did(schema.TX_ROLL_SEAL, f"sealed the roll of {count} key(s)", where, done=True)


# -- the trustee -----------------------------------------------------------------------


class _TrusteeState:
    """What the state file holds: the session and, once made, the shares message this trustee dealt."""

    __slots__ = ("session", "shares")

    def __init__(self, session: TrusteeSession, shares: Optional[DkgShares]) -> None:
        self.session = session
        self.shares = shares

    def __repr__(self) -> str:  # never print a secret
        return "_TrusteeState(...)"


class Trustee(_Actor):
    """One trustee of one election: the ceremony, the ring seed, the decryption.

    ``sign_key`` is the trustee's signing key and ``transport_secret`` the
    secret of its transport key (both as the election's definition names
    them).  ``state_path`` is this trustee's state file *for this election*
    and ``password`` what it is encrypted under (see the module docstring);
    ``scrypt_n`` is the cost new versions of the file are written with.

    :meth:`step` does the one next thing the trustee owes and says what it
    did; :meth:`next_step` only says what that would be.
    """

    role = ROLE_TRUSTEE

    def __init__(
        self,
        client: NodeClient,
        sign_key: SigningKey,
        transport_secret: int,
        state_path: str | os.PathLike[str],
        password: str,
        *,
        scrypt_n: int = keystore.DEFAULT_SCRYPT_N,
        **waiting: Any,
    ) -> None:
        super().__init__(client, **waiting)
        if not isinstance(sign_key, SigningKey):
            raise ValidationError("a trustee needs its signing key")
        if isinstance(transport_secret, bool) or not isinstance(transport_secret, int):
            raise ValidationError("a trustee needs the secret of its transport key")
        if not isinstance(password, str) or not password:
            raise ValidationError("the state file needs a password")
        self._key = sign_key
        self._transport_secret = transport_secret
        self._path = os.fspath(state_path)
        self._password = password
        self._scrypt_n = scrypt_n

    def __repr__(self) -> str:  # never print a secret
        return f"Trustee(sign_key={self._key.public_key.hex()})"

    # -- who am I ------------------------------------------------------------------------

    def index_in(self, config: ElectionConfig) -> int:
        """This trustee's index (1-based) in the election.  ``ValidationError`` if its keys are not a trustee's."""
        for index, trustee in enumerate(config.trustees, start=1):
            if trustee.sign_key == self._key.public_key:
                try:
                    own = base_mul(self._transport_secret)
                except CryptoError:
                    own = None
                if own is None or own != trustee.transport_key:
                    raise ValidationError("the transport key is not the one the election names for this trustee")
                return index
        raise ValidationError("this signing key is not a trustee of the election")

    # -- the state file ------------------------------------------------------------------

    def _label(self, eid: bytes, index: int) -> str:
        return f"election {eid.hex()} trustee {index}"

    def _load(self, eid: bytes, config: ElectionConfig, index: int) -> Optional[_TrusteeState]:
        """The state in the file, or ``None`` if there is no file.  Any other trouble is an error."""
        if not os.path.lexists(self._path):
            return None
        obj = keystore.load_keyfile(self._path)
        try:
            kind, plain = keystore.decrypt_key(
                obj, self._password, max_scrypt_n=max(keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N, self._scrypt_n)
            )
        except CryptoError as exc:
            raise CryptoError(f"trustee state file: {exc}") from None
        if kind != TRUSTEE_STATE_KIND:
            raise ValidationError("that file is not a trustee state file")
        try:
            record = canonical_loads(plain, max_bytes=keystore.MAX_SECRET_BYTES)
        except EncodingError:
            raise ValidationError("the trustee state file is not in a format this version reads") from None
        if (
            not isinstance(record, dict)
            or set(record) != _STATE_KEYS
            or record["version"] != STATE_VERSION
            or isinstance(record["version"], bool)
            or not isinstance(record["session"], str)
        ):
            raise ValidationError("the trustee state file is not in a format this version reads")
        if record["election_id"] != eid.hex():
            raise ValidationError("the trustee state file belongs to another election")
        if record["index"] != index or isinstance(record["index"], bool):
            raise ValidationError("the trustee state file belongs to another trustee seat")
        keys = [trustee.transport_key for trustee in config.trustees]
        try:
            blob = bytes.fromhex(record["session"])
        except ValueError:
            raise ValidationError("the trustee state file is not in a format this version reads") from None
        try:
            session = TrusteeSession.restore(eid, config.threshold, keys, index, self._transport_secret, blob)
        except MediVoteError as exc:
            # The messages of restore() name what is wrong and never what the blob holds.
            raise ValidationError(f"the trustee state file cannot be used: {exc}") from None
        shares: Optional[DkgShares] = None
        if record["shares"] is not None:
            try:
                shares = DkgShares.from_obj(record["shares"])
            except MediVoteError:
                raise ValidationError("the trustee state file holds a shares message that does not decode") from None
            if shares.dealer != index or not verify_shares_msg(eid, keys, shares):
                raise ValidationError("the trustee state file holds a shares message that is not this trustee's")
        return _TrusteeState(session, shares)

    def _save(self, eid: bytes, index: int, state: _TrusteeState, *, replace: bool) -> None:
        """Write the state file atomically.  ``replace=False`` creates it and refuses an existing one."""
        record = {
            "election_id": eid.hex(),
            "index": index,
            "session": state.session.export_secret().hex(),
            "shares": None if state.shares is None else state.shares.to_obj(),
            "version": STATE_VERSION,
        }
        obj = keystore.encrypt_key(
            canonical_bytes(record),
            self._password,
            kind=TRUSTEE_STATE_KIND,
            public=self._label(eid, index),
            scrypt_n=self._scrypt_n,
        )
        try:
            keystore.save_keyfile(self._path, obj, overwrite=replace)
        except StorageError as exc:
            raise StorageError(f"trustee state file: {exc}") from exc

    def _update(self, eid: bytes, config: ElectionConfig, index: int, state: _TrusteeState) -> None:
        """Replace the file with ``state``, after checking once more that the polynomial is the file's."""
        before = self._load(eid, config, index)
        if before is None or before.session.commitment.to_obj() != state.session.commitment.to_obj():
            raise ValidationError("the trustee state file changed underneath this program; nothing was written")
        if before.shares is not None and (state.shares is None or before.shares.to_obj() != state.shares.to_obj()):
            raise ValidationError("the trustee state file already holds another shares message; nothing was written")
        self._save(eid, index, state, replace=True)

    # -- the steps -----------------------------------------------------------------------

    def next_step(self, election_id: bytes) -> Step:
        """What :meth:`step` would do now.  Sends nothing and writes nothing."""
        return self._advance(election_id, act=False)

    def step(self, election_id: bytes) -> Step:
        """Do the next thing this trustee owes the election, if there is one, and say what it was."""
        with self._locked():
            return self._advance(election_id, act=True)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """Hold the state file's lock; ``ValidationError`` at once if another program holds it."""
        try:
            # O_NOFOLLOW: a symbolic link planted at the lock's name is refused, not followed (which would
            # create or open, and lock, a file somewhere else while a second program locks another one).
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self._path + ".lock", flags, 0o600)
        except OSError as exc:
            raise StorageError(f"trustee state file: its lock cannot be opened ({exc.strerror})") from None
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ValidationError(
                    "another program is using this trustee's state file; two at once could publish two sets of shares"
                ) from None
            yield
        finally:
            os.close(fd)  # closing the descriptor releases the lock

    def run(self, election_id: bytes, *, max_steps: int = 16) -> list[Step]:
        """Call :meth:`step` until there is nothing to do right now; returns every step taken."""
        steps: list[Step] = []
        for _ in range(max_steps):
            steps.append(self.step(election_id))
            if not steps[-1].sent:
                break
        return steps

    def decrypt(self, election_id: bytes) -> Step:
        """Publish this trustee's decryption shares, if the election is closed and they are owed."""
        view = self._view()
        eid, config, meta = self._election(view, election_id)
        index = self.index_in(config)
        if meta["status"] != schema.STATUS_CLOSED:
            over = _over(meta)
            if over is not None:
                return self._nothing(over)
            return self._wait("decryption shares are due once the election is closed")
        with self._locked():
            return self._decrypt(eid, config, meta, index, act=True)

    def _advance(self, election_id: bytes, *, act: bool) -> Step:
        view = self._view()
        eid, config, meta = self._election(view, election_id)
        index = self.index_in(config)
        over = _over(meta)
        if over is not None:
            return self._nothing(over)
        if meta["status"] == schema.STATUS_CLOSED:
            return self._decrypt(eid, config, meta, index, act=act)
        if not meta["dkg_complete"]:
            return self._ceremony(view, eid, config, meta, index, act=act)
        if not meta["roll_sealed"]:
            return self._wait("the key ceremony is complete; waiting for the registrar to seal the roll")
        if meta["ring_seed"] is None:
            return self._ring_seed(view, eid, config, meta, index, act=act)
        return self._wait("the rings exist; this trustee's next duty is decryption, once the election is closed")

    def _ceremony(
        self, view: VerifiedState, eid: bytes, config: ElectionConfig, meta: dict[str, Any], index: int, *, act: bool
    ) -> Step:
        n = len(config.trustees)
        chain_id = self._chain_id
        on_chain_hash = view.get(schema.k_dkg_hash(eid, index))
        state = self._load(eid, config, index)
        if state is None:
            if on_chain_hash is not None:
                raise ValidationError(
                    "the chain holds this trustee's commitment hash but the state file is missing; "
                    "without the file the ceremony cannot be completed, and a new one must not be made"
                )
            if not act:
                return self._would(
                    schema.TX_DKG_PRECOMMIT,
                    "would create the state file and publish the commitment hash (back the state file up straight afterwards)",
                )
            keys = [trustee.transport_key for trustee in config.trustees]
            state = _TrusteeState(TrusteeSession(eid, config.threshold, keys, index, self._transport_secret), None)
            self._save(eid, index, state, replace=False)  # on disk before anything of it is public
        session = state.session

        if on_chain_hash is None:
            if not act:
                return self._would(schema.TX_DKG_PRECOMMIT, "would publish the commitment hash")
            where = self._send(txs.dkg_precommit(chain_id, eid, session.commit_hash, self._key))
            return self._did(schema.TX_DKG_PRECOMMIT, "published the commitment hash; " + BACKUP_NOTICE, where)
        if on_chain_hash != session.commit_hash.hex():
            raise ValidationError(
                "the commitment hash on the chain is not the one of this state file; "
                "refusing to publish a second commitment"
            )
        if int(meta["dkg_hashes"]) < n:
            return self._wait(f"waiting for the other trustees' commitment hashes ({int(meta['dkg_hashes'])} of {n})")

        on_chain_commit = view.get(schema.k_dkg_commit(eid, index))
        if on_chain_commit is None:
            if not act:
                return self._would(schema.TX_DKG_COMMIT, "would publish the commitment and the salt that opens its hash")
            where = self._send(txs.dkg_commit(chain_id, eid, session.commitment, session.commit_salt, self._key))
            return self._did(schema.TX_DKG_COMMIT, "published the commitment", where)
        if on_chain_commit != session.commitment.to_obj():
            raise ValidationError(
                "the commitment on the chain under this trustee's index is not the one of this state file; "
                "refusing to deal shares for it"
            )

        if view.get(schema.k_dkg_shares(eid, index)) is None:
            if not act:
                return self._would(schema.TX_DKG_SHARES, "would publish the sealed shares for the other trustees")
            if state.shares is None:
                state.shares = session.shares()
                self._update(eid, config, index, state)  # the one shares message, on disk before it is sent
            where = self._send(txs.dkg_shares(chain_id, eid, state.shares, self._key))
            return self._did(schema.TX_DKG_SHARES, "published the sealed shares", where)

        if int(meta["dkg_commits"]) < n or int(meta["dkg_shares"]) < n:
            return self._wait(
                f"waiting for the other trustees ({int(meta['dkg_commits'])} of {n} commitments, "
                f"{int(meta['dkg_shares'])} of {n} share messages)"
            )
        if view.has(schema.k_dkg_ready(eid, index)):
            return self._wait(f"waiting for the other trustees' proofs ({int(meta['dkg_ready'])} of {n})")
        if not act:
            return self._would(schema.TX_DKG_READY, "would check the shares sealed to this trustee and prove its own")

        transcript = queries.get_dkg_transcript(view, eid)
        if transcript is None or len(transcript.commitments) != n or len(transcript.shares) != n:
            return self._wait("the node does not show every commitment and share yet")
        complaints = session.receive(transcript.commitments, transcript.shares)
        if complaints:
            complaint = complaints[0]  # one accepted complaint ends the ceremony; the others would be refused
            where = self._send(txs.dkg_complaint(chain_id, eid, complaint, self._key))
            return self._did(
                schema.TX_DKG_COMPLAINT,
                f"the share from trustee {complaint.dealer} is bad: published a complaint, which ends this election",
                where,
                done=True,
            )
        self._update(eid, config, index, state)  # now with the final share
        where = self._send(txs.dkg_ready(chain_id, eid, session.ready_proof(), self._key))
        return self._did(schema.TX_DKG_READY, "checked the shares and proved this trustee's share", where)

    def _share(self, view: VerifiedState, eid: bytes, config: ElectionConfig, index: int) -> int:
        """This trustee's share of the election key, from the file, checked against the chain's verification key."""
        state = self._load(eid, config, index)
        if state is None:
            raise ValidationError("the trustee state file is missing; without it this trustee has no share")
        session = state.session
        try:
            share = session.final_share()
        except ValidationError:
            # An older copy of the file (from before the shares were checked): the ceremony is
            # public and final, so the share can be worked out again.
            transcript = queries.get_dkg_transcript(view, eid)
            if transcript is None or len(transcript.commitments) != len(config.trustees):
                raise ValidationError("the node does not show the whole key ceremony") from None
            if session.receive(transcript.commitments, transcript.shares):
                raise ValidationError("the shares sealed to this trustee do not verify") from None
            share = session.final_share()
            self._update(eid, config, index, state)
        keys = queries.get_verification_keys(view, eid)
        if len(keys) != len(config.trustees) or base_mul(share) != keys[index - 1]:
            raise ValidationError("the share in the state file is not this trustee's share of the election key")
        return share

    def _ring_seed(
        self, view: VerifiedState, eid: bytes, config: ElectionConfig, meta: dict[str, Any], index: int, *, act: bool
    ) -> Step:
        if view.has(schema.k_seed_share(eid, index)):
            return self._wait(
                f"this trustee's part of the ring seed is published "
                f"({int(meta['ring_seed_shares'])} of {config.threshold} needed)"
            )
        if not act:
            return self._would(schema.TX_RING_SEED_SHARE, "would publish this trustee's part of the ring seed")
        digest = schema.decode_hash(meta["roll_digest"], "the roll digest")
        share = self._share(view, eid, config, index)
        try:
            # What ``TrusteeSession.ring_seed_share`` computes, from the share checked just above.
            partial = beacon.ring_seed_share(eid, digest, index, share)
            where = self._send(txs.ring_seed_share(self._chain_id, eid, partial, self._key))
        except TxRefused:
            if queries.get_ring_seed(self._view(), eid) is not None:
                return self._nothing("the other trustees completed the ring seed first", done=False)
            raise
        return self._did(schema.TX_RING_SEED_SHARE, "published this trustee's part of the ring seed", where)

    def _decrypt(self, eid: bytes, config: ElectionConfig, meta: dict[str, Any], index: int, *, act: bool) -> Step:
        positions = int(meta["positions"])
        if int(meta["combined"]) >= positions:
            return self._wait("every position is decrypted; the result follows with the next block")
        # Every read from here on must be of a state at or after the block that closed the
        # election: only then are the bases the fixed decryption bases and nothing else.
        closed_height = _height(meta.get("closed_height"))
        if closed_height < 1:
            raise ValidationError("the election's record does not say when it was closed")
        view = self._view(min_height=closed_height)
        runs: list[tuple[int, int]] = []
        for chunk in range(schema.chunk_count(positions)):
            length = schema.chunk_length(positions, chunk)
            cover = view.get(schema.k_cover(eid, index, chunk))
            if cover is None:
                cover = "0" * length
            if not isinstance(cover, str) or len(cover) != length or set(cover) - {"0", "1"}:
                raise ValidationError("the record of this trustee's decryption shares is malformed")
            offset = 0
            while offset < length:
                if cover[offset] == "1":
                    offset += 1
                    continue
                end = offset
                while end < length and cover[end] == "0":
                    end += 1
                runs.append((chunk * schema.CHUNK + offset, end - offset))
                offset = end
        owed = sum(count for _, count in runs)
        if not runs:
            return self._wait("this trustee's decryption shares are all published; waiting for the others")
        # A transaction that costs more than the chain's work limit for a block is refused by every
        # node, so the shares go out in batches that each cost no more than half a block.  The limit
        # is the genesis document's (which this client holds and checks every block against), the
        # price is the chain's own function.  Refuses, before anything is computed, a chain on which
        # not even one position fits.
        limit = self._genesis.params.block_cost_limit
        size = decrypt_batch_size(config, limit)
        pieces = _cut(runs, size)
        if not act:
            return self._would(
                schema.TX_DECRYPT_SHARE,
                f"would publish decryption shares for {owed} position(s) in {len(pieces)} transaction(s)",
            )
        share = self._share(view, eid, config, index)
        where: Optional[TxLocation] = None
        price = _Definition(config)
        try:
            for first, count in pieces:
                bases = schema.load_bases(view, eid, first, count)
                batch = make_batch(eid, index, share, first, bases)
                tx = txs.decrypt_share(self._chain_id, eid, batch, self._key)
                if election_tx_cost(price, tx) > limit:  # cannot happen: `size` was chosen by this very price
                    raise ValidationError("a decryption batch came out costing more than a block may; nothing was sent")
                where = self._send(tx)
        except TxRefused:
            now = queries.get_meta(self._view(), eid)
            if now is not None and now.get("status") == schema.STATUS_TALLIED:
                return self._nothing("the election was tallied meanwhile")
            raise
        assert where is not None
        return self._did(
            schema.TX_DECRYPT_SHARE,
            f"published decryption shares for {owed} position(s) in {len(pieces)} transaction(s)",
            where,
        )


# -- the voter -------------------------------------------------------------------------


class Voter(_Actor):
    """One voter: registering, casting, checking.  ``key`` is the voter's key."""

    role = ROLE_VOTER

    def __init__(self, client: NodeClient, key: VoterKey, **waiting: Any) -> None:
        super().__init__(client, **waiting)
        if not isinstance(key, VoterKey):
            raise ValidationError("a voter needs its voter key")
        self._key = key

    def __repr__(self) -> str:  # never print a secret
        return "Voter(...)"

    def registration(self, election_id: bytes) -> RollEntry:
        """What the registrar needs from this voter: the public key and its proof of possession."""
        return self._key.registration(schema.check_id(election_id))

    def find_ring(self, election_id: bytes) -> tuple[int, tuple[Point, ...], int]:
        """``(ring index, members, number of rings)`` of the ring this voter signs in.  The ring is verified.

        Raises ``ValidationError`` while the rings do not exist and for a key
        that is not on the roll.
        """
        view = self._view()
        eid, _, _ = self._election(view, election_id)
        return self._ring(view, eid)

    def _ring(self, view: VerifiedState, eid: bytes) -> tuple[int, tuple[Point, ...], int]:
        count = queries.ring_count(view, eid)
        if count == 0:
            raise ValidationError("the election has no rings yet (the roll is not sealed or the ring seed not made)")
        public = self._key.public
        candidates: list[int] = []
        try:  # a hint only: which ring to look at first
            listed = self._client.roll(eid).data["rings"]
            text = public.to_hex()
            candidates = [i for i, ring in enumerate(listed) if isinstance(ring, list) and text in ring and i < count]
        except MediVoteError:
            candidates = []
        for index in candidates + [i for i in range(count) if i not in candidates]:
            members = queries.get_ring(view, eid, index)
            if members is not None and public in members:
                return index, members, count
        raise ValidationError("this key is not on the voter roll of the election")

    def build_ballot(self, election_id: bytes, ranking: Sequence[int]) -> RankedBallot | PairwiseBallot:
        """A ballot for ``ranking`` (candidate indices, best first) in the election's mode.  Sends nothing."""
        view = self._view()
        eid, config, _ = self._election(view, election_id)
        return self._ballot(view, eid, config, ranking)

    def _ballot(
        self, view: VerifiedState, eid: bytes, config: ElectionConfig, ranking: Sequence[int]
    ) -> RankedBallot | PairwiseBallot:
        election_key = queries.get_election_key(view, eid)
        if election_key is None:
            raise ValidationError("the election has no key yet (the key ceremony is not complete)")
        index, members, count = self._ring(view, eid)
        rings: list[tuple[Point, ...]] = [()] * count
        rings[index] = members
        return cast_ballot(config, election_key, rings, self._key, ranking)

    def next_step(self, election_id: bytes) -> Step:
        """Whether this voter still has a ballot to cast."""
        view = self._view()
        eid, _, meta = self._election(view, election_id)
        used = queries.ballot_index_of(view, eid, self._key.key_image(eid))
        if used is not None:
            return self._nothing(f"this key's ballot is on the chain (ballot number {used})")
        over = _over(meta)
        if over is not None:
            return self._nothing(over)
        if meta["status"] != schema.STATUS_SETUP:
            return self._nothing("the election is closed")
        if not schema.is_ready(meta):
            return self._wait("the election is not ready for ballots yet")
        return self._would(schema.TX_BALLOT_CAST, "would cast a ballot (the chain accepts it while the election is open)")

    def cast(self, election_id: bytes, ranking: Sequence[int]) -> Step:
        """Cast ``ranking`` (candidate indices, best first), unless this key's ballot is on the chain already.

        A key votes once: if a ballot of this key is on the chain, nothing
        is sent, whatever ``ranking`` says.
        """
        view = self._view()
        eid, config, meta = self._election(view, election_id)
        used = queries.ballot_index_of(view, eid, self._key.key_image(eid))
        if used is not None:
            return self._nothing(f"this key's ballot is on the chain already (ballot number {used})")
        over = _over(meta)
        if over is not None:
            raise ValidationError(f"{over}: it takes no ballots")
        if meta["status"] != schema.STATUS_SETUP:
            raise ValidationError("the election is closed: it takes no more ballots")
        ballot = self._ballot(view, eid, config, ranking)
        where = self._send(txs.ballot_cast(self._chain_id, ballot))
        return self._did(schema.TX_BALLOT_CAST, f"the ballot is in block {where.height}", where, done=True)

    def check(self, election_id: bytes, *, expected: Optional[Sequence[int]] = None) -> VoteCheck:
        """Is this voter's ballot on the chain, and does the published result count it?  See :class:`VoteCheck`."""
        view = self._view()
        eid, config, meta = self._election(view, election_id)
        status = str(meta["status"])
        image = self._key.key_image(eid)
        index = queries.ballot_index_of(view, eid, image)
        result: Optional[dict[str, Any]] = None
        if status == schema.STATUS_TALLIED:
            view.min_height = _height(meta.get("finished_height"))
            result = queries.get_result(view, eid)
            if result is None:
                # Not "no result yet": the verified record says there is one and the node does not show it.
                raise ValidationError("the node withholds the result of a tallied election; ask another node")
        ballots_in_result: Optional[int] = None
        if result is not None and schema.is_int(result.get("ballots"), 0, 10**8):
            ballots_in_result = int(result["ballots"])
        if index is None:
            return VoteCheck(False, None, None, status, result is not None, ballots_in_result, None, None, None)
        stored = view.get(schema.k_ballot(eid, index))
        if not isinstance(stored, dict) or stored.get("signature", {}).get("key_image") != image.to_hex():
            raise ValidationError("the ballot stored under this key's image is not this key's ballot")
        tx_id = queries.get_ballot_tx_id(view, eid, index)
        included = None if ballots_in_result is None else index < ballots_in_result
        spoiled: Optional[bool] = None
        matches: Optional[bool] = None
        if config.ballot_mode == MODE_ENCRYPTED_RANKING and status in (schema.STATUS_CLOSED, schema.STATUS_TALLIED):
            chunk, offset = divmod(index + 1, schema.CHUNK)  # position 0 is the tie-break base
            record = view.get(schema.k_dec(eid, chunk))
            opened = None
            if isinstance(record, dict) and isinstance(record.get("opened"), list) and offset < len(record["opened"]):
                opened = record["opened"][offset]
            if opened is False:
                spoiled = True
                matches = None if expected is None else False
            elif isinstance(opened, list):
                spoiled = False
                matches = None if expected is None else list(opened) == list(expected)
        return VoteCheck(True, index, tx_id, status, result is not None, ballots_in_result, included, spoiled, matches)
