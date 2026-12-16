"""The election state machine: transaction handlers and the end-of-block hook.

:func:`install` registers one handler per transaction type and one hook on a
:class:`~medivote.chain.app.ChainApp`.  Every rule of an election is enforced
here, by every node, from the public state alone: clients are untrusted.

Phases (the stored status, see :mod:`medivote.election.schema`)::

    setup  --(ready at opens_at_ms, voting, closes_at_ms)-->  closed  --(shares)-->  tallied
       \\--(a judged complaint, not ready at opens_at_ms, or a deadline)-->  failed
                 closed --(totals that do not decode, or the deadline)-->  failed

* ``setup``, before ``opens_at_ms``, in this order:

  1. every trustee's ``dkg_precommit`` (the hash of its commitment);
  2. every trustee's ``dkg_commit`` (accepted only when all ``n`` hashes are
     on the chain, and only if it opens this trustee's hash), then every
     ``dkg_shares``;
  3. every trustee's ``dkg_ready`` with the proof that it holds its share:
     the ceremony is complete and the election key exists;
  4. ``roll_add`` and ``roll_seal`` at any time during 1 to 3 or after;
  5. once the ceremony is complete *and* the roll is sealed,
     ``ring_seed_share`` from ``threshold`` trustees: the ring seed, and with
     it the rings, exist.

  Ballots are accepted while ``opens_at_ms <= block time < closes_at_ms`` and
  only if the rings exist.
* ``closed``: the decryption bases are fixed and ``decrypt_share`` is accepted.
* ``tallied`` and ``failed`` are final: nothing of the election changes again.

Deadlines, in blocks (``schema.*_DEADLINE_BLOCKS``, copied into the election's
meta record when it is created): the ceremony, the ring seed and the
decryption each fail the election, with a reason that names the step, when
they are not done in time.  The end-of-block hook applies them.

Replays: every handler makes its own transaction invalid the second time
(the election exists, the trustee has committed, the key is on the roll, the
roll is sealed, the key image is used, the positions are covered).

Cost: handlers do the cheap checks first.  The expensive steps are
``ballot_cast`` (the ballot's proofs), ``roll_add`` (up to 200 proofs of
possession), ``roll_seal`` (decoding the whole roll), the ``ring_seed_share``
that reaches the threshold (ordering the whole roll into rings) and
``decrypt_share`` (its own batch proof; and when positions reach the
threshold with it, the proof of every batch that decides one of them once
more, inside ``decryption.combine_batches``, their combination and, in
``encrypted_ranking`` mode, opening those ballots).  The hook does no public-key work except, once per election,
the handful of discrete logarithms of a ``pairwise`` tally.  See
``docs/TRANSACTIONS.md`` for the numbers.
"""

from __future__ import annotations

from typing import Any, Mapping, NamedTuple

from ..chain.app import BlockContext, ChainApp, TxContext
from ..chain.state import State
from ..codec import canonical_bytes, tagged_hash
from ..crypto import dlog
from ..crypto.elgamal import Ciphertext
from ..crypto.group import Point, hash_to_point
from ..crypto.threshold import DkgCommitment
from ..errors import CryptoError, EncodingError, MediVoteError, ValidationError
from ..protocol import beacon, decryption
from ..protocol.ballot import RankedBallot, open_ranked_ballot, verify_ranked_ballot
from ..protocol.decryption import DecryptionBatch
from ..protocol.dkg import (
    DkgComplaint,
    DkgShares,
    ceremony_result,
    judge_complaint,
    verify_commitment_msg,
    verify_commitment_opening,
    verify_shares_msg,
)
from ..protocol.election import MODE_ENCRYPTED_RANKING, MODE_PAIRWISE, ElectionConfig
from ..protocol.pairwise import PairwiseBallot, matrix_from_totals, pairs, verify_pairwise_ballot
from ..protocol.roll import MIN_ROLL_KEYS, RollEntry, assign_rings, is_ring_index, roll_digest, verify_possession
from ..tally import TallyResult, tally
from . import schema
from .schema import (
    MAX_ACTIVE_ELECTIONS,
    MAX_REASON_CHARS,
    MAX_ROLL_ADD,
    MAX_ROLL_KEYS,
    STATUS_CLOSED,
    STATUS_FAILED,
    STATUS_SETUP,
    STATUS_TALLIED,
    chunk_count,
    chunk_length,
    election_id_of,
    exact_payload,
    is_int,
    is_point_hex,
    is_ready,
    k_active,
    k_ballot,
    k_ballot_tx,
    k_bases,
    k_batch,
    k_config,
    k_cover,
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
    k_index,
    k_key,
    k_meta,
    k_result,
    k_ring,
    k_rings,
    k_roll,
    k_roll_prefix,
    k_seed,
    k_seed_share,
    k_totals,
    load_bases,
    load_config,
    load_meta,
    load_ring,
    point_from_hex,
)

_KEYS_CREATE = frozenset({"config"})
_KEYS_PRECOMMIT = frozenset({"commitment_hash", "election_id"})
_KEYS_COMMIT = frozenset({"commitment", "election_id", "salt"})
_KEYS_SHARES = frozenset({"election_id", "shares"})
_KEYS_COMPLAINT = frozenset({"complaint", "election_id"})
_KEYS_READY = frozenset({"election_id", "proof"})
_KEYS_SEED_SHARE = frozenset({"election_id", "partial"})
_KEYS_ROLL_ADD = frozenset({"election_id", "entries"})
_KEYS_ROLL_SEAL = frozenset({"count", "digest", "election_id"})
_KEYS_BALLOT = frozenset({"ballot", "election_id"})
_KEYS_BATCH = frozenset({"batch", "election_id"})

FAILURE_COMPLAINT = "dkg_complaint"
FAILURE_NOT_READY = "not_ready"
FAILURE_CEREMONY_DEADLINE = "ceremony_deadline"
FAILURE_RING_SEED_DEADLINE = "ring_seed_deadline"
FAILURE_DECRYPTION_DEADLINE = "decryption_deadline"
FAILURE_TALLY = "tally_failed"
FAILURE_INTERNAL = "internal_error"


class _Keys(NamedTuple):
    election_key: Point
    verification_keys: tuple[Point, ...]


# -- shared helpers ------------------------------------------------------------------


def _load(state: State, election_id: bytes) -> tuple[ElectionConfig, dict[str, Any]]:
    config = load_config(state, election_id)
    meta = load_meta(state, election_id)
    if config is None or meta is None:
        raise ValidationError("unknown election")
    return config, meta


def _trustee_index(config: ElectionConfig, signer: bytes | None) -> int:
    for index, trustee in enumerate(config.trustees, start=1):
        if trustee.sign_key == signer:
            return index
    raise ValidationError("the signer is not a trustee of this election")


def _require_registrar(config: ElectionConfig, signer: bytes | None) -> None:
    if signer != config.registrar:
        raise ValidationError("the signer is not the registrar of this election")


def _require_setup(config: ElectionConfig, meta: Mapping[str, Any], time_ms: int) -> None:
    """The key ceremony and the roll can change only before the opening time."""
    if meta["status"] != STATUS_SETUP:
        raise ValidationError(f"the election is {meta['status']}")
    if time_ms >= config.opens_at_ms:
        raise ValidationError("the setup phase ended at the election's opening time")


def _require_ceremony_running(config: ElectionConfig, meta: Mapping[str, Any], time_ms: int) -> None:
    _require_setup(config, meta, time_ms)
    if meta["dkg_complete"]:
        raise ValidationError("the key ceremony is already complete")


def _load_keys(state: State, election_id: bytes, *, pending: bool = False) -> _Keys:
    """The election key and the verification keys.

    With ``pending`` they are read from where the last ``dkg_commit`` put
    them (they exist as soon as all commitments do); without it from where
    the completed ceremony put them, which is what everything after the
    ceremony uses.
    """
    stored = state.get(k_dkg_keys(election_id) if pending else k_key(election_id))
    if not isinstance(stored, dict):
        raise ValidationError("the election has no key yet")
    try:
        return _Keys(
            election_key=point_from_hex(stored["election_key"]),
            verification_keys=tuple(point_from_hex(item) for item in stored["verification_keys"]),
        )
    except (CryptoError, KeyError, TypeError) as exc:
        raise ValidationError("stored election key is corrupt") from exc


def _load_commitment(state: State, election_id: bytes, trustee: int) -> DkgCommitment | None:
    stored = state.get(k_dkg_commit(election_id, trustee))
    return None if stored is None else DkgCommitment.from_obj(stored)


def _load_shares(state: State, election_id: bytes, trustee: int) -> DkgShares | None:
    stored = state.get(k_dkg_shares(election_id, trustee))
    return None if stored is None else DkgShares.from_obj(stored)


def _load_ballot(
    state: State, config: ElectionConfig, election_id: bytes, index: int
) -> RankedBallot | PairwiseBallot:
    stored = state.get(k_ballot(election_id, index))
    if stored is None:
        raise ValidationError("stored ballot is missing")
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        return RankedBallot.from_obj(stored, config)
    return PairwiseBallot.from_obj(stored, config)


def _finish(state: State, election_id: bytes, meta: dict[str, Any], status: str, height: int) -> None:
    meta["status"] = status
    meta["finished_height"] = height
    state.set(k_meta(election_id), meta)
    state.delete(k_active(election_id))


def _fail(
    state: State, election_id: bytes, meta: dict[str, Any], failure: dict[str, Any], height: int
) -> None:
    meta["failure"] = failure
    _finish(state, election_id, meta, STATUS_FAILED, height)


# -- election_create -----------------------------------------------------------------


def _election_create(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_CREATE, schema.TX_ELECTION_CREATE)
    if ctx.tx.signer not in ctx.genesis.admins:
        raise ValidationError("only an administrator may create an election")
    config = ElectionConfig.from_obj(payload["config"])
    if config.chain_id != ctx.genesis.chain_id:
        raise ValidationError("the election is defined for another chain")
    if config.opens_at_ms <= ctx.time_ms:
        raise ValidationError("an election must open after the block that creates it")
    election_id = config.election_id
    if state.has(k_config(election_id)):
        raise ValidationError("this election already exists")
    active = sum(1 for _ in state.iter_prefix(schema.INDEX_ACTIVE))
    if active >= MAX_ACTIVE_ELECTIONS:
        raise ValidationError(f"at most {MAX_ACTIVE_ELECTIONS} elections may be in progress at once")
    state.set(k_config(election_id), config.to_obj())
    state.set(k_meta(election_id), schema.new_meta(ctx.height, ctx.time_ms, election_id))
    state.set(k_index(election_id), ctx.height)
    state.set(k_active(election_id), ctx.height)


# -- the key ceremony ----------------------------------------------------------------


def _dkg_precommit(state: State, ctx: TxContext) -> None:
    """A trustee fixes its commitment, unseen: the hash of the commitment and a salt."""
    payload = exact_payload(ctx.tx.payload, _KEYS_PRECOMMIT, schema.TX_DKG_PRECOMMIT)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    _require_ceremony_running(config, meta, ctx.time_ms)
    published = schema.decode_hash(payload["commitment_hash"], "the commitment hash")
    key = k_dkg_hash(election_id, trustee)
    if state.has(key):
        raise ValidationError("this trustee has already published a commitment hash")
    state.set(key, published.hex())
    meta["dkg_hashes"] += 1
    state.set(k_meta(election_id), meta)


def _dkg_commit(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_COMMIT, schema.TX_DKG_COMMIT)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    _require_ceremony_running(config, meta, ctx.time_ms)
    n = len(config.trustees)
    # Commit, then reveal: no commitment is visible before every trustee has fixed its
    # own, or the last one could choose its polynomial to suit the others'.
    if meta["dkg_hashes"] != n:
        raise ValidationError("every trustee's commitment hash must be on the chain first")
    salt = schema.decode_hash(payload["salt"], "the commitment salt")
    try:
        commitment = DkgCommitment.from_obj(payload["commitment"])
    except (CryptoError, EncodingError) as exc:
        raise ValidationError(f"malformed DKG commitment: {exc}") from exc
    if commitment.index != trustee:
        raise ValidationError("a trustee may only publish its own commitment")
    key = k_dkg_commit(election_id, trustee)
    if state.has(key):
        raise ValidationError("this trustee has already published a commitment")
    published = state.get(k_dkg_hash(election_id, trustee))
    if not isinstance(published, str) or not verify_commitment_opening(
        election_id, bytes.fromhex(published), commitment, salt
    ):
        raise ValidationError("the commitment does not open the hash this trustee published")
    if not verify_commitment_msg(election_id, config.threshold, n, commitment):
        raise ValidationError("the DKG commitment does not verify")
    state.set(key, commitment.to_obj())
    state.set(k_dkg_salt(election_id, trustee), salt.hex())
    meta["dkg_commits"] += 1
    if meta["dkg_commits"] == n:
        commitments = []
        for index in range(1, n + 1):
            stored = _load_commitment(state, election_id, index)
            if stored is None:
                raise ValidationError("a DKG commitment is missing")
            commitments.append(stored)
        # The keys follow from the commitments alone.  They are kept apart from the
        # election's key until every trustee has proven its share against them.  If the
        # commitments make no ceremony (a negligible accident now that nobody can aim for
        # it), this last one is refused and the ceremony ends at its deadline.
        election_key, verification_keys = ceremony_result(
            config.threshold, n, commitments, election_id=election_id
        )
        state.set(
            k_dkg_keys(election_id),
            {
                "election_key": election_key.to_hex(),
                "verification_keys": [item.to_hex() for item in verification_keys],
            },
        )
    state.set(k_meta(election_id), meta)


def _dkg_shares(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_SHARES, schema.TX_DKG_SHARES)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    _require_ceremony_running(config, meta, ctx.time_ms)
    shares = DkgShares.from_obj(payload["shares"])
    if shares.dealer != trustee:
        raise ValidationError("a trustee may only publish its own shares")
    if not state.has(k_dkg_commit(election_id, trustee)):
        raise ValidationError("the trustee must publish its commitment before its shares")
    key = k_dkg_shares(election_id, trustee)
    if state.has(key):
        raise ValidationError("this trustee has already published its shares")
    transport_keys = [item.transport_key for item in config.trustees]
    if not verify_shares_msg(election_id, transport_keys, shares):
        raise ValidationError("the DKG shares message does not verify")
    state.set(key, shares.to_obj())
    meta["dkg_shares"] += 1
    state.set(k_meta(election_id), meta)


def _dkg_complaint(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_COMPLAINT, schema.TX_DKG_COMPLAINT)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    _require_ceremony_running(config, meta, ctx.time_ms)
    complaint = DkgComplaint.from_obj(payload["complaint"])
    if complaint.complainer != trustee:
        raise ValidationError("a trustee may only complain in its own name")
    if state.has(k_dkg_ready(election_id, trustee)):
        raise ValidationError("this trustee has already declared its shares good")
    commitment = _load_commitment(state, election_id, complaint.dealer)
    shares = _load_shares(state, election_id, complaint.dealer)
    if commitment is None or shares is None:
        raise ValidationError("that dealer has not published a commitment and shares to complain about")
    transport_keys = [item.transport_key for item in config.trustees]
    verdict = judge_complaint(election_id, config.threshold, transport_keys, commitment, shares, complaint)
    if verdict is None:
        raise ValidationError("the complaint cannot be judged")
    state.set(k_dkg_complaint(election_id), complaint.to_obj())
    failure = {
        "complainer": complaint.complainer,
        "dealer": complaint.dealer,
        "reason": FAILURE_COMPLAINT,
        "verdict": verdict,
    }
    _fail(state, election_id, meta, failure, ctx.height)


def _dkg_ready(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_READY, schema.TX_DKG_READY)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    _require_ceremony_running(config, meta, ctx.time_ms)
    n = len(config.trustees)
    if meta["dkg_commits"] != n or meta["dkg_shares"] != n:
        raise ValidationError("every trustee's commitment and shares must be on the chain first")
    key = k_dkg_ready(election_id, trustee)
    if state.has(key):
        raise ValidationError("this trustee has already declared its shares good")
    # Not "I say so" but "here is my share at work": the trustee's share times a fixed
    # public base, proven against the verification key the commitments give it.
    proof = beacon.decode_partial(payload["proof"])
    if proof.index != trustee:
        raise ValidationError("a trustee may only prove its own share")
    pending = _load_keys(state, election_id, pending=True)
    if not beacon.verify_ready_proof(election_id, pending.verification_keys, proof):
        raise ValidationError("the proof that the trustee holds its share does not verify")
    state.set(key, ctx.height)
    state.set(k_dkg_proof(election_id, trustee), proof.to_obj())
    meta["dkg_ready"] += 1
    if meta["dkg_ready"] == n:
        state.set(
            k_key(election_id),
            {
                "election_key": pending.election_key.to_hex(),
                "verification_keys": [item.to_hex() for item in pending.verification_keys],
            },
        )
        meta["dkg_complete"] = True
        if meta["roll_sealed"]:
            meta["seed_start_height"] = ctx.height
    state.set(k_meta(election_id), meta)


# -- the roll ------------------------------------------------------------------------


def _roll_add(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_ROLL_ADD, schema.TX_ROLL_ADD)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    _require_registrar(config, ctx.tx.signer)
    _require_setup(config, meta, ctx.time_ms)
    if meta["roll_sealed"]:
        raise ValidationError("the roll is sealed")
    raw = payload["entries"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_ROLL_ADD:
        raise ValidationError(f"a roll_add carries between 1 and {MAX_ROLL_ADD} entries")
    if meta["roll_count"] + len(raw) > MAX_ROLL_KEYS:
        raise ValidationError(f"a roll holds at most {MAX_ROLL_KEYS} keys")
    # Cheap first: shape and duplicates of every entry, then the proofs.
    entries = [RollEntry.from_obj(item) for item in raw]
    encodings: list[str] = []
    seen: dict[str, str] = {}
    for entry in entries:
        encoding = entry.public.to_hex()
        x_hex = encoding[2:]
        other = seen.get(x_hex)
        if other is None:
            other = state.get(k_roll(election_id, x_hex))
        if other is not None:
            if other == encoding:
                raise ValidationError("a key is already on the roll")
            raise ValidationError("the negation of a key is already on the roll")
        seen[x_hex] = encoding
        encodings.append(encoding)
    for entry in entries:
        if not verify_possession(entry.public, entry.proof, election_id):
            raise ValidationError("a proof of possession does not verify")
    for encoding in encodings:
        state.set(k_roll(election_id, encoding[2:]), encoding)
    meta["roll_count"] += len(entries)
    state.set(k_meta(election_id), meta)


def _roll_seal(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_ROLL_SEAL, schema.TX_ROLL_SEAL)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    _require_registrar(config, ctx.tx.signer)
    _require_setup(config, meta, ctx.time_ms)
    if meta["roll_sealed"]:
        raise ValidationError("the roll is already sealed")
    claimed = schema.decode_hash(payload["digest"], "the roll digest")
    count = payload["count"]
    if not is_int(count, 0, MAX_ROLL_KEYS) or count != meta["roll_count"]:
        raise ValidationError("the count does not match the roll on the chain")
    if count < MIN_ROLL_KEYS:
        raise ValidationError(f"a roll needs at least {MIN_ROLL_KEYS} voters")
    keys = [point_from_hex(value) for _, value in state.iter_prefix(k_roll_prefix(election_id))]
    if len(keys) != count:
        raise ValidationError("the stored roll does not match its count")
    if roll_digest(keys) != claimed:
        raise ValidationError("the digest does not match the roll on the chain")
    # The rings are not assigned here: whoever seals could then choose, by what is on
    # the roll, who hides among whom.  They follow from the ring seed, which the
    # trustees can make only now that the digest is fixed (see _ring_seed_share).
    meta["roll_sealed"] = True
    meta["roll_digest"] = claimed.hex()
    if meta["dkg_complete"]:
        meta["seed_start_height"] = ctx.height
    state.set(k_meta(election_id), meta)


def _ring_seed_share(state: State, ctx: TxContext) -> None:
    """A trustee's part of the ring seed; the ``threshold``-th one assigns the rings."""
    payload = exact_payload(ctx.tx.payload, _KEYS_SEED_SHARE, schema.TX_RING_SEED_SHARE)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    _require_setup(config, meta, ctx.time_ms)
    if not meta["dkg_complete"] or not meta["roll_sealed"]:
        raise ValidationError("the ring seed needs a complete key ceremony and a sealed roll")
    if meta["ring_seed"] is not None:
        raise ValidationError("the ring seed already exists")
    partial = beacon.decode_partial(payload["partial"])
    if partial.index != trustee:
        raise ValidationError("a trustee may only publish its own part of the ring seed")
    key = k_seed_share(election_id, trustee)
    if state.has(key):
        raise ValidationError("this trustee has already published its part of the ring seed")
    digest = bytes.fromhex(meta["roll_digest"])
    keys = _load_keys(state, election_id)
    if not beacon.verify_ring_seed_share(election_id, digest, keys.verification_keys, partial):
        raise ValidationError("the part of the ring seed does not verify")
    state.set(key, partial.to_obj())
    meta["ring_seed_shares"] += 1
    if meta["ring_seed_shares"] == config.threshold:
        partials = []
        used: list[int] = []
        for index in range(1, len(config.trustees) + 1):
            stored = state.get(k_seed_share(election_id, index))
            if stored is not None:
                partials.append(beacon.decode_partial(stored))
                used.append(index)
        # Verified again and combined: x * base, the same point whoever took part.
        seed, shared = beacon.ring_seed(
            election_id, digest, config.threshold, keys.verification_keys, partials
        )
        roll = [point_from_hex(value) for _, value in state.iter_prefix(k_roll_prefix(election_id))]
        if len(roll) != meta["roll_count"] or roll_digest(roll) != digest:
            raise ValidationError("the stored roll does not match its seal")
        rings = assign_rings(election_id, roll, config.ring_size, seed=seed)
        for index, ring in enumerate(rings):
            state.set(k_ring(election_id, index), [member.to_hex() for member in ring])
        state.set(k_rings(election_id), [len(ring) for ring in rings])
        state.set(
            k_seed(election_id),
            {
                "base": beacon.ring_seed_base(election_id, digest).to_hex(),
                "height": ctx.height,
                "point": shared.to_hex(),
                "seed": seed.hex(),
                "used": used,
            },
        )
        meta["ring_seed"] = seed.hex()
        meta["ring_count"] = len(rings)
    state.set(k_meta(election_id), meta)


# -- ballots -------------------------------------------------------------------------


def _ballot_cast(state: State, ctx: TxContext) -> None:
    # 1. sizes and shape (the envelope has already bounded the size)
    payload = exact_payload(ctx.tx.payload, _KEYS_BALLOT, schema.TX_BALLOT_CAST)
    election_id = election_id_of(payload)
    raw = payload["ballot"]
    if not isinstance(raw, dict):
        raise ValidationError("malformed ballot")
    config, meta = _load(state, election_id)
    # 2. status (is_ready: key ceremony complete, roll sealed, rings assigned)
    if meta["status"] != STATUS_SETUP or not is_ready(meta):
        raise ValidationError("the election is not open")
    if not config.opens_at_ms <= ctx.time_ms < config.closes_at_ms:
        raise ValidationError("the election is not open at this block time")
    # 3. ring index
    ring_index = raw.get("ring_index")
    if not is_ring_index(ring_index) or ring_index >= meta["ring_count"]:
        raise ValidationError("the ballot names a ring the election does not have")
    # 4. key image unused
    signature = raw.get("signature")
    image_hex = signature.get("key_image") if isinstance(signature, dict) else None
    if not is_point_hex(image_hex):
        raise ValidationError("malformed key image")
    assert isinstance(image_hex, str)
    if state.has(k_image(election_id, image_hex)):
        raise ValidationError("this key has already voted")
    # strict decoding (still cheap next to the proofs)
    ballot: RankedBallot | PairwiseBallot
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        ballot = RankedBallot.from_obj(raw, config)
    else:
        ballot = PairwiseBallot.from_obj(raw, config)
    if ballot.key_image.to_hex() != image_hex or ballot.ring_index != ring_index:
        raise ValidationError("malformed ballot")  # unreachable: decoding is strict
    ring = load_ring(state, election_id, ballot.ring_index)
    if ring is None:
        raise ValidationError("the ballot names a ring the election does not have")
    # 5. the cryptography
    keys = _load_keys(state, election_id)
    if isinstance(ballot, RankedBallot):
        valid = verify_ranked_ballot(config, keys.election_key, ring, ballot)
    else:
        valid = verify_pairwise_ballot(config, keys.election_key, ring, ballot)
    if not valid:
        raise ValidationError("the ballot does not verify")

    index = meta["ballots"]
    obj = ballot.to_obj()
    state.set(k_ballot(election_id, index), obj)
    state.set(k_ballot_tx(election_id, index), ctx.tx.tx_id.hex())
    state.set(k_image(election_id, image_hex), index)
    meta["ballots"] = index + 1
    meta["ballot_digest"] = tagged_hash(
        schema.TAG_BALLOT_DIGEST, bytes.fromhex(meta["ballot_digest"]), canonical_bytes(obj)
    ).hex()
    if isinstance(ballot, RankedBallot):
        # Position 0 is the tie-break base, known only at closing; ballot k is position k + 1.
        chunk, offset = divmod(index + 1, schema.CHUNK)
        key = k_bases(election_id, chunk)
        bases = state.get(key)
        if bases is None:
            bases = [None] if chunk == 0 else []
        if len(bases) != offset:
            raise ValidationError("stored decryption bases are inconsistent")
        bases.append(ballot.box.ephemeral.to_hex())
        state.set(key, bases)
    else:
        stored = state.get(k_totals(election_id))
        if stored is None:
            totals = list(ballot.ciphertexts)
        else:
            totals = [
                Ciphertext(Point.from_hex(item["a"]), Point.from_hex(item["b"])) + ciphertext
                for item, ciphertext in zip(stored, ballot.ciphertexts)
            ]
        # A sum whose first component is the point at infinity has no decryption base:
        # the trustees' shares of it would all be the point at infinity and "decrypt" it
        # to whatever its second component says.  It is an error, never a total of zero.
        # Only voters who chose their randomness together can produce one (r and -r);
        # the ballot that completes it is refused, the earlier ones stand.
        if any(total.a.is_infinity or total.b.is_infinity for total in totals):
            raise ValidationError("the ballot would make a pairwise total with a component at infinity")
        state.set(k_totals(election_id), [total.to_obj() for total in totals])
    state.set(k_meta(election_id), meta)


# -- decryption ----------------------------------------------------------------------


def _used(records: Mapping[int, Mapping[str, Any]], position: int) -> list[int]:
    """The sequence numbers of the batches that decide ``position``."""
    chunk, offset = divmod(position, schema.CHUNK)
    return list(records[chunk]["used"][offset])


def _decrypt_share(state: State, ctx: TxContext) -> None:
    payload = exact_payload(ctx.tx.payload, _KEYS_BATCH, schema.TX_DECRYPT_SHARE)
    election_id = election_id_of(payload)
    config, meta = _load(state, election_id)
    trustee = _trustee_index(config, ctx.tx.signer)
    if meta["status"] != STATUS_CLOSED:
        raise ValidationError("decryption shares are accepted only while the election is closed")
    batch = DecryptionBatch.from_obj(payload["batch"])
    if batch.trustee != trustee:
        raise ValidationError("a trustee may only publish its own decryption shares")
    first, count = batch.first_position, len(batch.points)
    end = first + count
    positions = meta["positions"]
    if end > positions:
        raise ValidationError("the batch covers positions the election does not have")
    chunks = range(first // schema.CHUNK, (end - 1) // schema.CHUNK + 1)

    def span(chunk: int) -> tuple[int, int]:
        """The part of the batch that lies in ``chunk``, as offsets into the chunk."""
        start = chunk * schema.CHUNK
        return max(first, start) - start, min(end, start + schema.CHUNK) - start

    covers: dict[int, str] = {}
    for chunk in chunks:
        low, high = span(chunk)
        cover = state.get(k_cover(election_id, trustee, chunk))
        if cover is None:
            cover = "0" * chunk_length(positions, chunk)
        if "1" in cover[low:high]:
            raise ValidationError("this trustee has already covered one of these positions")
        covers[chunk] = cover[:low] + "1" * (high - low) + cover[high:]

    keys = _load_keys(state, election_id)
    bases = load_bases(state, election_id, first, count)
    if not decryption.verify_batch(election_id, keys.verification_keys[trustee - 1], bases, batch):
        raise ValidationError("the decryption batch does not verify")

    sequence = meta["batches"]
    state.set(k_batch(election_id, sequence), batch.to_obj())
    meta["batches"] = sequence + 1
    for chunk, cover in covers.items():
        state.set(k_cover(election_id, trustee, chunk), cover)

    threshold = config.threshold
    known: dict[int, DecryptionBatch] = {sequence: batch}

    def batch_number(number: int) -> DecryptionBatch:
        found = known.get(number)
        if found is None:
            found = DecryptionBatch.from_obj(state.get(k_batch(election_id, number)))
            known[number] = found
        return found

    ranked = config.ballot_mode == MODE_ENCRYPTED_RANKING
    records: dict[int, dict[str, Any]] = {}
    due: list[int] = []  # positions that reach the threshold with this batch
    for chunk in chunks:
        low, high = span(chunk)
        length = chunk_length(positions, chunk)
        record = state.get(k_dec(election_id, chunk))
        if record is None:
            record = {
                "combined": [None] * length,
                "opened": [None] * length,
                "used": [[] for _ in range(length)],
            }
        records[chunk] = record
        for offset in range(low, high):
            used = record["used"][offset]
            if len(used) < threshold:
                used.append(sequence)
                if len(used) == threshold:
                    due.append(chunk * schema.CHUNK + offset)
    if due:
        # The first `threshold` batches in chain order decide a position.  They are
        # handed, in that order, to combine_batches together with the bases they were
        # made for: it verifies each of them against those bases once more and only
        # then combines, so no point is ever combined on trust.
        numbers = sorted(
            {number for position in due for number in _used(records, position)}
        )
        sources = [batch_number(number) for number in numbers]
        window_first = min(source.first_position for source in sources)
        window_end = max(source.first_position + len(source.points) for source in sources)
        window = load_bases(state, election_id, window_first, window_end - window_first)
        try:
            shared_points = decryption.combine_batches(
                election_id,
                threshold,
                keys.verification_keys,
                window,
                sources,
                first_position=window_first,
                positions=due,
            )
        except CryptoError as exc:
            raise ValidationError(f"the decryption shares cannot be combined: {exc}") from exc
        for position, shared in zip(due, shared_points):
            chunk, offset = divmod(position, schema.CHUNK)
            record = records[chunk]
            record["combined"][offset] = shared.to_hex()
            if ranked and position >= 1:
                ballot = _load_ballot(state, config, election_id, position - 1)
                assert isinstance(ballot, RankedBallot)
                ranking = open_ranked_ballot(config, keys.election_key, ballot, shared)
                record["opened"][offset] = False if ranking is None else list(ranking)
        meta["combined"] += len(due)
    for chunk, record in records.items():
        state.set(k_dec(election_id, chunk), record)
    state.set(k_meta(election_id), meta)


# -- the end of a block ----------------------------------------------------------------


def tie_break_base(election_id: bytes, ballot_digest: bytes) -> Point:
    """Position 0 of an election's decryption bases.

    Hashed to the curve from the election id and the digest of every accepted
    ballot, so nobody knows its discrete logarithm and it is fixed only when
    the ballot box is.
    """
    return hash_to_point(schema.TAG_TIE_BASE, election_id, ballot_digest)


def tie_seed_from(election_id: bytes, shared: Point) -> bytes:
    """The tie-break seed: a tagged hash of the election id and ``x * tie_break_base``."""
    return tagged_hash(schema.TAG_TIE_SEED, election_id, shared.to_bytes())


def _empty_result(config: ElectionConfig) -> dict[str, Any]:
    n = config.n_candidates
    return {
        "ballots": 0,
        "condorcet_winner": None,
        "counted": 0,
        "irv_winner": None,
        "mode": config.ballot_mode,
        "note": "no ballots were cast",
        "pairwise": [[0] * n for _ in range(n)],
        "rule": config.tally_rule,
        "spoiled": 0,
        "tally": None,
        "tie_seed": None,
        "winner": None,
        "winners_differ": False,
    }


def _result(
    config: ElectionConfig, outcome: TallyResult, ballots: int, spoiled: int, tie_seed: bytes
) -> dict[str, Any]:
    differ = (
        outcome.condorcet_winner is not None
        and outcome.irv_winner is not None
        and outcome.condorcet_winner != outcome.irv_winner
    )
    return {
        "ballots": ballots,
        "condorcet_winner": outcome.condorcet_winner,
        "counted": ballots - spoiled,
        "irv_winner": outcome.irv_winner,
        "mode": config.ballot_mode,
        "note": None,
        "pairwise": [list(row) for row in outcome.pairwise],
        "rule": config.tally_rule,
        "spoiled": spoiled,
        "tally": outcome.to_obj(),
        "tie_seed": tie_seed.hex(),
        "winner": outcome.winner,
        "winners_differ": differ,
    }


def _close(state: State, election_id: bytes, config: ElectionConfig, meta: dict[str, Any], height: int) -> None:
    """Voting is over: fix the decryption bases, or finish at once if nobody voted."""
    meta["closed_height"] = height
    ballots = meta["ballots"]
    if ballots == 0:
        state.set(k_result(election_id), _empty_result(config))
        _finish(state, election_id, meta, STATUS_TALLIED, height)
        return
    tie_base = tie_break_base(election_id, bytes.fromhex(meta["ballot_digest"])).to_hex()
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        first = state.get(k_bases(election_id, 0))
        if not isinstance(first, list) or not first or first[0] is not None:
            raise ValidationError("stored decryption bases are inconsistent")
        first[0] = tie_base
        state.set(k_bases(election_id, 0), first)
        meta["positions"] = ballots + 1
    else:
        totals = state.get(k_totals(election_id))
        if not isinstance(totals, list) or len(totals) != len(pairs(config.n_candidates)):
            raise ValidationError("stored totals are inconsistent")
        bases: list[str] = [tie_base]
        for total in totals:
            base = total.get("a") if isinstance(total, dict) else None
            # A total whose first component is the point at infinity has no encoding
            # (ballot_cast refuses the ballot that would produce one), so this is a
            # corrupt state: an error, never "a total of zero".
            if not isinstance(base, str) or not is_point_hex(base):
                raise ValidationError("a stored total has no decryption base")
            bases.append(base)
        # One chunk of at most CHUNK positions per key, exactly as in ranked mode.
        for chunk in range(chunk_count(len(bases))):
            start = chunk * schema.CHUNK
            state.set(k_bases(election_id, chunk), bases[start : start + schema.CHUNK])
        meta["positions"] = len(bases)
    meta["status"] = STATUS_CLOSED
    state.set(k_meta(election_id), meta)


def _combined(state: State, election_id: bytes, positions: int) -> tuple[list[str], list[Any]]:
    """Every combined point (hex) and every opened ranking, by position."""
    combined: list[str] = []
    opened: list[Any] = []
    for chunk in range(chunk_count(positions)):
        record = state.get(k_dec(election_id, chunk))
        if not isinstance(record, dict):
            raise ValidationError("decryption record is missing")
        combined.extend(record["combined"])
        opened.extend(record["opened"])
    if len(combined) != positions or any(not isinstance(item, str) for item in combined):
        raise ValidationError("a position has no combined point")
    return combined, opened


def _tally(state: State, election_id: bytes, config: ElectionConfig, meta: dict[str, Any], height: int) -> None:
    """Every position is combined: count, and store the result."""
    ballots = meta["ballots"]
    n = config.n_candidates
    combined, opened = _combined(state, election_id, meta["positions"])
    tie_seed = tie_seed_from(election_id, point_from_hex(combined[0]))
    spoiled = 0
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        rankings: list[tuple[int, ...]] = []
        for entry in opened[1:]:
            if entry is False:
                spoiled += 1
            elif isinstance(entry, list):
                rankings.append(tuple(entry))
            else:
                raise ValidationError("a ballot was not opened")
        outcome = tally(config.tally_rule, n, rankings=rankings, tie_seed=tie_seed)
    else:
        totals = state.get(k_totals(election_id))
        if not isinstance(totals, list) or len(totals) + 1 != len(combined):
            raise ValidationError("stored totals are inconsistent")
        values = [
            dlog.solve(Point.from_hex(total["b"]) - Point.from_hex(shared), ballots)
            for total, shared in zip(totals, combined[1:])
        ]
        matrix = matrix_from_totals(n, values, ballots)
        outcome = tally(config.tally_rule, n, pairwise=matrix, tie_seed=tie_seed)
    state.set(k_result(election_id), _result(config, outcome, ballots, spoiled, tie_seed))
    _finish(state, election_id, meta, STATUS_TALLIED, height)


class _TallyFailed(Exception):
    """The decrypted values of an election do not make a tally."""


def _step(state: State, election_id: bytes, ctx: BlockContext) -> None:
    """Move one unfinished election as far as this block's time and the state allow."""
    config, meta = _load(state, election_id)
    if meta["status"] == STATUS_SETUP:
        limits = schema.deadline_heights(meta)
        ceremony_at, seed_at = limits["ceremony"], limits["ring_seed"]
        if ceremony_at is not None and ctx.height >= ceremony_at:
            _fail(state, election_id, meta, _deadline(FAILURE_CEREMONY_DEADLINE, ceremony_at, meta), ctx.height)
            return
        if seed_at is not None and ctx.height >= seed_at:
            _fail(state, election_id, meta, _deadline(FAILURE_RING_SEED_DEADLINE, seed_at, meta), ctx.height)
            return
        if ctx.time_ms < config.opens_at_ms:
            return
        if not is_ready(meta):
            failure = {
                "dkg_complete": bool(meta["dkg_complete"]),
                "reason": FAILURE_NOT_READY,
                "ring_seed": meta["ring_seed"] is not None,
                "roll_sealed": bool(meta["roll_sealed"]),
            }
            _fail(state, election_id, meta, failure, ctx.height)
            return
        if ctx.time_ms < config.closes_at_ms:
            return
        _close(state, election_id, config, meta, ctx.height)
    if meta["status"] == STATUS_CLOSED:
        if meta["combined"] == meta["positions"]:
            try:
                _tally(state, election_id, config, meta, ctx.height)
            except MediVoteError as exc:
                # A combined value that is inconsistent (a total that does not decode).
                raise _TallyFailed(str(exc)) from exc
            return
        decryption_at = schema.deadline_heights(meta)["decryption"]
        if decryption_at is not None and ctx.height >= decryption_at:
            _fail(
                state, election_id, meta, _deadline(FAILURE_DECRYPTION_DEADLINE, decryption_at, meta), ctx.height
            )


def _deadline(reason: str, deadline_height: int, meta: Mapping[str, Any]) -> dict[str, Any]:
    """The failure record of a missed deadline: what was due, by when, and how far it got."""
    failure: dict[str, Any] = {"deadline_height": deadline_height, "reason": reason}
    if reason == FAILURE_CEREMONY_DEADLINE:
        failure.update(
            {
                "dkg_commits": int(meta["dkg_commits"]),
                "dkg_hashes": int(meta["dkg_hashes"]),
                "dkg_ready": int(meta["dkg_ready"]),
                "dkg_shares": int(meta["dkg_shares"]),
            }
        )
    elif reason == FAILURE_RING_SEED_DEADLINE:
        failure["ring_seed_shares"] = int(meta["ring_seed_shares"])
    else:
        failure.update({"combined": int(meta["combined"]), "positions": int(meta["positions"])})
    return failure


def end_block(state: State, ctx: BlockContext) -> None:
    """The end-of-block hook: open, close, fail and tally elections.  Never raises.

    Each unfinished election is advanced on a fork of the state, so whatever
    goes wrong with one leaves no half-done change behind and never touches
    another: that election is marked ``failed`` with the reason instead.
    """
    for key, _ in list(state.iter_prefix(schema.INDEX_ACTIVE)):
        try:
            election_id = bytes.fromhex(key[len(schema.INDEX_ACTIVE) :])
        except ValueError:
            continue
        fork = state.fork()
        try:
            _step(fork, election_id, ctx)
            fork.commit_into_parent()
            continue
        except _TallyFailed as exc:
            failure = {"detail": str(exc)[:MAX_REASON_CHARS], "reason": FAILURE_TALLY}
        except Exception as exc:  # a bug must fail one election, not the chain
            failure = {"detail": type(exc).__name__, "reason": FAILURE_INTERNAL}
        try:
            meta = load_meta(state, election_id)
        except MediVoteError:
            meta = None
        if meta is None:  # nothing left to mark: stop looking at it
            state.delete(key)
            continue
        _fail(state, election_id, meta, failure, ctx.height)


def install(app: ChainApp) -> None:
    """Register every election transaction handler and the end-of-block hook on ``app``."""
    app.register(schema.TX_ELECTION_CREATE, _election_create, signed=True)
    app.register(schema.TX_DKG_PRECOMMIT, _dkg_precommit, signed=True)
    app.register(schema.TX_DKG_COMMIT, _dkg_commit, signed=True)
    app.register(schema.TX_DKG_SHARES, _dkg_shares, signed=True)
    app.register(schema.TX_DKG_COMPLAINT, _dkg_complaint, signed=True)
    app.register(schema.TX_DKG_READY, _dkg_ready, signed=True)
    app.register(schema.TX_ROLL_ADD, _roll_add, signed=True)
    app.register(schema.TX_ROLL_SEAL, _roll_seal, signed=True)
    app.register(schema.TX_RING_SEED_SHARE, _ring_seed_share, signed=True)
    app.register(schema.TX_BALLOT_CAST, _ballot_cast, signed=False)
    app.register(schema.TX_DECRYPT_SHARE, _decrypt_share, signed=True)
    app.on_end_block(end_block)
