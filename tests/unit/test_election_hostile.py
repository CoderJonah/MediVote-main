"""Hostile payloads: whatever a client sends, a handler answers with a clean rejection.

For every transaction type a transaction the chain would accept is taken and
each part of its payload, at every depth, is replaced by junk, removed or
duplicated.  Each variant must either be accepted (a few are simply other
valid transactions) or be rejected with a ``ValidationError`` raised by the
handler on purpose.  ``ChainApp`` turns an unexpected exception in a handler
into "transaction handler failed": that is a bug here, and these tests fail
on it.
"""

import pytest

from medivote.chain.tx import signed_tx, unsigned_tx
from medivote.election import schema, txs
from medivote.errors import ValidationError
from medivote.protocol.dkg import make_complaint

from .test_election_decrypt import RANKED, closed_world
from .test_election_support import CHAIN, World

JUNK = [None, True, 0, -1, 7, 2**53 - 1, "", "x", "00", "zz" * 33, "02" + "00" * 32, "ab" * 32, [], [1], {}, {"a": 1}]


def variants(value):
    """Every value that differs from ``value`` in one place: junk, a missing part, an extra part."""
    for junk in JUNK:
        if junk != value or type(junk) is not type(value):
            yield junk
    if isinstance(value, dict):
        for key in value:
            for changed in variants(value[key]):
                yield {**value, key: changed}
            yield {k: v for k, v in value.items() if k != key}
        yield {**value, "zz_extra": 1}
    elif isinstance(value, list) and value:
        for index in sorted({0, len(value) - 1}):
            for changed in variants(value[index]):
                yield value[:index] + [changed] + value[index + 1 :]
        yield value[:-1]
        yield value + value[-1:]


def hammer(world, tx, signer=None, time_ms=None):
    """Send every variant of ``tx``'s payload; return how many were refused."""
    world.app.check_tx(tx, time_ms=time_ms)  # the original is acceptable
    payload = tx.to_obj()["payload"]
    refused = total = 0
    for changed in variants(payload):
        if not isinstance(changed, dict):
            continue  # a transaction payload is an object: the envelope's business
        total += 1
        try:
            if signer is None:
                candidate = unsigned_tx(CHAIN, tx.type, changed)
            else:
                candidate = signed_tx(CHAIN, tx.type, changed, signer)
        except ValidationError:
            refused += 1  # not even a transaction
            continue
        try:
            world.app.check_tx(candidate, time_ms=time_ms)
        except ValidationError as exc:
            assert "handler failed" not in str(exc), (tx.type, changed, str(exc))
            refused += 1
    assert total >= 15
    return refused, total


@pytest.fixture(scope="module")
def dealt():
    world = World(label="hostile-dealt").create().precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.block([world.tx_roll_add(world.voters[:4])])
    world.receive_all()
    return world


def test_hostile_election_create():
    world = World(label="hostile-create")
    refused, total = hammer(world, world.tx_create(), world.admin)
    assert refused > total // 2  # some variants are other valid definitions (another title, another time)


def test_hostile_ceremony_messages(dealt):
    fresh = World(label="hostile-fresh").create()
    fresh.make_sessions()
    refused, total = hammer(fresh, fresh.tx_precommit(1), fresh.trustee_keys[0])
    assert refused == total - 1  # one variant is another 32-byte hash: nothing can tell it from a real one yet
    fresh.precommit()
    refused, total = hammer(fresh, fresh.tx_commit(1), fresh.trustee_keys[0])
    assert refused == total
    fresh.block([fresh.tx_commit(i) for i in (1, 2, 3)])
    refused, total = hammer(fresh, fresh.tx_shares(2), fresh.trustee_keys[1])
    assert refused == total
    world = dealt
    refused, total = hammer(world, world.tx_ready(3), world.trustee_keys[2])
    assert refused == total
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    refused, total = hammer(world, txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]), world.trustee_keys[1])
    assert refused == total


def test_hostile_roll_messages(dealt):
    world = dealt
    refused, total = hammer(world, world.tx_roll_add(world.voters[4:]), world.registrar)
    assert refused == total
    refused, total = hammer(world, world.tx_roll_seal(), world.registrar)
    assert refused == total


def test_hostile_ring_seed_shares():
    world = World(label="hostile-seed").create().run_dkg().run_roll(seed=False)
    refused, total = hammer(world, world.tx_seed_share(2), world.trustee_keys[1])
    assert refused == total


@pytest.mark.parametrize("mode", ["encrypted_ranking", "pairwise"])
def test_hostile_ballots(mode):
    world = World(mode=mode, label="hostile-ballot-" + mode, n_voters=3).setup().open()
    world.block([world.tx_ballot(0, (0, 1, 2, 3))])
    refused, total = hammer(world, world.tx_ballot(1, (1, 0, 2, 3)))
    assert refused == total
    # and every variant of a ballot whose key has voted is refused as well (most of them before any decoding)
    spent = world.blocks[-1].txs[0]
    payload = spent.to_obj()["payload"]
    for changed in variants(payload):
        if isinstance(changed, dict):
            with pytest.raises(ValidationError) as caught:
                world.app.check_tx(unsigned_tx(CHAIN, schema.TX_BALLOT_CAST, changed))
            assert "handler failed" not in str(caught.value)


def test_hostile_decryption_batches():
    world = closed_world("hostile-decrypt", RANKED)
    refused, total = hammer(world, world.tx_decrypt(1), world.trustee_keys[0])
    assert refused == total
    world.block([world.tx_decrypt(1, 0, 3)])
    refused, total = hammer(world, world.tx_decrypt(2, 2, 3), world.trustee_keys[1])
    assert refused == total


def test_wrong_kind_of_transaction_for_every_type(dealt):
    """A payload of one type sent under every other type's name is refused cleanly."""
    world = dealt
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    samples = [
        world.tx_create(),
        world.tx_precommit(1),
        world.tx_seed_share(1, partial=world.ready_proof(1)),
        world.tx_commit(1),
        world.tx_shares(1),
        txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]),
        world.tx_ready(1),
        world.tx_roll_add(world.voters[4:]),
        world.tx_roll_seal(),
    ]
    signers = [world.admin, world.registrar, world.stranger] + world.trustee_keys
    for sample in samples:
        payload = sample.to_obj()["payload"]
        for tx_type in schema.TX_TYPES:
            if tx_type == sample.type:
                continue
            candidates = (
                [unsigned_tx(CHAIN, tx_type, payload)]
                if tx_type in schema.UNSIGNED_TX_TYPES
                else [signed_tx(CHAIN, tx_type, payload, signer) for signer in signers]
            )
            for candidate in candidates:
                # every type has its own key set, so no payload passes for another type
                with pytest.raises(ValidationError) as caught:
                    world.app.check_tx(candidate)
                assert "handler failed" not in str(caught.value)
