"""Headers, blocks and check_block, on chains signed by real validator keys.

``Net`` builds a small permissioned network and valid chains for it; the block
store tests reuse it.
"""
import copy
import dataclasses

import pytest

from medivote.chain.block import (
    Block,
    Header,
    check_block,
    commit_finalises,
    commit_hash,
    commit_is_well_formed,
    compute_tx_root,
    make_block,
)
from medivote.chain.commit import PRECOMMIT, PREVOTE, SIG_TAG_VOTE, Commit, CommitSig, verify_commit, vote_sign_bytes
from medivote.chain.genesis import BLOCK_OVERHEAD_BYTES, ChainParams, Genesis
from medivote.chain.tx import MAX_PAYLOAD_DEPTH, SIG_TAG_TX, Tx, signed_tx, unsigned_tx
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import canonical_bytes, canonical_loads, hash_obj, tagged_hash
from medivote.crypto.merkle import merkle_root, verify_merkle_proof
from medivote.crypto.sigs import SigningKey
from medivote.errors import ChainError, EncodingError

CHAIN = "test-chain"
GENESIS_TIME = 1_800_000_000_000


class Net:
    """Validators, an administrator and a genesis document, plus helpers to build valid chains."""

    def __init__(self, n=4, chain_id=CHAIN, params=None, powers=None):
        self.chain_id = chain_id
        self.keys = sorted((SigningKey.generate() for _ in range(n)), key=lambda k: k.public_key)
        self.admin = SigningKey.generate()
        self.user = SigningKey.generate()
        powers = powers or [1] * n
        self.validators = ValidatorSet([Validator(k.public_key, powers[i], f"v{i}") for i, k in enumerate(self.keys)])
        self.genesis = Genesis(chain_id, GENESIS_TIME, self.validators, (self.admin.public_key,), params or ChainParams())
        self._counter = 0

    def state_root(self, height):
        return tagged_hash("test/state", height.to_bytes(8, "big"))  # a stand-in for the state machine

    def commit(self, block_hash, height, *, round_=0, signers=None, chain_id=None, vote_type=PRECOMMIT):
        message = vote_sign_bytes(chain_id or self.chain_id, height, round_, vote_type, block_hash)
        chosen = sorted(self.keys if signers is None else signers, key=lambda k: k.public_key)
        return Commit(height, round_, block_hash, tuple(CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, message)) for k in chosen))

    def commit_for(self, block, **kwargs):
        return self.commit(block.hash(), block.header.height, **kwargs)

    def tx(self, signed=True, **payload):
        self._counter += 1
        body = {"n": self._counter, **payload}
        if signed:
            return signed_tx(self.chain_id, "note", body, self.user)
        return unsigned_tx(self.chain_id, "ballot_cast", body)

    def txs(self, count):
        return [self.tx(signed=i % 3 != 2) for i in range(count)]

    def block(self, prev=None, prev_commit=None, *, txs=None, time_ms=None, **overrides):
        """A valid block after ``prev`` (or block 1 when ``prev`` is None)."""
        height = 1 if prev is None else prev.header.height + 1
        if prev is not None and prev_commit is None:
            prev_commit = self.commit_for(prev)
        fields = dict(
            chain_id=self.chain_id,
            height=height,
            time_ms=(GENESIS_TIME if prev is None else prev.header.time_ms) + 2000 if time_ms is None else time_ms,
            prev_hash=self.genesis.hash() if prev is None else prev.hash(),
            txs=self.txs(3) if txs is None else txs,
            state_root=self.state_root(height),
            validators_hash=self.validators.digest(),
            proposer=self.validators.proposer(height, 0),
            last_commit=prev_commit,
        )
        fields.update(overrides)
        return make_block(**fields)

    def chain(self, length, txs_per_block=3):
        """``[(block, commit), ...]`` for heights 1..length; every block is final."""
        out = []
        prev = prev_commit = None
        for _ in range(length):
            block = self.block(prev, prev_commit, txs=self.txs(txs_per_block))
            # vary who signs, as a real network does
            signers = self.keys if block.header.height % 2 else self.keys[: self.validators.quorum_power]
            commit = self.commit_for(block, round_=block.header.height % 3, signers=signers)
            out.append((block, commit))
            prev, prev_commit = block, commit
        return out

    def check(self, block, prev=None):
        """check_block against ``prev`` (a block) or the genesis document."""
        if prev is None:
            check_block(block, genesis=self.genesis, prev_hash=self.genesis.hash(), prev_time_ms=GENESIS_TIME)
        else:
            check_block(block, genesis=self.genesis, prev_hash=prev.hash(), prev_time_ms=prev.header.time_ms)


def rebuild(block, **header_changes):
    """The same body under a changed header (the header is NOT made consistent again)."""
    return Block(dataclasses.replace(block.header, **header_changes), block.txs, block.last_commit)


def rebody(net, block, *, txs=None, last_commit="same"):
    """A changed body under a header recomputed to match, as an attacker who can rehash would send."""
    new_txs = block.txs if txs is None else tuple(txs)
    new_commit = block.last_commit if last_commit == "same" else last_commit
    header = dataclasses.replace(block.header, tx_root=compute_tx_root(new_txs), last_commit_hash=commit_hash(new_commit))
    return Block(header, new_txs, new_commit)


@pytest.fixture(scope="module")
def net():
    return Net()


@pytest.fixture(scope="module")
def chain(net):
    return net.chain(5)


# -- headers -----------------------------------------------------------------


def test_header_round_trip_and_hash(chain):
    header = chain[2][0].header
    obj = header.to_obj()
    assert set(obj) == {"chain_id", "height", "last_commit_hash", "prev_hash", "proposer", "state_root", "time_ms", "tx_root", "validators_hash"}
    assert Header.from_obj(copy.deepcopy(obj)) == header
    assert header.hash() == hash_obj("medivote/block/header", obj) == Header.from_obj(obj).hash()
    assert len(header.hash()) == 32 and hash(Header.from_obj(obj)) == hash(header)


def test_header_hash_covers_every_field(chain):
    header = chain[2][0].header
    other = bytes([header.prev_hash[0] ^ 1]) + header.prev_hash[1:]
    changes = dict(chain_id="other-chain", height=header.height + 1, time_ms=header.time_ms + 1, prev_hash=other,
                   tx_root=other, state_root=other, validators_hash=other, proposer=other, last_commit_hash=other)
    assert set(changes) == {f.name for f in dataclasses.fields(Header) if f.init}
    hashes = {header.hash()}
    for name, value in changes.items():
        changed = dataclasses.replace(header, **{name: value})
        assert changed != header
        hashes.add(changed.hash())
    assert len(hashes) == len(changes) + 1


@pytest.mark.parametrize(
    "changes",
    [
        {"chain_id": "Bad"}, {"chain_id": ""}, {"chain_id": None}, {"chain_id": 3},
        {"height": 0}, {"height": -1}, {"height": True}, {"height": 1.0}, {"height": "1"}, {"height": 2**53}, {"height": None},
        {"time_ms": -1}, {"time_ms": True}, {"time_ms": 1.5}, {"time_ms": 2**53}, {"time_ms": None},
        {"prev_hash": b"short"}, {"prev_hash": bytes(33)}, {"prev_hash": "00" * 32}, {"prev_hash": None}, {"prev_hash": bytearray(32)},
        {"tx_root": bytes(31)}, {"state_root": bytes(31)}, {"validators_hash": bytes(31)}, {"last_commit_hash": bytes(31)},
        {"proposer": bytes(31)}, {"proposer": bytes(33)}, {"proposer": None},
    ],
)
def test_header_constructor_rejects_bad_fields(chain, changes):
    with pytest.raises(ChainError):
        dataclasses.replace(chain[0][0].header, **changes)


def test_header_from_obj_is_strict(chain):
    good = chain[1][0].header.to_obj()
    mutations = [
        lambda o: o.pop("state_root"),
        lambda o: o.update(extra=1),
        lambda o: o.update(height="2"),
        lambda o: o.update(height=True),
        lambda o: o.update(height=0),
        lambda o: o.update(height=2.0),
        lambda o: o.update(time_ms=None),
        lambda o: o.update(time_ms=False),
        lambda o: o.update(chain_id=1),
        lambda o: o.update(chain_id="X"),
        lambda o: o.update(prev_hash=o["prev_hash"].upper()),
        lambda o: o.update(prev_hash=o["prev_hash"][:-2]),
        lambda o: o.update(prev_hash=o["prev_hash"] + "00"),
        lambda o: o.update(prev_hash=5),
        lambda o: o.update(prev_hash=None),
        lambda o: o.update(tx_root="zz" * 32),
        lambda o: o.update(state_root=""),
        lambda o: o.update(validators_hash=[1]),
        lambda o: o.update(proposer=o["proposer"][:-2]),
        lambda o: o.update(last_commit_hash=o["last_commit_hash"][1:]),
    ]
    for mutate in mutations:
        bad = copy.deepcopy(good)
        mutate(bad)
        with pytest.raises(ChainError):
            Header.from_obj(bad)
    for not_an_object in (None, [], "header", 5):
        with pytest.raises(ChainError):
            Header.from_obj(not_an_object)


# -- blocks ------------------------------------------------------------------


def test_block_round_trip(net, chain):
    limit = net.genesis.params.max_block_bytes
    for block, _ in chain:
        data = block.encode()
        assert data == canonical_bytes(block.to_obj())
        again = Block.decode(data, limit)
        assert again == block and again.hash() == block.hash() == block.header.hash() and hash(again) == hash(block)
        assert again.encode() == data and Block.from_obj(block.to_obj()) == block
        assert again.txs == block.txs and again.last_commit == block.last_commit
        assert [tx.signature_valid() for tx in again.txs] == [tx.is_signed for tx in block.txs]
        assert Block.decode(data, len(data)) == block
        with pytest.raises(EncodingError, match="too large"):
            Block.decode(data, len(data) - 1)
    assert chain[0][0].last_commit is None and chain[1][0].last_commit == chain[0][1]
    for bad_limit in (0, -1, True, None, 1.5):
        with pytest.raises(ChainError):
            Block.decode(chain[0][0].encode(), bad_limit)


def test_block_embeds_each_transaction_encoding_verbatim(chain):
    block = chain[1][0]
    for tx in block.txs:
        assert tx.encode() in block.encode()
    assert block.header.tx_root == compute_tx_root(block.txs) == merkle_root([tx.encode() for tx in block.txs])
    assert compute_tx_root([]) == merkle_root([])


def test_block_decode_accepts_only_canonical_bytes(net, chain):
    block = chain[1][0]
    data = block.encode()
    limit = net.genesis.params.max_block_bytes
    for bad in (data + b" ", b" " + data, data[:-1], data.replace(b'"header":', b'"header": ', 1), b"", b"\xff", b"[" * 100_000):
        with pytest.raises(EncodingError):
            Block.decode(bad, limit)
    for bad_obj in (None, [], {}, {"header": block.header.to_obj()}):
        with pytest.raises(ChainError):
            Block.decode(canonical_bytes(bad_obj), limit)


def test_block_from_obj_is_strict(chain):
    good = chain[2][0].to_obj()
    assert Block.from_obj(copy.deepcopy(good))
    mutations = [
        lambda o: o.pop("txs"),
        lambda o: o.pop("last_commit"),
        lambda o: o.update(extra=1),
        lambda o: o.update(txs=None),
        lambda o: o.update(txs={}),
        lambda o: o.update(txs=tuple(o["txs"])),
        lambda o: o.update(txs=[None]),
        lambda o: o.update(txs=["tx"]),
        lambda o: o["txs"][0].pop("type"),
        lambda o: o["txs"][0].update(chain_id="BAD"),
        lambda o: o["txs"][0].update(payload=[]),
        lambda o: o["txs"][0].update(signer=None),
        lambda o: o["txs"][0].update(signature="00"),
        lambda o: o.update(header=None),
        lambda o: o["header"].pop("height"),
        lambda o: o["header"].update(height=0),
        lambda o: o.update(last_commit=[]),
        lambda o: o.update(last_commit=5),
        lambda o: o["last_commit"].pop("round"),
        lambda o: o["last_commit"].update(height=-1),
        lambda o: o["last_commit"].update(round=True),
        lambda o: o["last_commit"].update(block_hash="00"),
        lambda o: o["last_commit"].update(signatures=None),
        lambda o: o["last_commit"]["signatures"][0].update(validator="zz"),
        lambda o: o["last_commit"]["signatures"][0].pop("signature"),
        lambda o: o["last_commit"].update(signatures=o["last_commit"]["signatures"] * 100),  # 300+ entries
    ]
    for mutate in mutations:
        bad = copy.deepcopy(good)
        mutate(bad)
        with pytest.raises(ChainError):
            Block.from_obj(bad)
    for not_an_object in (None, [], "block", 5):
        with pytest.raises(ChainError):
            Block.from_obj(not_an_object)


def test_block_constructor_validates_its_parts(net, chain):
    block, commit = chain[1]
    assert Block(block.header, list(block.txs), block.last_commit) == block  # a list becomes a tuple
    assert isinstance(Block(block.header, list(block.txs), block.last_commit).txs, tuple)
    bad_commits = [
        "commit",
        commit.to_obj(),
        Commit(True, 0, commit.block_hash, commit.signatures),  # type: ignore[arg-type]
        Commit(-1, 0, commit.block_hash, commit.signatures),
        Commit(2**53, 0, commit.block_hash, commit.signatures),
        Commit(1, 2**53, commit.block_hash, commit.signatures),
        Commit(1, -1, commit.block_hash, commit.signatures),
        Commit(1, 0, commit.block_hash[:-1], commit.signatures),
        Commit(1, 0, commit.block_hash.hex(), commit.signatures),  # type: ignore[arg-type]
        Commit(1, 0, commit.block_hash, list(commit.signatures)),  # type: ignore[arg-type]
        Commit(1, 0, commit.block_hash, ("sig",)),  # type: ignore[arg-type]
        Commit(1, 0, commit.block_hash, (CommitSig(b"short", bytes(64)),)),
        Commit(1, 0, commit.block_hash, (CommitSig(bytes(32), bytes(63)),)),
        Commit(1, 0, commit.block_hash, commit.signatures * 70),  # more than 200
    ]
    for bad in bad_commits:
        assert not commit_is_well_formed(bad)
        with pytest.raises(ChainError):
            Block(block.header, block.txs, bad)  # type: ignore[arg-type]
        with pytest.raises(ChainError):
            commit_hash(bad)  # type: ignore[arg-type]
        assert not commit_finalises(bad, net.genesis, 1, commit.block_hash)
    assert commit_is_well_formed(commit) and not commit_is_well_formed(None)
    for bad_txs in (None, "txs", [None], [block.txs[0].to_obj()], block.txs[0]):
        with pytest.raises(ChainError):
            Block(block.header, bad_txs, block.last_commit)  # type: ignore[arg-type]
    with pytest.raises(ChainError):
        Block(block.header.to_obj(), block.txs, block.last_commit)  # type: ignore[arg-type]
    with pytest.raises(ChainError):
        make_block(chain_id=CHAIN, height=1, time_ms=1, prev_hash=bytes(32), txs=["tx"], state_root=bytes(32),  # type: ignore[list-item]
                   validators_hash=bytes(32), proposer=bytes(32), last_commit=None)
    with pytest.raises(dataclasses.FrozenInstanceError):
        block.txs = ()  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        block.header.height = 9  # type: ignore[misc]


def test_commit_hash_separates_none_and_every_commit_field(net, chain):
    commit = chain[1][1]
    variants = [
        None,
        commit,
        Commit(commit.height + 1, commit.round, commit.block_hash, commit.signatures),
        Commit(commit.height, commit.round + 1, commit.block_hash, commit.signatures),
        Commit(commit.height, commit.round, bytes(32), commit.signatures),
        Commit(commit.height, commit.round, commit.block_hash, commit.signatures[:-1]),
        Commit(commit.height, commit.round, commit.block_hash, commit.signatures[::-1]),
        Commit(commit.height, commit.round, commit.block_hash, ()),
    ]
    assert len({commit_hash(v) for v in variants}) == len(variants)
    assert commit_hash(Commit.from_obj(commit.to_obj())) == commit_hash(commit)
    assert all(len(commit_hash(v)) == 32 for v in variants)


def test_commit_hash_of_no_commit_is_a_fixed_value_no_commit_can_produce(chain):
    # Block 1 commits to "no last commit" with this constant; it is part of the block format.
    assert commit_hash(None) == tagged_hash("medivote/block/commit", b"none")
    assert commit_hash(None) != tagged_hash("medivote/block/commit", b"commit", b"none")
    for _, commit in chain:
        assert commit_hash(commit) == tagged_hash("medivote/block/commit", b"commit", canonical_bytes(commit.to_obj()))


def test_commit_finalises_exactly_one_block_at_one_height(net, chain):
    block, commit = chain[2]
    height, block_hash = block.header.height, block.hash()
    genesis = net.genesis
    assert commit_finalises(commit, genesis, height, block_hash)
    quorum = net.validators.quorum_power
    assert commit_finalises(net.commit(block_hash, height, signers=net.keys[:quorum]), genesis, height, block_hash)
    # Real signatures by every validator, but over another height: the block hash alone is not enough.
    for other in (height + 1, height - 1, 1):
        elsewhere = net.commit(block_hash, other)
        assert verify_commit(elsewhere, net.validators, CHAIN)  # a valid commit in itself ...
        assert not commit_finalises(elsewhere, genesis, height, block_hash)  # ... but not for this height
        assert commit_finalises(elsewhere, genesis, other, block_hash)
    # ... or over another block at the right height
    other_block = chain[3][0]
    assert not commit_finalises(net.commit(other_block.hash(), height), genesis, height, block_hash)
    assert not commit_finalises(commit, genesis, height, other_block.hash())
    assert not commit_finalises(commit, genesis, height + 1, block_hash)
    # signatures that do not add up to a commit by this chain's validators
    stranger = Net()
    refused = [
        net.commit(block_hash, height, signers=net.keys[: quorum - 1]),  # below quorum
        net.commit(block_hash, height, chain_id="elsewhere"),  # votes cast on another chain
        net.commit(block_hash, height, vote_type=PREVOTE),  # prevotes are not a commit
        net.commit(block_hash, height, round_=commit.round + 1, signers=[]),  # nobody signed
        Commit(height, commit.round + 1, block_hash, commit.signatures),  # signatures moved to another round
        Commit(height, commit.round, block_hash, commit.signatures[:1] * len(net.keys)),  # one validator, repeated
        stranger.commit(block_hash, height),  # not validators of this chain
        Commit(height, commit.round, block_hash, ()),
    ]
    for bad in refused:
        assert commit_is_well_formed(bad)
        assert not commit_finalises(bad, genesis, height, block_hash)
    assert not commit_finalises(commit, stranger.genesis, height, block_hash)
    # hostile arguments give False, never an exception
    for junk in (None, "commit", commit.to_obj(), block, 7):
        assert not commit_finalises(junk, genesis, height, block_hash)
    huge = Commit(2**60, 0, block_hash, commit.signatures)
    assert not commit_finalises(huge, genesis, 2**60, block_hash)
    assert not commit_finalises(Commit(height, 2**60, block_hash, commit.signatures), genesis, height, block_hash)
    assert not commit_finalises(commit, genesis, True, block_hash)  # type: ignore[arg-type]
    assert not commit_finalises(commit, genesis, height, block_hash.hex())  # type: ignore[arg-type]


def test_a_transaction_of_maximum_depth_still_fits_in_a_block_and_a_record(net):
    value = 0
    for _ in range(MAX_PAYLOAD_DEPTH - 1):
        value = [value]
    block = net.block(txs=[unsigned_tx(CHAIN, "deep", {"k": value})])
    net.check(block)
    assert Block.decode(block.encode(), net.genesis.params.max_block_bytes) == block
    # room for wrapping a block in further messages without reaching the codec's depth limit
    wrapped = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": block.to_obj()}}}}}}}}
    assert canonical_loads(canonical_bytes(wrapped)) == wrapped


# -- check_block: the valid chain ---------------------------------------------


def test_a_valid_chain_passes(net, chain):
    assert [block.header.height for block, _ in chain] == [1, 2, 3, 4, 5]
    prev = None
    for block, commit in chain:
        net.check(block, prev)
        assert commit_finalises(commit, net.genesis, block.header.height, block.hash())
        assert block.header.proposer in net.validators
        prev = block
    # blocks with no transactions are valid too
    empty = net.block(chain[-1][0], chain[-1][1], txs=[])
    net.check(empty, chain[-1][0])
    assert empty.header.tx_root == merkle_root([])


def test_inclusion_proofs_verify_against_the_header(chain):
    from medivote.crypto.merkle import merkle_proof

    block = chain[3][0]
    leaves = [tx.encode() for tx in block.txs]
    for position, tx in enumerate(block.txs):
        proof = merkle_proof(leaves, position)
        assert verify_merkle_proof(block.header.tx_root, tx.encode(), position, len(leaves), proof)
        assert not verify_merkle_proof(block.header.tx_root, tx.encode(), position, len(leaves) + 1, proof)
        assert not verify_merkle_proof(chain[2][0].header.tx_root, tx.encode(), position, len(leaves), proof)


# -- check_block: every single-field corruption --------------------------------


def _flip(data):
    return bytes([data[0] ^ 1]) + data[1:]


def test_header_field_corruptions_are_rejected(net, chain):
    genesis = net.genesis
    outsider = SigningKey.generate().public_key
    for index in (0, 2, 4):  # block 1 and two later blocks
        block = chain[index][0]
        prev = chain[index - 1][0] if index else None
        header = block.header
        cases = [
            ("chain_id", "other-chain", "chain"),
            ("prev_hash", _flip(header.prev_hash), "prev_hash"),
            ("prev_hash", bytes(32), "prev_hash"),
            ("tx_root", _flip(header.tx_root), "tx_root"),
            ("tx_root", merkle_root([]), "tx_root"),
            ("validators_hash", _flip(header.validators_hash), "validator set"),
            ("validators_hash", Net().validators.digest(), "validator set"),
            ("proposer", outsider, "proposer"),
            ("proposer", _flip(header.proposer), "proposer"),
            ("proposer", net.admin.public_key, "proposer"),
            ("last_commit_hash", _flip(header.last_commit_hash), "last_commit_hash"),
            ("last_commit_hash", commit_hash(chain[index][1]), "last_commit_hash"),
            ("time_ms", GENESIS_TIME if prev is None else prev.header.time_ms, "time"),
            ("time_ms", (GENESIS_TIME if prev is None else prev.header.time_ms) - 1, "time"),
            ("time_ms", 0, "time"),
            ("height", header.height + 1, "last commit|missing the commit"),
            ("height", header.height + 100, "last commit|missing the commit"),
        ]
        if header.height > 1:
            cases.append(("height", header.height - 1, "last commit|cannot carry"))
            cases.append(("height", 1, "genesis"))
        for name, value, message in cases:
            with pytest.raises(ChainError, match=message):
                net.check(rebuild(block, **{name: value}), prev)
        net.check(block, prev)  # the untouched block still passes
    assert genesis.hash() == chain[0][0].header.prev_hash


def test_state_root_is_not_checked_here_but_changes_the_block_hash(net, chain):
    block, commit = chain[2]
    prev = chain[1][0]
    changed = rebuild(block, state_root=_flip(block.header.state_root))
    net.check(changed, prev)  # by design: the state machine checks state_root
    assert changed.hash() != block.hash()
    # so the commit for the real block does not finalise the changed one
    assert commit_finalises(commit, net.genesis, 3, block.hash())
    assert not commit_finalises(commit, net.genesis, 3, changed.hash())


def test_wrong_previous_block_arguments_are_rejected(net, chain):
    block, prev = chain[2][0], chain[1][0]
    genesis = net.genesis
    with pytest.raises(ChainError, match="prev_hash"):
        check_block(block, genesis=genesis, prev_hash=chain[0][0].hash(), prev_time_ms=prev.header.time_ms)
    with pytest.raises(ChainError, match="prev_hash"):
        check_block(block, genesis=genesis, prev_hash=genesis.hash(), prev_time_ms=prev.header.time_ms)
    for bad_hash in (b"short", None, prev.hash().hex()):
        with pytest.raises(ChainError, match="prev_hash"):
            check_block(block, genesis=genesis, prev_hash=bad_hash, prev_time_ms=prev.header.time_ms)  # type: ignore[arg-type]
    with pytest.raises(ChainError, match="time"):
        check_block(block, genesis=genesis, prev_hash=prev.hash(), prev_time_ms=block.header.time_ms)
    for bad_time in (-1, True, None, 1.5):
        with pytest.raises(ChainError, match="prev_time_ms"):
            check_block(block, genesis=genesis, prev_hash=prev.hash(), prev_time_ms=bad_time)  # type: ignore[arg-type]
    with pytest.raises(ChainError):
        check_block("block", genesis=genesis, prev_hash=prev.hash(), prev_time_ms=0)  # type: ignore[arg-type]
    with pytest.raises(ChainError):
        check_block(block, genesis=None, prev_hash=prev.hash(), prev_time_ms=0)  # type: ignore[arg-type]
    # block 1 is anchored to the genesis time even if the caller passes an earlier one
    first = net.block(time_ms=GENESIS_TIME)
    with pytest.raises(ChainError, match="time"):
        check_block(first, genesis=genesis, prev_hash=genesis.hash(), prev_time_ms=0)
    check_block(net.block(time_ms=GENESIS_TIME + 1), genesis=genesis, prev_hash=genesis.hash(), prev_time_ms=0)


def test_block_one_must_extend_genesis_and_carry_no_commit(net, chain):
    first, first_commit = chain[0]
    other_genesis = Net().genesis
    assert other_genesis.chain_id == net.genesis.chain_id and other_genesis.hash() != net.genesis.hash()
    # a block 1 built on some other hash, checked against that hash
    stray = net.block(prev_hash=chain[1][0].hash())
    with pytest.raises(ChainError, match="genesis"):
        check_block(stray, genesis=net.genesis, prev_hash=chain[1][0].hash(), prev_time_ms=GENESIS_TIME)
    with pytest.raises(ChainError, match="cannot carry"):
        net.check(net.block(last_commit=first_commit))
    with pytest.raises(ChainError):
        check_block(first, genesis=other_genesis, prev_hash=other_genesis.hash(), prev_time_ms=GENESIS_TIME)
    with pytest.raises(ChainError, match="prev_hash"):
        check_block(first, genesis=net.genesis, prev_hash=other_genesis.hash(), prev_time_ms=GENESIS_TIME)


def test_transaction_corruptions_are_rejected(net, chain):
    block, prev = chain[2][0], chain[1][0]
    txs = list(block.txs)
    signed = next(tx for tx in txs if tx.is_signed)
    position = txs.index(signed)
    extra = net.tx()
    forged = dataclasses.replace(signed, signature=bytes(64))
    resigned_by_other = signed_tx(CHAIN, signed.type, signed.to_obj()["payload"], SigningKey.generate())
    altered = dataclasses.replace(signed, payload={**signed.to_obj()["payload"], "n": -1})
    foreign = signed_tx("other-chain", "note", {"n": 1}, net.user)
    foreign_unsigned = unsigned_tx("other-chain", "ballot_cast", {"n": 1})

    def replaced(new):
        return txs[:position] + [new] + txs[position + 1 :]

    bodies = {
        "dropped": txs[:-1],
        "dropped first": txs[1:],
        "none": [],
        "added": txs + [extra],
        "reordered": txs[::-1],
        "swapped": [txs[1], txs[0]] + txs[2:],
        "duplicated": txs + [txs[0]],
        "replaced": replaced(extra),
        "bad signature": replaced(forged),
        "altered payload": replaced(altered),
    }
    # 1. body changed, header untouched: the Merkle root catches all of them
    for name, body in bodies.items():
        with pytest.raises(ChainError, match="tx_root"):
            net.check(Block(block.header, tuple(body), block.last_commit), prev)
    # 2. body changed and the header recomputed to match: what is still wrong must be caught
    still_invalid = {
        "duplicated": (txs + [txs[0]], "twice"),
        "duplicated adjacent": ([txs[0], txs[0]] + txs[1:], "twice"),
        "bad signature": (replaced(forged), f"transaction {position} has an invalid signature"),
        "altered payload": (replaced(altered), "invalid signature"),
        "foreign signed": (txs + [foreign], f"transaction {len(txs)} is for another chain"),
        "foreign unsigned": ([foreign_unsigned] + txs, "transaction 0 is for another chain"),
    }
    for name, (body, message) in still_invalid.items():
        assert foreign.signature_valid()
        with pytest.raises(ChainError, match=message):
            net.check(rebody(net, block, txs=body), prev)
    # a rebuilt block with different but valid transactions is a valid (different) block
    for body in (txs[:-1], txs + [extra], txs[::-1], replaced(resigned_by_other)):
        other = rebody(net, block, txs=body)
        net.check(other, prev)
        assert other.hash() != block.hash()


def test_small_order_signer_cannot_get_a_transaction_into_a_block(net, chain):
    block, prev = chain[2][0], chain[1][0]
    identity = bytes([1]) + bytes(31)
    forged = Tx(CHAIN, "election_create", {"n": 1}, signer=identity, signature=identity + bytes(32))
    from medivote.crypto import sigs

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    Ed25519PublicKey.from_public_bytes(identity).verify(  # raw OpenSSL says yes (no exception)
        forged.signature, sigs._digest(SIG_TAG_TX, forged.sign_bytes())
    )
    assert not sigs.verify(identity, SIG_TAG_TX, forged.sign_bytes(), forged.signature)  # MediVote says no
    with pytest.raises(ChainError, match="invalid signature"):
        net.check(rebody(net, block, txs=list(block.txs) + [forged]), prev)


def test_last_commit_corruptions_are_rejected(net, chain):
    block, prev = chain[3][0], chain[2][0]
    good = block.last_commit
    assert good is not None and good.height == 3 and good.block_hash == prev.hash()
    quorum = net.validators.quorum_power
    outsider = SigningKey.generate()
    message = vote_sign_bytes(CHAIN, 3, good.round, PRECOMMIT, prev.hash())
    with_outsider = tuple(sorted(good.signatures + (CommitSig(outsider.public_key, outsider.sign(SIG_TAG_VOTE, message)),), key=lambda s: s.validator))
    bad_signature = (CommitSig(good.signatures[0].validator, _flip(good.signatures[0].signature)),) + good.signatures[1:]
    swapped = (CommitSig(good.signatures[0].validator, good.signatures[1].signature),) + good.signatures[1:]
    corrupt = {
        "missing": (None, "missing the commit"),
        "too few signers": (net.commit(prev.hash(), 3, signers=net.keys[: quorum - 1]), "valid commit"),
        "one signer repeated": (Commit(3, good.round, prev.hash(), (good.signatures[0],) * 3), "valid commit"),
        "unsorted": (Commit(3, good.round, prev.hash(), good.signatures[::-1]), "valid commit"),
        "no signatures": (Commit(3, good.round, prev.hash(), ()), "valid commit"),
        "outsider added": (Commit(3, good.round, prev.hash(), with_outsider), "valid commit"),
        "signature bit flipped": (Commit(3, good.round, prev.hash(), bad_signature), "valid commit"),
        "signature from another validator": (Commit(3, good.round, prev.hash(), swapped), "valid commit"),
        "other round": (Commit(3, good.round + 1, prev.hash(), good.signatures), "valid commit"),
        "other chain": (net.commit(prev.hash(), 3, chain_id="other-chain"), "valid commit"),
        "prevotes": (net.commit(prev.hash(), 3, vote_type=PREVOTE), "valid commit"),
        "signed by strangers": (Net().commit(prev.hash(), 3), "valid commit"),
        "for another block": (net.commit(chain[1][0].hash(), 3), "not for the previous block"),
        "for another height": (net.commit(prev.hash(), 2), "not for the previous block"),
        "relabelled height": (Commit(2, good.round, prev.hash(), good.signatures), "not for the previous block"),
        "relabelled hash": (Commit(3, good.round, block.hash(), good.signatures), "not for the previous block"),
        "commit of an older block": (chain[1][1], "not for the previous block"),
        "commit of this block": (chain[3][1], "not for the previous block"),
    }
    for name, (commit, message) in corrupt.items():
        # header untouched: the commitment in the header catches it
        with pytest.raises(ChainError, match="last_commit_hash"):
            net.check(Block(block.header, block.txs, commit), prev)
        # header recomputed: the commit itself must be found wanting
        with pytest.raises(ChainError, match=message):
            net.check(rebody(net, block, last_commit=commit), prev)
    # a different valid commit for the same previous block makes a different valid block
    for signers in (net.keys, net.keys[:quorum], net.keys[1:]):
        other = rebody(net, block, last_commit=net.commit(prev.hash(), 3, round_=7, signers=signers))
        net.check(other, prev)
        assert other.hash() != block.hash()


def test_quorum_is_by_voting_power_not_by_head_count():
    weighted = Net(4, powers=[10, 1, 1, 1])  # total 13, quorum 9
    heavy = max(weighted.keys, key=lambda k: weighted.validators.power_of(k.public_key))
    light = [k for k in weighted.keys if k is not heavy]
    first = weighted.block()
    weighted.check(first)
    by_weight = weighted.block(first, weighted.commit_for(first, signers=[heavy]))
    weighted.check(by_weight, first)
    by_count = weighted.block(first, weighted.commit_for(first, signers=light))
    with pytest.raises(ChainError, match="valid commit"):
        weighted.check(by_count, first)


def test_size_and_count_limits(net):
    small = Net(params=ChainParams(max_block_bytes=1024 + BLOCK_OVERHEAD_BYTES, max_txs_per_block=80, max_tx_bytes=1024))
    params = small.genesis.params

    def sized(size):
        overhead = len(unsigned_tx(CHAIN, "pad", {"n": 10_000, "p": ""}).encode())
        small._counter += 1
        return unsigned_tx(CHAIN, "pad", {"n": 10_000 + small._counter, "p": "x" * (size - overhead)})

    # transaction size: exactly at the limit passes, one byte more does not
    assert len(sized(1024).encode()) == 1024
    small.check(small.block(txs=[sized(1024)]))
    with pytest.raises(ChainError, match="transaction 1 is larger than max_tx_bytes"):
        small.check(small.block(txs=[sized(100), sized(1025)]))
    # count
    small.check(small.block(txs=[sized(100) for _ in range(80)]))
    with pytest.raises(ChainError, match="81 transactions"):
        small.check(small.block(txs=[sized(100) for _ in range(81)]))
    # block size: build a block exactly at the limit, then one byte over
    filler = [sized(1000) for _ in range(65)]
    base = len(small.block(txs=filler + [sized(200)]).encode())
    last = 200 + params.max_block_bytes - base
    assert 100 < last <= 1023
    at_limit = small.block(txs=filler + [sized(last)])
    assert len(at_limit.encode()) == params.max_block_bytes
    small.check(at_limit)
    over = small.block(txs=filler + [sized(last + 1)])
    assert len(over.encode()) == params.max_block_bytes + 1
    with pytest.raises(ChainError, match="limit is"):
        small.check(over)
    # the limits come from the genesis document: the default chain takes what the small one refuses
    net.check(net.block(txs=[net.tx() for _ in range(81)] + [unsigned_tx(CHAIN, "pad", {"p": "x" * 5000})]))


def test_block_for_another_chain_or_validator_set_is_rejected(net, chain):
    other = Net()  # same chain id, different validators and genesis
    foreign_first = other.block()
    with pytest.raises(ChainError):
        net.check(foreign_first)
    # even when re-anchored to our genesis hash, it names their validator set and proposer
    relinked = rebuild(foreign_first, prev_hash=net.genesis.hash())
    with pytest.raises(ChainError, match="validator set"):
        net.check(relinked)
    relinked = rebuild(foreign_first, prev_hash=net.genesis.hash(), validators_hash=net.validators.digest())
    with pytest.raises(ChainError, match="proposer"):
        net.check(relinked)
    elsewhere = Net(chain_id="elsewhere")
    with pytest.raises(ChainError, match="chain 'elsewhere'"):
        net.check(elsewhere.block())
