"""Independent security review of the chain core: attacks, and the fixes they led to.

Every test here either failed against the code as it was before the review
(those say "was:" and what happened) or covers an attack class that had no
test.  Sections: Merkle trees, transactions, blocks, commits and validator
sets, the genesis document, the block store.
"""
import contextlib
import copy
import dataclasses
import errno
import fcntl
import hashlib
import itertools
import os
import random
import shutil
import stat
import threading
import time
import tracemalloc

import pytest

from medivote.chain import store as store_module
from medivote.chain.block import Block, check_block, commit_finalises, commit_hash, commit_is_well_formed
from medivote.chain.commit import (
    MAX_ROUND,
    PRECOMMIT,
    PREVOTE,
    SIG_TAG_VOTE,
    Commit,
    CommitSig,
    verify_commit,
    vote_sign_bytes,
)
from medivote.chain.genesis import (
    MAX_ADMINS,
    MAX_GENESIS_BYTES,
    ChainParams,
    Genesis,
    read_file_bounded,
    write_file_atomic,
)
from medivote.chain.store import HEADER_BYTES, BlockStore
from medivote.chain.tx import SIG_TAG_TX, Tx, signed_tx, unsigned_tx
from medivote.chain.validators import MAX_POWER, MAX_VALIDATORS, Validator, ValidatorSet
from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto.merkle import EMPTY_ROOT, leaf_hash, merkle_proof, merkle_root, node_hash, verify_merkle_proof
from medivote.crypto.sigs import SigningKey
from medivote.errors import ChainError, EncodingError, StorageError, ValidationError

from .test_block import CHAIN, GENESIS_TIME, Net, rebody, rebuild
from .test_store import SEGMENT, fill, record_bounds, record_for, two_per_segment, write_store

MARK = "HIGHWATER"


@pytest.fixture(scope="module")
def net():
    return Net()


@pytest.fixture(scope="module")
def chain(net):
    return net.chain(6)


# =============================================================================
# Merkle trees
# =============================================================================


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _top(leaves):
    """The unsealed RFC 6962 tree hash, written from the definition."""
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = _split(len(leaves))
    return node_hash(_top(leaves[:k]), _top(leaves[k:]))


def test_merkle_root_is_injective_over_every_short_list_of_a_small_alphabet():
    # Duplicates, prefixes of one another, the empty list and leaves that look
    # like hashes or like two hashes glued together: 1 + 4 + ... + 4**5 lists, 1365 roots.
    a, b = b"a", b"b"
    alphabet = [a, b, leaf_hash(a), leaf_hash(a) + leaf_hash(b)]
    roots = {}
    for length in range(0, 6):
        for leaves in itertools.product(alphabet, repeat=length):
            root = merkle_root(list(leaves))
            assert roots.setdefault(root, leaves) == leaves
    assert len(roots) == sum(4**n for n in range(6)) and roots[EMPTY_ROOT] == ()


def test_merkle_proof_fits_exactly_one_position_in_exactly_one_tree_size():
    # Every proof of every tree of 1..20 distinct leaves, offered for every (index, size)
    # up to 24 against every root of the family (the trees are prefixes of one another,
    # the worst case for confusing sizes): accepted only where it was made.
    leaves = [f"leaf-{i}".encode() for i in range(20)]
    roots = {size: merkle_root(leaves[:size]) for size in range(0, 21)}
    accepted = 0
    for size in range(1, 21):
        for index in range(size):
            proof = merkle_proof(leaves[:size], index)
            for claimed_size in range(0, 25):
                for claimed_index in range(claimed_size):
                    ok = verify_merkle_proof(roots[size], leaves[index], claimed_index, claimed_size, proof)
                    assert ok == ((claimed_index, claimed_size) == (index, size))
                    accepted += ok
            for other_size, other_root in roots.items():
                if other_size != size:
                    assert not verify_merkle_proof(other_root, leaves[index], index, size, proof)
                    assert not verify_merkle_proof(other_root, leaves[index], index, other_size, proof)
    assert accepted == sum(range(1, 21))


def test_merkle_subtree_and_unsealed_hashes_are_never_roots():
    leaves = [f"leaf-{i}".encode() for i in range(13)]
    for size in range(2, 14):
        tree = leaves[:size]
        root, top = merkle_root(tree), _top(tree)
        k = _split(size)
        left_root, left_top = merkle_root(tree[:k]), _top(tree[:k])
        assert len({root, top, left_root, left_top}) == 4
        for index in range(k):
            full = merkle_proof(tree, index)
            inner = merkle_proof(tree[:k], index)
            assert full[:-1] == inner and full[-1] == _top(tree[k:])
            # the unsealed top hash is not a root, for the real size or any other
            for claimed in range(1, 16):
                assert not verify_merkle_proof(top, tree[index], index, claimed, full)
                assert not verify_merkle_proof(left_top, tree[index], index, claimed, inner)
            # the path inside the left subtree proves nothing about the whole tree and vice versa
            assert not verify_merkle_proof(root, tree[index], index, k, inner)
            assert not verify_merkle_proof(root, tree[index], index, size, inner)
            assert not verify_merkle_proof(left_root, tree[index], index, size, full)
            assert not verify_merkle_proof(left_root, tree[index], index, k, full)
            assert verify_merkle_proof(left_root, tree[index], index, k, inner)
        # an interior node offered as a leaf (its hash, or the 64 bytes it was hashed from)
        right = _top(tree[k:])
        for fake in (left_top, left_top + right, _top(tree[:k]) + _top(tree[k:])):
            for claimed in (1, 2):
                for index in range(claimed):
                    for proof in ([], [right], [left_top]):
                        assert not verify_merkle_proof(root, fake, index, claimed, proof)


def test_merkle_root_leaf_and_node_hashes_live_in_separate_domains():
    a, b = b"a" * 32, b"b" * 32
    values = {
        "leaf(a)": leaf_hash(a),
        "leaf(a+b)": leaf_hash(a + b),
        "node(a,b)": node_hash(a, b),
        "root([a])": merkle_root([a]),
        "root([a+b])": merkle_root([a + b]),
        "root([a,b])": merkle_root([a, b]),
        "root([])": EMPTY_ROOT,
        "leaf()": leaf_hash(b""),
    }
    assert len(set(values.values())) == len(values)
    # a root used as a leaf of a bigger tree is hashed again as a leaf: no extension trick
    inner = merkle_root([a, b])
    outer = merkle_root([inner, b])
    assert not verify_merkle_proof(outer, a, 0, 3, [leaf_hash(b), leaf_hash(b)])
    assert not verify_merkle_proof(outer, a, 0, 2, [leaf_hash(b)])


# =============================================================================
# Transactions
# =============================================================================

# Edwards25519, only to sign with a nonce of our choosing: what a signer who
# wants a second signature for the same bytes would do.
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P


def _ed_x(y):
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    assert (x * x - x2) % _P == 0
    return x if x % 2 == 0 else _P - x


_BASE_Y = 4 * pow(5, -1, _P) % _P
_BASE = (_ed_x(_BASE_Y), _BASE_Y)


def _ed_add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = _D * x1 * x2 * y1 * y2 % _P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, _P) % _P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, _P) % _P)


def _ed_mul(k, point):
    result = (0, 1)
    while k:
        if k & 1:
            result = _ed_add(result, point)
        point = _ed_add(point, point)
        k >>= 1
    return result


def _ed_encode(point):
    return (point[1] | ((point[0] & 1) << 255)).to_bytes(32, "little")


def ed25519_sign_with_nonce(seed, message, nonce):
    digest = hashlib.sha512(seed).digest()
    a = (int.from_bytes(digest[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    public = _ed_encode(_ed_mul(a, _BASE))
    r_bytes = _ed_encode(_ed_mul(nonce, _BASE))
    k = int.from_bytes(hashlib.sha512(r_bytes + public + message).digest(), "little") % _L
    return r_bytes + ((nonce + k * a) % _L).to_bytes(32, "little")


def test_content_id_names_the_content_and_tx_id_names_the_bytes():
    key, other = SigningKey.generate(), SigningKey.generate()
    tx = signed_tx(CHAIN, "roll_add", {"k": 1}, key)
    assert len(tx.content_id) == 32 and tx.content_id == tagged_hash("medivote/tx/content", tx.sign_bytes())
    assert tx.content_id != tx.tx_id
    assert Tx.decode(tx.encode()).content_id == tx.content_id
    # the content id covers chain, type, payload and signer ...
    different = [
        signed_tx("other-chain", "roll_add", {"k": 1}, key),
        signed_tx(CHAIN, "roll_seal", {"k": 1}, key),
        signed_tx(CHAIN, "roll_add", {"k": 2}, key),
        signed_tx(CHAIN, "roll_add", {"k": 1}, other),
        unsigned_tx(CHAIN, "roll_add", {"k": 1}),
    ]
    assert len({t.content_id for t in different} | {tx.content_id}) == len(different) + 1
    # ... and nothing of the signature, while the tx id covers the signature too
    garbage = dataclasses.replace(tx, signature=bytes(64))
    assert garbage.content_id == tx.content_id and garbage.tx_id != tx.tx_id and not garbage.signature_valid()
    unsigned = unsigned_tx(CHAIN, "ballot_cast", {"k": 1})
    assert unsigned.content_id != unsigned.tx_id
    assert unsigned.content_id == unsigned_tx(CHAIN, "ballot_cast", {"k": 1}).content_id


def test_the_signer_can_give_one_content_two_ids_and_content_id_sees_through_it():
    # Nobody else can (see test_tx: S + L is refused), but Ed25519 nonces are the
    # signer's choice.  This is why the id that names bytes and the id that names
    # content are two different things.
    key = SigningKey.generate()
    tx = signed_tx(CHAIN, "election_create", {"title": "once"}, key)
    message = tagged_hash("medivote/sig/" + SIG_TAG_TX, tx.sign_bytes())
    assert ed25519_sign_with_nonce(key.seed, message, 12345)[32:] != tx.signature[32:]
    again = dataclasses.replace(tx, signature=ed25519_sign_with_nonce(key.seed, message, 12345))
    third = dataclasses.replace(tx, signature=ed25519_sign_with_nonce(key.seed, message, 2**200 + 7))
    for resigned in (again, third):
        assert resigned.signature != tx.signature and resigned.signature_valid()
        assert resigned != tx and resigned.tx_id != tx.tx_id
        assert resigned.content_id == tx.content_id
    assert len({tx.tx_id, again.tx_id, third.tx_id}) == 3
    # check_block compares transaction ids, so it lets both into one block: recognising the
    # repeat is the state machine's job, and content_id is what it has to compare.
    net = Net()
    block = net.block(txs=[signed_tx(CHAIN, "note", {"n": 1}, net.user)])
    first = block.txs[0]
    message = tagged_hash("medivote/sig/" + SIG_TAG_TX, first.sign_bytes())
    twin = dataclasses.replace(first, signature=ed25519_sign_with_nonce(net.user.seed, message, 99))
    net.check(net.block(txs=[first, twin]))
    assert first.content_id == twin.content_id
    with pytest.raises(ChainError, match="twice"):
        net.check(net.block(txs=[first, first]))


def test_nobody_but_the_signer_can_change_a_signature_into_another_valid_one():
    key = SigningKey.generate()
    tx = signed_tx(CHAIN, "roll_add", {"k": 1}, key)
    r, s = tx.signature[:32], int.from_bytes(tx.signature[32:], "little")
    candidates = []
    for multiple in range(1, 16):  # S + kL for every k that still fits in 32 bytes
        if s + multiple * _L < 2**256:
            candidates.append(r + (s + multiple * _L).to_bytes(32, "little"))
    candidates.append(r + ((-s) % _L).to_bytes(32, "little"))
    candidates.append(bytes([r[0], *r[1:31], r[31] ^ 0x80]) + tx.signature[32:])  # the other x for R
    candidates.append(tx.signature[32:] + tx.signature[:32])
    for bit in range(0, 512, 37):
        flipped = bytearray(tx.signature)
        flipped[bit // 8] ^= 1 << (bit % 8)
        candidates.append(bytes(flipped))
    assert len(candidates) > 15
    for signature in candidates:
        mauled = dataclasses.replace(tx, signature=signature)
        assert mauled.tx_id != tx.tx_id and not mauled.signature_valid()
    # a signature does not move to another signer, another type, another chain or another payload
    other = SigningKey.generate()
    for moved in (
        dataclasses.replace(tx, signer=other.public_key),
        dataclasses.replace(tx, type="roll_seal"),
        dataclasses.replace(tx, chain_id="other-chain"),
        dataclasses.replace(tx, payload={"k": 2}),
        dataclasses.replace(tx, payload={"k": True}),
        dataclasses.replace(tx, payload={"k": "1"}),
    ):
        assert not moved.signature_valid()
    # and a vote signature is not a transaction signature even over the same bytes
    as_vote = key.sign(SIG_TAG_VOTE, tx.sign_bytes())
    assert not dataclasses.replace(tx, signature=as_vote).signature_valid()


def _mutations(data, rng, count):
    """Byte-level mutants of ``data``: flips, deletions, insertions, repeats, swaps, cuts."""
    for _ in range(count):
        mutant = bytearray(data)
        kind = rng.randrange(7)
        i = rng.randrange(len(mutant))
        j = rng.randrange(len(mutant))
        lo, hi = min(i, j), max(i, j)
        if kind == 0:
            mutant[i] ^= 1 << rng.randrange(8)
        elif kind == 1:
            del mutant[i]
        elif kind == 2:
            mutant.insert(i, rng.choice(b' \n\t,:{}[]"0123456789abcdefxyz\\-.eE+\x00\xff'))
        elif kind == 3:
            mutant[lo:lo] = mutant[lo : min(hi, lo + 80)]
        elif kind == 4:
            del mutant[lo : min(hi, lo + 80)]
        elif kind == 5:
            mutant[i] = rng.choice(b'01"}{][,: tfn')
        else:
            mutant = mutant[: rng.randrange(len(mutant) + 1)]
        yield bytes(mutant)


def _leaf_paths(obj, path=()):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _leaf_paths(value, path + (key,))
    elif isinstance(obj, list):
        for position, value in enumerate(obj):
            yield from _leaf_paths(value, path + (position,))
    else:
        yield path


def _set_path(obj, path, value):
    for step in path[:-1]:
        obj = obj[step]
    obj[path[-1]] = value


def _get_path(obj, path):
    for step in path:
        obj = obj[step]
    return obj


def _structural_mutants(obj):
    """For every leaf of a JSON value, the value with that leaf replaced by something else."""
    for path in _leaf_paths(obj):
        old = _get_path(obj, path)
        replacements = [None, True, False, 0, 1, -1, 2**53, 1.5, "", "00", [], {}, [old], {"a": old}]
        if isinstance(old, str):
            replacements += [old.upper(), old + "0", old[:-1], old + "00", "0" + old[1:], old[::-1]]
        if isinstance(old, int) and not isinstance(old, bool):
            replacements += [old + 1, old - 1, str(old), float(old), bool(old)]
        for replacement in replacements:
            if type(replacement) is type(old) and replacement == old:
                continue
            mutant = copy.deepcopy(obj)
            _set_path(mutant, path, replacement)
            yield path, mutant


def test_transaction_decoding_has_no_second_byte_string_and_only_documented_errors():
    rng = random.Random(2024)
    key = SigningKey.generate()
    originals = [
        signed_tx(CHAIN, "roll_add", {"keys": ["ab", "cd"], "n": 3, "deep": {"x": [1, {"y": None}]}}, key),
        unsigned_tx(CHAIN, "ballot_cast", {"box": "00ff", "flag": True, "text": "café   \"q\" \\ \n"}),
    ]
    accepted = 0
    for original in originals:
        data = original.encode()
        assert Tx.decode(data) == original and Tx.decode(bytearray(data)).encode() == data
        for mutant in _mutations(data, rng, 1500):
            try:
                tx = Tx.decode(mutant)
            except (EncodingError, ValidationError):
                continue
            # whatever is accepted is a transaction whose one encoding is exactly these bytes
            assert tx.encode() == mutant and tx.tx_id == tagged_hash("medivote/tx/id", mutant)
            assert (tx == original) == (mutant == data)
            if mutant != data:
                accepted += 1
                assert tx.tx_id != original.tx_id
                assert not (original.is_signed and tx.is_signed and tx.signature_valid())
        for _, mutant_obj in _structural_mutants(original.to_obj()):
            try:
                tx = Tx.from_obj(mutant_obj)
            except ValidationError:
                continue
            assert tx.to_obj() == mutant_obj and tx.tx_id != original.tx_id
            assert Tx.decode(tx.encode()) == tx
            assert not (tx.is_signed and tx.signature_valid())
    assert accepted > 0  # the fuzzer does reach the accepting path (payload changes)


# =============================================================================
# Blocks
# =============================================================================


def test_block_decoding_has_no_second_byte_string_and_only_documented_errors(net, chain):
    rng = random.Random(7)
    block, commit = chain[2]
    data = block.encode()
    limit = net.genesis.params.max_block_bytes
    assert Block.decode(data, limit) == block
    assert commit_finalises(commit, net.genesis, 3, block.hash())
    survivors, same_header = 0, []

    def not_signed(other):
        # A well formed block that is not the block the validators signed: either its hash
        # differs (the commit is not for it), or it is another body under the signed header,
        # which decoding alone cannot know and check_block refuses.
        same_header.append(other.hash() == block.hash())
        if same_header[-1]:
            assert other.header == block.header
            with pytest.raises(ChainError):
                net.check(other, chain[1][0])
        else:
            assert not commit_finalises(commit, net.genesis, other.header.height, other.hash())

    for mutant in _mutations(data, rng, 2500):
        try:
            decoded = Block.decode(mutant, limit)
        except (ChainError, EncodingError):
            continue
        assert decoded.encode() == mutant
        assert (decoded == block) == (mutant == data)
        if mutant != data:
            survivors += 1
            not_signed(decoded)
    for _, mutant_obj in _structural_mutants(block.to_obj()):
        try:
            decoded = Block.from_obj(mutant_obj)
        except ChainError:
            continue
        assert decoded.to_obj() == mutant_obj and decoded != block
        assert Block.decode(decoded.encode(), limit) == decoded
        not_signed(decoded)
    assert survivors > 0 and set(same_header) == {True, False}


def test_every_leaf_of_a_block_is_pinned_by_check_block_or_by_the_hash(net, chain):
    # Change any single value anywhere in a valid block.  Either the result is not a block, or
    # check_block refuses it, or it is another valid block with another hash.  The last is only
    # possible for the two header fields that the rules leave to the proposer: the state root
    # (the state machine checks it) and the time (any later time is valid here).  The body, the
    # links and the identity of the chain cannot change without check_block noticing.
    prev, (block, commit) = chain[2][0], chain[3]
    net.check(block, prev)
    changed, free = 0, set()
    for path, mutant_obj in _structural_mutants(block.to_obj()):
        try:
            mutant = Block.from_obj(mutant_obj)
        except ChainError:
            continue
        changed += 1
        assert mutant.hash() != block.hash() or path[0] != "header", path
        try:
            net.check(mutant, prev)
        except ChainError:
            continue
        assert path in (("header", "state_root"), ("header", "time_ms")), path
        free.add(path[1])
        assert mutant.hash() != block.hash()
        assert mutant.txs == block.txs and mutant.last_commit == block.last_commit
        assert not commit_finalises(commit, net.genesis, 4, mutant.hash())
    assert changed > 20 and free == {"state_root", "time_ms"}


def test_two_different_valid_blocks_never_share_a_hash(net, chain):
    # A family of valid blocks at height 3 that differ in exactly one thing each.
    (b1, _), (b2, c2) = chain[0], chain[1]
    txs = net.txs(4)
    quorum = net.validators.quorum_power
    other_commit = net.commit_for(b2, signers=net.keys[:quorum])
    assert other_commit != c2 and commit_finalises(other_commit, net.genesis, 2, b2.hash())
    family = {
        "base": net.block(b2, c2, txs=txs),
        "reordered": net.block(b2, c2, txs=txs[::-1]),
        "one fewer": net.block(b2, c2, txs=txs[:-1]),
        "empty": net.block(b2, c2, txs=[]),
        "later": net.block(b2, c2, txs=txs, time_ms=b2.header.time_ms + 2001),
        "another proposer": net.block(b2, c2, txs=txs, proposer=net.validators.proposer(3, 1)),
        "another state": net.block(b2, c2, txs=txs, state_root=bytes(32)),
        "another commit for block 2": net.block(b2, other_commit, txs=txs),
        "commit from another round": net.block(b2, net.commit_for(b2, round_=4), txs=txs),
    }
    for name, block in family.items():
        net.check(block, b2)
    assert len({block.hash() for block in family.values()}) == len(family)
    assert len({block.encode() for block in family.values()}) == len(family)
    # No body fits under another member's header.
    for (name_a, a), (name_b, b) in itertools.permutations(family.items(), 2):
        if a.txs == b.txs and a.last_commit == b.last_commit:
            continue
        with pytest.raises(ChainError):
            net.check(Block(a.header, b.txs, b.last_commit), b2)
    # The same transactions split differently into "leaves" cannot give the same tx_root:
    # one transaction is one leaf, and the number of leaves is sealed into the root.
    base = family["base"]
    for other_txs in (txs[:2], txs[:3], txs + txs[:1], txs[1:] + txs[:1]):
        assert net.block(b2, c2, txs=other_txs).header.tx_root != base.header.tx_root


def test_a_commit_that_passes_the_shape_check_always_survives_a_round_trip(net, chain):
    # was: commit_is_well_formed accepted rounds up to 2**53 - 1 while Commit.from_obj stops at
    # 2**31 - 1, so a Block could be built and encoded whose own bytes Block.decode refuses.
    block, commit = chain[1]
    limit = net.genesis.params.max_block_bytes
    for round_ in (MAX_ROUND + 1, 2**40, 2**53 - 1):
        too_far = Commit(1, round_, commit.block_hash, commit.signatures)
        assert not commit_is_well_formed(too_far)
        with pytest.raises(ChainError):
            Block(block.header, block.txs, too_far)
        with pytest.raises(ChainError):
            commit_hash(too_far)
    edge = Commit(1, MAX_ROUND, block.header.prev_hash, block.last_commit.signatures)
    assert commit_is_well_formed(edge)
    carrier = rebody(net, block, last_commit=edge)
    assert Block.decode(carrier.encode(), limit) == carrier
    assert Commit.from_obj(edge.to_obj()) == edge


def test_height_and_last_commit_rules_at_every_position(tmp_path, net, chain):
    (b1, c1), (b2, c2), (b3, c3) = chain[:3]
    genesis = net.genesis

    def refused(block, prev_hash, prev_time, match):
        with pytest.raises(ChainError, match=match):
            check_block(block, genesis=genesis, prev_hash=prev_hash, prev_time_ms=prev_time)

    # block 1: only on the genesis document, and never with a commit
    refused(b1, b1.hash(), GENESIS_TIME, "prev_hash")
    with_commit = rebody(net, b1, last_commit=c1)
    refused(with_commit, genesis.hash(), GENESIS_TIME, "cannot carry a last commit")
    # a block that claims height 1 somewhere else in the chain
    relabelled = rebuild(b3, height=1)
    refused(relabelled, b2.hash(), b2.header.time_ms, "must extend the genesis")
    # height 2 and later: the last commit must be for exactly (height - 1, prev_hash)
    refused(rebody(net, b3, last_commit=None), b2.hash(), b2.header.time_ms, "missing the commit")
    for wrong in (
        net.commit(b2.hash(), 1),  # right block, wrong height (really signed)
        net.commit(b2.hash(), 3),
        net.commit(b1.hash(), 2),  # right height, wrong block (really signed)
        c1,
        net.commit(b3.hash(), 3),  # a commit for the block itself
    ):
        refused(rebody(net, b3, last_commit=wrong), b2.hash(), b2.header.time_ms, "not for the previous block")
    # a height that skips ahead needs a commit at height - 1 for prev_hash, which nobody signed
    skipping = rebuild(b3, height=5)
    refused(skipping, b2.hash(), b2.header.time_ms, "not for the previous block")
    really_signed = rebody(net, rebuild(b3, height=5), last_commit=net.commit(b2.hash(), 4))
    check_block(really_signed, genesis=genesis, prev_hash=b2.hash(), prev_time_ms=b2.header.time_ms)
    # ^ documented: only a quorum signing (4, hash of block 2) makes this pass, and check_block
    #   is not told the height.  The caller that knows the tip has to compare it; the store does.
    with BlockStore(tmp_path, genesis) as store:
        store.append(b1, c1)
        store.append(b2, c2)
        with pytest.raises(ChainError, match="the next height is 3"):
            store.append(really_signed, net.commit_for(really_signed))
        assert store.height == 2
    # a block of height 2 directly on the genesis hash would need a commit for the genesis hash
    on_genesis = rebody(net, rebuild(b2, prev_hash=genesis.hash()), last_commit=net.commit(genesis.hash(), 1))
    check_block(on_genesis, genesis=genesis, prev_hash=genesis.hash(), prev_time_ms=GENESIS_TIME)
    refused(rebody(net, rebuild(b2, prev_hash=genesis.hash()), last_commit=c1), genesis.hash(), GENESIS_TIME, "not for")


def test_time_rules_are_strict_at_the_boundary(net, chain):
    (b1, c1), (b2, _) = chain[:2]
    genesis = net.genesis

    def at(time_ms, prev_time):
        block = net.block(b1, c1, txs=[], time_ms=time_ms)
        check_block(block, genesis=genesis, prev_hash=b1.hash(), prev_time_ms=prev_time)

    t1 = b1.header.time_ms
    at(t1 + 1, t1)
    for bad in (t1, t1 - 1, GENESIS_TIME, 0):
        with pytest.raises(ChainError, match="time"):
            at(bad, t1)
    # even if the caller's previous time is before the genesis time, the genesis time still binds
    with pytest.raises(ChainError, match="time"):
        at(GENESIS_TIME, 0)
    at(GENESIS_TIME + 1, 0)
    for bad_prev in (True, -1, 1.5, None, 2**53):
        with pytest.raises(ChainError):
            at(t1 + 1, bad_prev)
    # There is no upper bound here: closeness to the clock is consensus' check (documented).
    at(2**53 - 1, t1)
    first = net.block(txs=[], time_ms=GENESIS_TIME + 1)
    net.check(first)
    with pytest.raises(ChainError, match="time"):
        net.check(net.block(txs=[], time_ms=GENESIS_TIME))


# =============================================================================
# Commits and validator sets
# =============================================================================

_POOL = sorted((SigningKey.generate() for _ in range(6)), key=lambda k: k.public_key)
_VOTE_HASH = b"\x42" * 32
_VOTE_MESSAGE = vote_sign_bytes(CHAIN, 9, 2, PRECOMMIT, _VOTE_HASH)
_POOL_SIGS = [CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, _VOTE_MESSAGE)) for k in _POOL]


def _power_lists(total, rng):
    yield [total]
    if total >= 2:
        yield [1, total - 1]
        yield [total // 2, total - total // 2]
    if total >= 3:
        yield [1, 1, total - 2]
    for _ in range(4):  # random splits into at most six unequal parts
        spread, left = [], total
        while left and len(spread) < 5:
            take = rng.randint(1, max(1, left // 2))
            spread.append(take)
            left -= take
        if left:
            spread.append(left)
        yield spread
    if total <= 6:
        yield [1] * total


def test_quorum_arithmetic_for_every_total_power_up_to_twenty():
    rng = random.Random(1)
    cases = 0
    for total in range(1, 21):
        for powers in _power_lists(total, rng):
            assert sum(powers) == total and len(powers) <= len(_POOL)
            n = len(powers)
            validators = ValidatorSet([Validator(_POOL[i].public_key, powers[i]) for i in range(n)])
            # the definitions, from first principles
            assert validators.total_power == total
            assert validators.quorum_power == min(p for p in range(total + 2) if 3 * p > 2 * total)
            assert validators.max_faulty_power == max(f for f in range(total + 1) if 3 * f < total)
            assert not validators.has_quorum([]) and not verify_commit(Commit(9, 2, _VOTE_HASH, ()), validators, CHAIN)
            quorums = []
            for mask in range(1, 2**n):
                members = [i for i in range(n) if mask >> i & 1]
                power = sum(powers[i] for i in members)
                expected = 3 * power > 2 * total  # strictly more than two thirds, in integers
                keys = [_POOL[i].public_key for i in members]
                assert validators.power_of_signers(keys) == power
                assert validators.has_quorum(keys) == expected, (powers, members)
                commit = Commit(9, 2, _VOTE_HASH, tuple(_POOL_SIGS[i] for i in members))
                assert verify_commit(commit, validators, CHAIN) == expected, (powers, members)
                if expected:
                    quorums.append((mask, power))
                cases += 1
            # any two quorums share more power than can be faulty: no two conflicting commits
            for (mask_a, _), (mask_b, _) in itertools.combinations_with_replacement(quorums, 2):
                shared = sum(powers[i] for i in range(n) if (mask_a & mask_b) >> i & 1)
                assert shared > validators.max_faulty_power and 3 * shared > total
            # one unit below the quorum is never enough, however it is split
            assert 3 * (validators.quorum_power - 1) <= 2 * total
    assert cases > 2500


def test_duplicates_outsiders_and_order_cannot_make_or_keep_a_quorum():
    powers = [5, 1, 1, 1, 1, 1]  # the first validator alone is half of the power, not a quorum
    validators = ValidatorSet([Validator(_POOL[i].public_key, powers[i]) for i in range(6)])
    assert validators.quorum_power == 7

    def commit(entries):
        return Commit(9, 2, _VOTE_HASH, tuple(entries))

    heavy, light = _POOL_SIGS[0], _POOL_SIGS[1:]
    assert verify_commit(commit([heavy] + light[:2]), validators, CHAIN)
    assert not verify_commit(commit([heavy] + light[:1]), validators, CHAIN)
    # the heavy validator repeated: by count that would be "enough signatures"
    for repeated in ([heavy, heavy], [heavy] * 6, [heavy, heavy] + light[:1], [heavy] + light[:1] + light[:1]):
        assert not verify_commit(commit(repeated), validators, CHAIN)
        assert not verify_commit(commit(sorted(repeated, key=lambda s: s.validator)), validators, CHAIN)
    assert validators.power_of_signers([heavy.validator] * 50) == 5
    # a real quorum plus anything that does not belong makes the whole commit invalid
    outsider = SigningKey.generate()
    stranger = CommitSig(outsider.public_key, outsider.sign(SIG_TAG_VOTE, _VOTE_MESSAGE))
    everyone = [heavy] + light
    assert verify_commit(commit(everyone), validators, CHAIN)
    with_stranger = sorted(everyone + [stranger], key=lambda s: s.validator)
    assert not verify_commit(commit(with_stranger), validators, CHAIN)
    assert not verify_commit(commit(sorted(everyone[:3] + [stranger], key=lambda s: s.validator)), validators, CHAIN)
    # outsiders alone, however many
    crowd = [SigningKey.generate() for _ in range(6)]
    crowd_sigs = sorted((CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, _VOTE_MESSAGE)) for k in crowd), key=lambda s: s.validator)
    assert not verify_commit(commit(crowd_sigs), validators, CHAIN)
    # a member's key with somebody else's (valid) signature, and a bad signature beyond the quorum
    wrong_owner = [heavy] + [CommitSig(light[0].validator, light[1].signature)] + light[1:]
    assert not verify_commit(commit(wrong_owner), validators, CHAIN)
    spoiled = everyone[:-1] + [CommitSig(everyone[-1].validator, bytes(64))]
    assert not verify_commit(commit(spoiled), validators, CHAIN)
    # exactly one order of the same signatures is the commit
    four = [heavy] + light[:3]
    valid_orders = [order for order in itertools.permutations(four) if verify_commit(commit(order), validators, CHAIN)]
    assert valid_orders == [tuple(four)]


def test_precommit_signatures_cannot_be_moved_to_another_vote():
    validators = ValidatorSet([Validator(k.public_key) for k in _POOL[:4]])
    signed_for = dict(chain_id=CHAIN, height=9, round_=2, vote_type=PRECOMMIT, block_hash=_VOTE_HASH)

    def signatures(**changes):
        fields = {**signed_for, **changes}
        message = vote_sign_bytes(fields["chain_id"], fields["height"], fields["round_"], fields["vote_type"], fields["block_hash"])
        return tuple(CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, message)) for k in _POOL[:4])

    good = Commit(9, 2, _VOTE_HASH, signatures())
    assert verify_commit(good, validators, CHAIN)
    # the same signatures claimed for another round, height, block or chain
    for moved, chain_id in (
        (Commit(9, 0, _VOTE_HASH, good.signatures), CHAIN),
        (Commit(9, 3, _VOTE_HASH, good.signatures), CHAIN),
        (Commit(8, 2, _VOTE_HASH, good.signatures), CHAIN),
        (Commit(10, 2, _VOTE_HASH, good.signatures), CHAIN),
        (Commit(2, 9, _VOTE_HASH, good.signatures), CHAIN),  # height and round swapped
        (Commit(9, 2, b"\x43" * 32, good.signatures), CHAIN),
        (good, "other-chain"),
        (good, CHAIN + "-"),
        (good, ""),
    ):
        assert not verify_commit(moved, validators, chain_id)
    # signatures really made for a neighbouring vote, offered as this commit
    for changes in (dict(round_=1), dict(height=8), dict(chain_id="other-chain"), dict(vote_type=PREVOTE),
                    dict(block_hash=None), dict(block_hash=b"\x43" * 32)):
        assert not verify_commit(Commit(9, 2, _VOTE_HASH, signatures(**changes)), validators, CHAIN)
    # a nil precommit can never be assembled into a commit at all
    nil = signatures(block_hash=None)
    for block_hash in (None, b"", bytes(32)):
        assert not verify_commit(Commit(9, 2, block_hash, nil), validators, CHAIN)  # type: ignore[arg-type]
    # every field is inside the signed bytes, each exactly once and unambiguously
    assert canonical_loads(_VOTE_MESSAGE) == {
        "block_hash": _VOTE_HASH.hex(), "chain_id": CHAIN, "height": 9, "round": 2, "type": "precommit"}
    # a transaction signed by a validator is not a vote, even over identical bytes
    as_tx = tuple(CommitSig(k.public_key, k.sign(SIG_TAG_TX, _VOTE_MESSAGE)) for k in _POOL[:4])
    assert not verify_commit(Commit(9, 2, _VOTE_HASH, as_tx), validators, CHAIN)


def test_verification_helpers_answer_false_or_chain_error_never_a_type_error():
    validators = ValidatorSet([Validator(k.public_key) for k in _POOL[:4]])
    good = Commit(9, 2, _VOTE_HASH, tuple(_POOL_SIGS[:4]))
    assert verify_commit(good, validators, CHAIN)
    # was: TypeError (len() of None) for a validator set that is not one
    for not_a_set in (None, [v.public_key for v in validators.validators], validators.to_obj(), "validators", 4):
        assert verify_commit(good, not_a_set, CHAIN) is False  # type: ignore[arg-type]
    for chain_id in (None, 5, b"test-chain", ["test-chain"], True):
        assert verify_commit(good, validators, chain_id) is False  # type: ignore[arg-type]
    # was: TypeError (unhashable) from membership tests and power sums
    key = _POOL[0].public_key
    for junk in (bytearray(key), [key], {key: 1}, None, 5, key.hex(), memoryview(key)):
        assert junk not in validators
        assert validators.power_of(junk) == 0  # type: ignore[arg-type]
        assert validators.power_of_signers([junk, key]) == 1  # type: ignore[list-item]
        assert not validators.has_quorum([junk] * 10)  # type: ignore[list-item]
    assert validators.power_of_signers(None) == 0 and not validators.has_quorum(5)  # type: ignore[arg-type]
    assert key in validators and validators.power_of(key) == 1
    # was: TypeError from the proposer of a height that is not an integer
    for bad in ("1", 1.0, None, True, [1]):
        with pytest.raises(ChainError):
            validators.proposer(bad, 0)  # type: ignore[arg-type]
        with pytest.raises(ChainError):
            validators.proposer(0, bad)  # type: ignore[arg-type]
    for bad in (-1, -(2**70)):
        with pytest.raises(ChainError):
            validators.proposer(bad, 0)
    # was: TypeError for a validator list that is not a sequence
    for bad in (None, 5, "abc", b"abc", {"a": 1}):
        with pytest.raises(ChainError):
            ValidatorSet(bad)  # type: ignore[arg-type]
    assert ValidatorSet(v for v in validators.validators) == validators
    # was: TypeError from vote_sign_bytes for a block hash that is not bytes
    for bad_hash in (5, "a" * 32, [0] * 32, bytearray(32), b"short"):
        with pytest.raises(ChainError):
            vote_sign_bytes(CHAIN, 1, 0, PRECOMMIT, bad_hash)  # type: ignore[arg-type]
    for bad_args in ((5, 1, 0), ("", 1, 0), (CHAIN, True, 0), (CHAIN, 1, False), (CHAIN, -1, 0), (CHAIN, 1, -1),
                     (CHAIN, 2**53, 0), (CHAIN, 1, 2**31), (CHAIN, "1", 0), (CHAIN, 1.0, 0)):
        with pytest.raises(ChainError):
            vote_sign_bytes(*bad_args, PRECOMMIT, None)  # type: ignore[arg-type]
    with pytest.raises(ChainError):
        vote_sign_bytes(CHAIN, 1, 0, ["precommit"], None)  # type: ignore[arg-type]


def test_proposer_rotation_is_round_robin_and_blind_to_power():
    # Documented, not changed: safety does not depend on who proposes, fairness does.
    powers = [1000, 1, 1, 1]
    validators = ValidatorSet([Validator(_POOL[i].public_key, powers[i]) for i in range(4)])
    turns = {v.public_key: 0 for v in validators.validators}
    for height in range(1, 401):
        turns[validators.proposer(height, 0)] += 1
    assert set(turns.values()) == {100}  # 99.7% of the power, a quarter of the proposals
    order = [v.public_key for v in validators.validators]
    for height in range(0, 9):
        for round_ in range(0, 9):
            assert validators.proposer(height, round_) == order[(height + round_) % 4]
    # ... and whoever proposes, only the quorum decides: the three light validators together
    # hold 3 of 1003 and cannot commit anything.
    light = tuple(s for s in _POOL_SIGS[:4] if validators.power_of(s.validator) == 1)
    assert len(light) == 3 and not verify_commit(Commit(9, 2, _VOTE_HASH, light), validators, CHAIN)
    assert validators.proposer(2**53 - 1, 2**31 - 1) in validators


# =============================================================================
# The genesis document
# =============================================================================


def _genesis_keys(n):
    return [SigningKey.generate().public_key for _ in range(n)]


def _small_genesis(**changes):
    fields = dict(
        chain_id="review-chain",
        genesis_time_ms=GENESIS_TIME,
        validators=ValidatorSet([Validator(k, i + 1, f"v{i}") for i, k in enumerate(_genesis_keys(3))]),
        admins=tuple(_genesis_keys(2)),
        params=ChainParams(),
    )
    fields.update(changes)
    return Genesis(**fields)


def test_genesis_limits_are_exact():
    key = _genesis_keys(1)[0]
    many = _genesis_keys(MAX_VALIDATORS + 1)
    assert len(ValidatorSet([Validator(k) for k in many[:MAX_VALIDATORS]])) == MAX_VALIDATORS == 200
    with pytest.raises(ChainError):
        ValidatorSet([Validator(k) for k in many])
    assert ValidatorSet([Validator(key, MAX_POWER)]).total_power == MAX_POWER == 1_000_000
    for power in (0, -1, MAX_POWER + 1, 2**70):
        with pytest.raises(ChainError):
            ValidatorSet([Validator(key, power)])
    assert ValidatorSet([Validator(key, 1, "n" * 64)])
    with pytest.raises(ChainError):
        ValidatorSet([Validator(key, 1, "n" * 65)])
    admins = _genesis_keys(MAX_ADMINS + 1)
    assert len(_small_genesis(admins=admins[:MAX_ADMINS]).admins) == MAX_ADMINS == 16
    for bad in ((), admins):
        with pytest.raises(ChainError):
            _small_genesis(admins=bad)
    assert _small_genesis(genesis_time_ms=0) and _small_genesis(genesis_time_ms=2**53 - 1)
    for bad_time in (-1, 2**53):
        with pytest.raises(ChainError):
            _small_genesis(genesis_time_ms=bad_time)
    # the largest document the limits allow is far below the file size limit, and decodes
    largest = _small_genesis(
        validators=ValidatorSet([Validator(k, MAX_POWER, "é" * 64) for k in many[:MAX_VALIDATORS]]),
        admins=admins[:MAX_ADMINS],
    )
    assert len(largest.encode()) < MAX_GENESIS_BYTES // 10
    assert Genesis.decode(largest.encode()) == largest
    with pytest.raises(EncodingError):
        Genesis.decode(b" " * (MAX_GENESIS_BYTES + 1))


def test_every_leaf_of_a_genesis_document_is_under_its_hash():
    genesis = _small_genesis()
    obj = genesis.to_obj()
    seen = {genesis.hash(): genesis.encode()}
    reached = set()
    for path, mutant_obj in _structural_mutants(obj):
        try:
            mutant = Genesis.from_obj(mutant_obj)
        except ChainError:
            continue
        assert mutant.to_obj() == mutant_obj and mutant != genesis
        # two documents share a hash only if they are the same document
        assert seen.setdefault(mutant.hash(), mutant.encode()) == mutant.encode(), path
        assert mutant.hash() != genesis.hash()
        assert Genesis.decode(mutant.encode()).hash() == mutant.hash()
        reached.add(path[0] if path[0] != "validators" else ("validators", path[2]))
    # every kind of field was reached: ids, times, parameters, validator names and powers
    assert {"chain_id", "genesis_time_ms", "params", ("validators", "name"), ("validators", "power")} <= reached
    assert len(seen) > 15
    for name in obj["params"]:
        changed = Genesis.from_obj({**obj, "params": {**obj["params"], name: obj["params"][name] - 1}})
        assert seen.setdefault(changed.hash(), changed.encode()) == changed.encode(), name
    # keys cannot be changed one character at a time and stay sorted by accident too often to
    # rely on the loop above, so: replace each key outright
    for replace in ("admins", "validators"):
        fresh = _genesis_keys(1)[0]
        if replace == "admins":
            other = dataclasses.replace(genesis, admins=(fresh,) + genesis.admins[1:])
        else:
            members = list(genesis.validators.validators)
            members[0] = dataclasses.replace(members[0], public_key=fresh)
            other = dataclasses.replace(genesis, validators=ValidatorSet(members))
        assert other.hash() not in seen
        seen[other.hash()] = other.encode()
    # the validator hash that goes into every header follows the validators, and only them
    assert dataclasses.replace(genesis, chain_id="other").validators_hash == genesis.validators_hash
    assert dataclasses.replace(genesis, admins=tuple(_genesis_keys(1))).validators_hash == genesis.validators_hash


def test_genesis_files_that_are_not_the_canonical_bytes_are_refused(tmp_path):
    genesis = _small_genesis()
    data = genesis.encode()
    obj = genesis.to_obj()
    text = data.decode()
    path = tmp_path / "genesis.json"
    assert Genesis.decode(data) == genesis
    one = obj["params"]["max_txs_per_block"]
    variants = {
        "trailing newline": data + b"\n",
        "trailing space": data + b" ",
        "leading BOM": b"\xef\xbb\xbf" + data,
        "space after a colon": text.replace('"chain_id":', '"chain_id": ', 1).encode(),
        "space after a comma": text.replace(",", ", ", 1).encode(),
        "keys in another order": ('{"validators":' + canonical_bytes(obj["validators"]).decode() + "," + text[1:].rsplit(',"validators"', 1)[0] + "}").encode(),
        "duplicate key": (text[:-1] + ',"chain_id":"review-chain"}').encode(),
        "escaped letter": text.replace('"review-chain"', '"\\u0072eview-chain"', 1).encode(),
        "escaped slash": text.replace('"v0"', '"v0\\/"', 1).encode(),
        "number with exponent": text.replace(f'"max_txs_per_block":{one}', '"max_txs_per_block":2e3', 1).encode(),
        "number with fraction": text.replace(f'"max_txs_per_block":{one}', f'"max_txs_per_block":{one}.0', 1).encode(),
        "number with leading zero": text.replace(f'"max_txs_per_block":{one}', f'"max_txs_per_block":0{one}', 1).encode(),
        "number with plus": text.replace(f'"max_txs_per_block":{one}', f'"max_txs_per_block":+{one}', 1).encode(),
        "negative zero time": text.replace(f'"genesis_time_ms":{GENESIS_TIME}', '"genesis_time_ms":-0', 1).encode(),
        "upper case hex": text.replace(obj["admins"][0], obj["admins"][0].upper(), 1).encode(),
        "unsorted admins": canonical_bytes({**obj, "admins": obj["admins"][::-1]}),
        "unsorted validators": canonical_bytes({**obj, "validators": obj["validators"][::-1]}),
        "a trailing comma": (text[:-1] + ",}").encode(),
        "single quotes": text.replace('"', "'").encode(),
        "a comment": (text[:-1] + "/* */}").encode(),
        "NaN": text.replace(f'"genesis_time_ms":{GENESIS_TIME}', '"genesis_time_ms":NaN', 1).encode(),
        "two documents": data + data,
        "wrapped in a list": b"[" + data + b"]",
        "utf-16": text.encode("utf-16"),
        "nul byte": data + b"\x00",
        "empty": b"",
    }
    for name, variant in variants.items():
        assert variant != data, name
        with pytest.raises((EncodingError, ChainError)):
            Genesis.decode(variant)
        path.write_bytes(variant)
        with pytest.raises((EncodingError, ChainError)):
            Genesis.load(path)
    # byte-level fuzzing: whatever loads is a document whose canonical bytes are the file
    rng = random.Random(11)
    loaded = 0
    for mutant in _mutations(data, rng, 1500):
        try:
            other = Genesis.decode(mutant)
        except (EncodingError, ChainError):
            continue
        loaded += 1
        assert other.encode() == mutant
        assert (other.hash() == genesis.hash()) == (mutant == data)
    assert loaded > 0


def test_atomic_write_leaves_nothing_behind_whatever_fails(tmp_path, monkeypatch):
    target = tmp_path / "file"
    write_file_atomic(target, b"old")
    # was: a temporary file was left in the directory when the failure was not an OSError
    with pytest.raises(TypeError):
        write_file_atomic(target, "text")  # type: ignore[arg-type]
    assert os.listdir(tmp_path) == ["file"] and target.read_bytes() == b"old"

    def interrupted(fd, data):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "write", interrupted)
    with pytest.raises(KeyboardInterrupt):
        write_file_atomic(target, b"new")
    monkeypatch.undo()
    assert os.listdir(tmp_path) == ["file"] and target.read_bytes() == b"old"
    # a full disk at any point: StorageError, the old content, no leftovers
    real_write, real_fsync, real_replace = os.write, os.fsync, os.replace

    def no_space(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    def short_then_full(fd, data):
        if len(data) > 2:
            return real_write(fd, bytes(data[:2]))
        raise OSError(errno.ENOSPC, "No space left on device")

    for name, replacement in (("write", no_space), ("write", short_then_full), ("fsync", no_space), ("replace", no_space), ("open", no_space)):
        monkeypatch.setattr(os, name, replacement)
        with pytest.raises(StorageError, match="No space left"):
            write_file_atomic(target, b"newer")
        monkeypatch.undo()
        assert os.listdir(tmp_path) == ["file"] and target.read_bytes() == b"old", name
    assert (real_write, real_fsync, real_replace) == (os.write, os.fsync, os.replace)
    # a symbolic link at the target is replaced, not written through
    victim = tmp_path / "victim"
    victim.write_bytes(b"untouched")
    link = tmp_path / "link"
    os.symlink(victim, link)
    write_file_atomic(link, b"data")
    assert victim.read_bytes() == b"untouched" and not link.is_symlink() and link.read_bytes() == b"data"


def _open_and_close_for_writing(path):
    try:
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
    except OSError:
        pass


@contextlib.contextmanager
def must_not_wait_for(fifo, seconds=2.0):
    """Fail, instead of hanging for ever, if the code inside waits for a writer on ``fifo``."""
    rescue = threading.Timer(seconds, _open_and_close_for_writing, [fifo])
    rescue.start()
    started = time.monotonic()
    try:
        yield
    finally:
        rescue.cancel()
        rescue.join()
    assert time.monotonic() - started < seconds * 0.75, "opening a FIFO waited for a writer"


def test_bounded_read_can_refuse_what_is_not_a_regular_file(tmp_path):
    regular = tmp_path / "regular"
    regular.write_bytes(b"12345")
    assert read_file_bounded(regular, 5, regular_file=True) == b"12345" == read_file_bounded(regular, 5)
    for limit in (4, 0):
        with pytest.raises(StorageError, match="larger"):
            read_file_bounded(regular, limit, regular_file=True)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with must_not_wait_for(fifo):
        with pytest.raises(StorageError, match="not a regular file"):
            read_file_bounded(fifo, 100, regular_file=True)
    with pytest.raises(StorageError, match="not a regular file"):
        read_file_bounded("/dev/zero", 100, regular_file=True)
    with pytest.raises(StorageError):
        read_file_bounded(tmp_path, 100, regular_file=True)
    with pytest.raises(StorageError):
        read_file_bounded(tmp_path / "missing", 100, regular_file=True)
    # a link is not the file, wherever it leads
    for name, target in (("to-file", regular), ("to-fifo", fifo), ("dangling", tmp_path / "missing")):
        os.symlink(target, tmp_path / name)
        with must_not_wait_for(fifo):
            with pytest.raises(StorageError, match="symbolic link"):
                read_file_bounded(tmp_path / name, 100, regular_file=True)
    assert read_file_bounded(tmp_path / "to-file", 100) == b"12345"  # the default follows links, as before


# =============================================================================
# The block store
# =============================================================================


def _mark_slot(height, block_hash):
    """One copy of the height mark, built from the documented format."""
    body = b"\xffMVH" + height.to_bytes(8, "big") + block_hash
    return body + tagged_hash("medivote/store/mark", body)[:20]


def _mark_file(height, block_hash):
    content = bytearray(8192)
    content[(height % 2) * 4096 : (height % 2) * 4096 + 64] = _mark_slot(height, block_hash)
    return bytes(content)


def _read_mark(directory):
    """(height, hash) pairs of the valid slots of a store's mark file, parsed independently."""
    data = (directory / MARK).read_bytes()
    assert len(data) == 8192
    found = []
    for start in (0, 4096):
        raw = data[start : start + 64]
        height, block_hash = int.from_bytes(raw[4:12], "big"), raw[12:44]
        if raw == _mark_slot(height, block_hash):
            found.append((height, block_hash))
    return found


def _snapshot(directory):
    return {name: (directory / name).read_bytes() for name in sorted(os.listdir(directory)) if (directory / name).is_file()}


def test_the_height_mark_follows_every_append_and_has_the_documented_format(tmp_path, net, chain):
    with BlockStore(tmp_path, net.genesis) as store:
        assert (tmp_path / MARK).read_bytes() == _mark_file(0, net.genesis.hash())
        previous = (0, net.genesis.hash())
        for block, commit in chain[:4]:
            store.append(block, commit)
            current = (block.header.height, block.hash())
            # the newest mark, and the one before it in the other slot (a torn write spoils one)
            assert sorted(_read_mark(tmp_path)) == sorted([previous, current])
            previous = current
            store.verify_all()
    assert store_module.MARK_FILE_BYTES == 8192 and store_module.MARK_SLOT_BYTES == 64
    assert stat.S_ISREG(os.lstat(tmp_path / MARK).st_mode)
    with BlockStore(tmp_path, net.genesis, verify="fast") as store:
        assert store.height == 4 and store.recovered_bytes == 0
        store.verify_all()


def test_the_record_is_durable_before_the_mark_says_so(tmp_path, net, chain, monkeypatch):
    events = []
    real_fsync, real_write, real_pwrite = os.fsync, os.write, os.pwrite

    def kind(fd):
        status = os.fstat(fd)
        if stat.S_ISDIR(status.st_mode):
            return "directory"
        return "mark" if status.st_size == 8192 else "segment"

    def fsync(fd):
        events.append(("fsync", kind(fd)))
        real_fsync(fd)

    def write(fd, data):
        events.append(("write", kind(fd)))
        return real_write(fd, data)

    def pwrite(fd, data, offset):
        events.append(("pwrite", kind(fd)))
        return real_pwrite(fd, data, offset)

    with BlockStore(tmp_path, net.genesis, segment_bytes=two_per_segment(chain)) as store:
        monkeypatch.setattr(os, "fsync", fsync)
        monkeypatch.setattr(os, "write", write)
        monkeypatch.setattr(os, "pwrite", pwrite)
        for number, (block, commit) in enumerate(chain[:4], start=1):
            del events[:]
            store.append(block, commit)
            new_file = [("fsync", "directory")] if number % 2 else []
            assert events == new_file + [("write", "segment"), ("fsync", "segment"), ("pwrite", "mark"), ("fsync", "mark")]
        monkeypatch.undo()


def test_losing_committed_blocks_is_refused_not_presented_as_a_shorter_chain(tmp_path, net, chain):
    # was: every one of these opened without complaint, with fewer blocks (and with
    # recovered_bytes == 0 for the first three: nothing to notice at all).
    options = dict(segment_bytes=two_per_segment(chain))
    fill(tmp_path / "source", net, chain, **options)
    last = tmp_path / "source" / "blocks-000003.seg"
    (start5, end5), (start6, end6) = record_bounds(tmp_path / "source", "blocks-000003.seg")
    whole = last.read_bytes()
    sector = (start6 // 512 + 2) * 512
    assert start6 + HEADER_BYTES < sector and sector + 512 <= end6
    losses = {
        "file cut at a record boundary": lambda d: (d / "blocks-000003.seg").write_bytes(whole[:end5]),
        "last file emptied": lambda d: (d / "blocks-000003.seg").write_bytes(b""),
        "last file gone": lambda d: (d / "blocks-000003.seg").unlink(),
        "last two files gone": lambda d: [(d / f"blocks-00000{n}.seg").unlink() for n in (2, 3)],
        "every block file gone": lambda d: [(d / f"blocks-00000{n}.seg").unlink() for n in (1, 2, 3)],
        "block files and store.json gone": lambda d: [(d / name).unlink() for name in os.listdir(d) if name not in ("LOCK", MARK)],
        "final record cut short": lambda d: (d / "blocks-000003.seg").write_bytes(whole[: end6 - 9]),
        "final record cut inside its header": lambda d: (d / "blocks-000003.seg").write_bytes(whole[: start6 + 20]),
        "final record lost a sector to zeros": lambda d: (d / "blocks-000003.seg").write_bytes(whole[:sector] + bytes(512) + whole[sector + 512 :]),
        "final record all zeros": lambda d: (d / "blocks-000003.seg").write_bytes(whole[:start6] + bytes(end6 - start6)),
        "two final records cut": lambda d: (d / "blocks-000003.seg").write_bytes(whole[: start5 + 100]),
        "last file gone, the one before cut": lambda d: [(d / "blocks-000003.seg").unlink(), (d / "blocks-000002.seg").write_bytes((d / "blocks-000002.seg").read_bytes()[:-30])],
    }
    for number, (name, lose) in enumerate(losses.items()):
        directory = tmp_path / f"loss{number}"
        shutil.copytree(tmp_path / "source", directory)
        lose(directory)
        before = _snapshot(directory)
        for verify in ("fast", "full"):
            with pytest.raises(StorageError, match="lost committed blocks|committed block is damaged|is incomplete"):
                BlockStore(directory, net.genesis, verify=verify, **options)
        assert _snapshot(directory) == before, name  # nothing repaired, nothing cut off, nothing created
        # Whoever decides to live with the loss says so by deleting the mark; then the bytes decide.
        (directory / MARK).unlink()
        with BlockStore(directory, net.genesis, **options) as store:
            assert store.height < len(chain), name
            assert list(store.iter_blocks()) == chain[: store.height]
            assert _read_mark(directory) == [(store.height, store.tip_hash)]
            for block, commit in chain[store.height :]:
                store.append(block, commit)  # and the lost blocks can be stored again
            store.verify_all()


def test_a_mark_from_another_history_or_another_chain_is_refused(tmp_path, net, chain):
    fill(tmp_path / "ours", net, chain[:3])
    other = net.chain(3)
    fill(tmp_path / "theirs", net, other)
    for name, content in {
        "same height, other block": (tmp_path / "theirs" / MARK).read_bytes(),
        "lower height, other block": _mark_file(2, other[1][0].hash()),
        "a block hash the log has at another height": _mark_file(2, chain[2][0].hash()),
        "height zero of another chain": _mark_file(0, Net().genesis.hash()),
        "height zero, a block hash": _mark_file(0, chain[0][0].hash()),
    }.items():
        (tmp_path / "ours" / MARK).write_bytes(content)
        before = _snapshot(tmp_path / "ours")
        for verify in ("fast", "full"):
            with pytest.raises(StorageError, match="not the block that was stored"):
                BlockStore(tmp_path / "ours", net.genesis, verify=verify)
        assert _snapshot(tmp_path / "ours") == before, name
    # a mark that is merely behind (the crash came between the record and its mark) is fine
    for height in (0, 1, 2):
        block_hash = net.genesis.hash() if height == 0 else chain[height - 1][0].hash()
        (tmp_path / "ours" / MARK).write_bytes(_mark_file(height, block_hash))
        with BlockStore(tmp_path / "ours", net.genesis) as store:
            assert store.height == 3 and store.recovered_bytes == 0
            assert (3, chain[2][0].hash()) in _read_mark(tmp_path / "ours")
            store.verify_all()


def test_a_damaged_or_strange_mark_file_stops_the_store_and_a_torn_mark_write_does_not(tmp_path, net, chain):
    fill(tmp_path, net, chain[:4])
    good = (tmp_path / MARK).read_bytes()
    assert sorted(_read_mark(tmp_path)) == [(3, chain[2][0].hash()), (4, chain[3][0].hash())]
    newest, older = 0, 4096  # height 4 lives in slot 0, height 3 in slot 1
    # A crash while the newest slot was being written leaves it half old, half new, or zero.
    torn_writes = {
        "newest slot zeroed": bytes(64) + good[64:],
        "newest slot half written": good[:30] + bytes(34) + good[64:],
        "newest slot holds garbage": b"\x01" * 64 + good[64:],
        "newest slot has one flipped bit": bytes([good[0], good[1], good[2] ^ 4]) + good[3:],
        "newest slot: height changed, check not": good[:11] + bytes([good[11] + 1]) + good[12:],
    }
    for name, content in torn_writes.items():
        (tmp_path / MARK).write_bytes(content)
        with BlockStore(tmp_path, net.genesis) as store:
            assert store.height == 4 and store.recovered_bytes == 0, name
            store.verify_all()
        assert (tmp_path / MARK).read_bytes() == good, name  # brought forward again
    damaged = {
        "both slots zeroed": bytes(8192),
        "both slots garbage": b"\x07" * 8192,
        "empty file": b"",
        "only half a slot": good[:32],
        "too long": good + b"\x00",
        "much too long": good * 3,
        "both checks wrong": good[:63] + bytes([good[63] ^ 1]) + good[64 : older + 63] + bytes([good[older + 63] ^ 1]) + good[older + 64 :],
    }
    for name, content in damaged.items():
        (tmp_path / MARK).write_bytes(content)
        before = _snapshot(tmp_path)
        with pytest.raises(StorageError, match=MARK):
            BlockStore(tmp_path, net.genesis)
        assert _snapshot(tmp_path) == before, name
    # a mark file that is not a plain file
    (tmp_path / MARK).unlink()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(good)
    os.symlink(elsewhere, tmp_path / MARK)
    with pytest.raises(StorageError, match="symbolic link"):
        BlockStore(tmp_path, net.genesis)
    assert elsewhere.read_bytes() == good
    os.unlink(tmp_path / MARK)
    os.symlink(tmp_path / "nowhere", tmp_path / MARK)  # dangling
    with pytest.raises(StorageError):
        BlockStore(tmp_path, net.genesis)
    os.unlink(tmp_path / MARK)
    os.mkdir(tmp_path / MARK)
    with pytest.raises(StorageError):
        BlockStore(tmp_path, net.genesis)
    os.rmdir(tmp_path / MARK)
    # no mark at all: a store from before the mark existed.  It opens and gets one.
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 4
        assert (tmp_path / MARK).read_bytes() == _mark_file(4, chain[3][0].hash())
        store.append(*chain[4])
        store.verify_all()
        # the mark removed or changed under a running store is reported by verify_all
        kept = (tmp_path / MARK).read_bytes()
        (tmp_path / MARK).write_bytes(_mark_file(4, chain[3][0].hash()))
        with pytest.raises(StorageError, match=MARK):
            store.verify_all()
        (tmp_path / MARK).write_bytes(kept)
        store.verify_all()


def test_every_instant_of_an_append_recovers_to_a_state_that_was_acknowledged_or_better(tmp_path, net, chain):
    # The files after appending three blocks, and after the fourth: what is on disk at every
    # instant in between is one of the states below.  None may lose block 1 to 3, and block 4
    # may only be there complete.
    fill(tmp_path / "before", net, chain[:3])
    fill(tmp_path / "after", net, chain[:4])
    segment_before = (tmp_path / "before" / SEGMENT).read_bytes()
    segment_after = (tmp_path / "after" / SEGMENT).read_bytes()
    mark_before = (tmp_path / "before" / MARK).read_bytes()
    mark_after = (tmp_path / "after" / MARK).read_bytes()
    record = segment_after[len(segment_before) :]
    assert segment_after.startswith(segment_before) and record == record_for(*chain[3])
    slot = (4 % 2) * 4096
    states = []
    cuts = sorted({0, 1, 3, 4, 7, 8, 9, 15, 16, 17, 47, 48, 49, len(record) - 1} | set(range(50, len(record), 97)))
    for cut in cuts:  # the record partly written; the mark untouched
        states.append((f"record cut at {cut}", segment_before + record[:cut], mark_before, 3, cut))
    for zeros in (512, 1024, len(record)):  # size extended, data never written
        states.append((f"{zeros} unwritten bytes", segment_before + bytes(zeros), mark_before, 3, zeros))
    page = (len(segment_before) // 4096 + 1) * 4096 - len(segment_before)
    if page + 512 < len(record):  # first page written, a later sector not
        tail = record[:page] + bytes(512) + record[page + 512 :]
        states.append(("a sector of the record unwritten", segment_before + tail, mark_before, 3, len(record)))
    states.append(("record durable, mark not yet written", segment_after, mark_before, 4, 0))
    for cut in (1, 12, 44, 63):  # the mark slot partly written over the copy from two blocks ago
        torn = mark_before[:slot] + mark_after[slot : slot + cut] + mark_before[slot + cut :]
        states.append((f"mark slot cut at {cut}", segment_after, torn, 4, 0))
    states.append(("mark slot zeroed", segment_after, mark_before[:slot] + bytes(64) + mark_before[slot + 64 :], 4, 0))
    states.append(("everything written", segment_after, mark_after, 4, 0))
    assert len(states) > 40
    for number, (name, segment, mark, height, recovered) in enumerate(states):
        directory = tmp_path / f"state{number}"
        shutil.copytree(tmp_path / "before", directory)
        (directory / SEGMENT).write_bytes(segment)
        (directory / MARK).write_bytes(mark)
        with BlockStore(directory, net.genesis, verify="fast" if number % 2 else "full") as store:
            assert store.height == height and store.recovered_bytes == recovered, name
            assert list(store.iter_blocks()) == chain[:height], name
            assert max(_read_mark(directory)) == (height, chain[height - 1][0].hash()), name
            for block, commit in chain[height:5]:
                store.append(block, commit)
            store.verify_all()
        assert (directory / SEGMENT).read_bytes()[: len(segment_after)] == segment_after, name
        with BlockStore(directory, net.genesis) as store:
            assert store.height == 5 and store.recovered_bytes == 0, name


def test_random_damage_never_shortens_the_chain_below_what_was_acknowledged(tmp_path, net, chain):
    # was: several of these opened with fewer blocks than had been stored.
    rng = random.Random(99)
    fill(tmp_path / "source", net, chain[:4])
    whole = (tmp_path / "source" / SEGMENT).read_bytes()
    bounds = record_bounds(tmp_path / "source")
    next_record = record_for(*chain[4])
    opened = refused = 0
    for trial in range(60):
        directory = tmp_path / f"trial{trial}"
        shutil.copytree(tmp_path / "source", directory)
        damaged = bytearray(whole)
        kind = trial % 6
        if kind == 0:  # cut anywhere
            del damaged[rng.randrange(len(damaged)) :]
        elif kind == 1:  # zero a sector-aligned run
            start = rng.randrange(len(damaged) // 512) * 512
            run = min(len(damaged) - start, 512 * rng.randint(1, 3))
            damaged[start : start + run] = bytes(run)
        elif kind == 2:  # flip one bit
            damaged[rng.randrange(len(damaged))] ^= 1 << rng.randrange(8)
        elif kind == 3:  # drop a whole record
            start, end = rng.choice(bounds)
            del damaged[start:end]
        elif kind == 4:  # an interrupted next append, nothing else: must still open at 4
            damaged += next_record[: rng.randrange(len(next_record))]
        else:  # an interrupted next append on top of damage to the last record
            start, end = bounds[-1]
            damaged[rng.randrange(start, end)] ^= 0xFF
            damaged += next_record[: rng.randrange(1, len(next_record))]
        (directory / SEGMENT).write_bytes(bytes(damaged))
        intact = bytes(damaged[: len(whole)]) == whole
        try:
            with BlockStore(directory, net.genesis, verify="fast") as store:
                opened += 1
                assert intact, f"trial {trial} (kind {kind}): opened although committed data was damaged"
                assert store.height == 4 and list(store.iter_blocks()) == chain[:4]
                assert store.recovered_bytes == len(damaged) - len(whole)
        except StorageError:
            refused += 1
            assert not intact, f"trial {trial} (kind {kind}): an interrupted append was not recovered"
            assert (directory / SEGMENT).read_bytes() == bytes(damaged)  # refused means untouched
        assert len(damaged) == len(whole) or kind in (0, 3, 4, 5)
    assert opened == 10 and refused == 50  # exactly the interrupted appends open


def test_a_commit_exchanged_behind_an_open_store_is_reported_not_returned(tmp_path, net, chain):
    # was: get_commit returned the exchanged commit (here with every signature zeroed).
    fill(tmp_path, net, chain[:3])
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    start, end = record_bounds(tmp_path)[1]
    block, commit = chain[1]
    forged = Commit(2, commit.round, block.hash(), tuple(CommitSig(s.validator, bytes(64)) for s in commit.signatures))
    other_valid = net.commit_for(block, round_=commit.round, signers=net.keys[-len(commit.signatures) :])
    for replacement in (forged, other_valid):
        record = record_for(block, replacement)
        assert len(record) == end - start and replacement != commit
        with BlockStore(tmp_path, net.genesis) as store:
            path.write_bytes(whole[:start] + record + whole[end:])  # checksums right, block unchanged
            for read in (store.get_commit, store.get_block):
                with pytest.raises(StorageError, match="changed since the store verified it"):
                    read(2)
            with pytest.raises(StorageError):
                store.get_block_by_hash(block.hash())
            with pytest.raises(StorageError):
                list(store.iter_blocks())
            with pytest.raises(StorageError):
                store.verify_all()
            assert store.get_commit(1) == chain[0][1] and store.get_commit(3) == chain[2][1]
            path.write_bytes(whole)
            assert store.get_commit(2) == commit
            store.verify_all()


def test_fast_verification_checks_the_link_from_each_last_commit_to_the_previous_block(tmp_path, net, chain):
    # was: verify="fast" accepted a block whose last commit is for some other block or height,
    # as long as the header hash of that commit was consistent.
    (b1, c1), (b2, c2), (b3, _) = chain[:3]
    cases = {
        "last commit for another block": rebody(net, b2, last_commit=net.commit(b3.hash(), 1)),
        "last commit for another height": rebody(net, b2, last_commit=net.commit(b1.hash(), 7)),
        "last commit missing": rebody(net, b2, last_commit=None),
        "block 1 with a last commit": None,
    }
    for number, (name, bad) in enumerate(cases.items()):
        directory = tmp_path / f"case{number}"
        if bad is None:
            first = rebody(net, b1, last_commit=c1)
            records = [(first, net.commit_for(first))]
        else:
            records = [(b1, c1), (bad, net.commit_for(bad))]
        write_store(directory, net, records)
        content = (directory / SEGMENT).read_bytes()
        for verify in ("fast", "full"):
            with pytest.raises(StorageError, match="fails verification"):
                BlockStore(directory, net.genesis, verify=verify)
        assert (directory / SEGMENT).read_bytes() == content, name


def test_the_store_never_follows_a_symbolic_link_inside_its_directory(tmp_path, net, chain):
    outside = tmp_path / "outside"
    outside.mkdir()
    # LOCK planted as a link.  was: the target was created (or opened) and locked instead.
    directory = tmp_path / "lock"
    directory.mkdir()
    os.symlink(outside / "lock-target", directory / "LOCK")
    with pytest.raises(StorageError, match="symbolic link"):
        BlockStore(directory, net.genesis)
    assert os.listdir(outside) == [] and os.listdir(directory) == ["LOCK"]
    # The next segment planted as a link to an empty file somewhere else.
    # was: the store adopted it as its last segment and appended the next block to that file.
    directory = tmp_path / "segment"
    options = dict(segment_bytes=two_per_segment(chain))
    fill(directory, net, chain[:2], **options)
    victim = outside / "victim"
    victim.write_bytes(b"")
    os.symlink(victim, directory / "blocks-000002.seg")
    with pytest.raises(StorageError, match="symbolic link"):
        BlockStore(directory, net.genesis, **options)
    assert victim.read_bytes() == b""
    # ... or planted while the store is open, just before it starts that segment.
    os.unlink(directory / "blocks-000002.seg")
    with BlockStore(directory, net.genesis, **options) as store:
        os.symlink(victim, directory / "blocks-000002.seg")
        with pytest.raises(StorageError, match="could not store block 3"):
            store.append(*chain[2])
        assert store.height == 2 and victim.read_bytes() == b""
    os.unlink(directory / "blocks-000002.seg")
    # An existing segment replaced by a link to a faithful copy of itself: still refused, on open and on read.
    with BlockStore(directory, net.genesis, **options) as store:
        copy_of_first = outside / "copy.seg"
        copy_of_first.write_bytes((directory / "blocks-000001.seg").read_bytes())
        os.unlink(directory / "blocks-000001.seg")
        os.symlink(copy_of_first, directory / "blocks-000001.seg")
        with pytest.raises(StorageError, match="symbolic link"):
            store.get_block(1)
        with pytest.raises(StorageError, match="symbolic link"):
            store.verify_all()
    with pytest.raises(StorageError, match="symbolic link"):
        BlockStore(directory, net.genesis, **options)
    # store.json and HIGHWATER are only read, but a link is refused there as well ...
    for name in ("store.json", MARK):
        directory = tmp_path / f"link-{name}"
        fill(directory, net, chain[:2], **options)
        os.rename(directory / name, outside / name)
        os.symlink(outside / name, directory / name)
        before = _snapshot(outside)
        with pytest.raises(StorageError, match="symbolic link"):
            BlockStore(directory, net.genesis, **options)
        assert _snapshot(outside) == before
    # ... and a FIFO in the place of any file is an error at once.  was: the store waited for
    # ever for somebody to write to it.
    for name in ("store.json", MARK, "blocks-000001.seg", "blocks-000002.seg"):
        directory = tmp_path / f"fifo-{name}"
        fill(directory, net, chain[:2], **options)
        if os.path.lexists(directory / name):
            os.unlink(directory / name)
        os.mkfifo(directory / name)
        with must_not_wait_for(directory / name):
            with pytest.raises(StorageError, match="not a regular file"):
                BlockStore(directory, net.genesis, **options)
    # a directory with a segment's name
    directory = tmp_path / "dir-segment"
    fill(directory, net, chain[:2], **options)
    os.mkdir(directory / "blocks-000002.seg")
    with pytest.raises(StorageError, match="not a regular file"):
        BlockStore(directory, net.genesis, **options)


def test_the_directory_is_resolved_once_when_the_store_is_opened(tmp_path, net, chain, monkeypatch):
    options = dict(segment_bytes=1)  # every block starts a new segment file
    # A relative path, then the process changes its working directory.
    # was: reads failed ("No such file") and new segments went to whatever "rel" meant now.
    (tmp_path / "cwd1").mkdir()
    (tmp_path / "cwd2" / "rel").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "cwd1")
    store = BlockStore("rel", net.genesis, **options)
    try:
        store.append(*chain[0])
        monkeypatch.chdir(tmp_path / "cwd2")
        assert store.get_block(1) == chain[0][0]
        store.append(*chain[1])
        store.verify_all()
        assert store.directory == "rel"  # what the caller passed, unchanged
    finally:
        store.close()
    assert os.listdir(tmp_path / "cwd2" / "rel") == []
    assert sorted(n for n in os.listdir(tmp_path / "cwd1" / "rel") if n.endswith(".seg")) == ["blocks-000001.seg", "blocks-000002.seg"]
    monkeypatch.chdir(tmp_path)
    # The directory given as a symbolic link works, and re-pointing the link does not move an open store.
    real, decoy, link = tmp_path / "real", tmp_path / "decoy", tmp_path / "link"
    real.mkdir()
    decoy.mkdir()
    os.symlink(real, link)
    with BlockStore(link, net.genesis, **options) as store:
        store.append(*chain[0])
        os.unlink(link)
        os.symlink(decoy, link)
        store.append(*chain[1])
        assert store.get_block(1) == chain[0][0] and store.get_block(2) == chain[1][0]
        store.verify_all()
    assert os.listdir(decoy) == []
    assert sorted(n for n in os.listdir(real) if n.endswith(".seg")) == ["blocks-000001.seg", "blocks-000002.seg"]
    with BlockStore(real, net.genesis, **options) as store:
        assert store.height == 2


def test_a_lock_that_no_longer_guards_the_directory_stops_appends(tmp_path, net, chain):
    # was: with LOCK deleted (or deleted and created again) a second process could open the
    # store and both would append.
    for replace in (False, True):
        directory = tmp_path / f"store{int(replace)}"
        first = BlockStore(directory, net.genesis)
        first.append(*chain[0])
        size = (directory / SEGMENT).stat().st_size
        os.unlink(directory / "LOCK")
        if replace:
            (directory / "LOCK").write_bytes(b"")
        with pytest.raises(StorageError, match="lock file was removed or replaced"):
            first.append(*chain[1])
        assert first.height == 1 and (directory / SEGMENT).stat().st_size == size
        assert first.get_block(1) == chain[0][0]  # reading is still fine
        with pytest.raises(StorageError, match="reopen"):
            first.append(*chain[1])
        # The second opener cannot be stopped (it locks the new file), but it is now alone.
        with BlockStore(directory, net.genesis) as second:
            second.append(*chain[1])
            with pytest.raises(StorageError):
                first.append(*chain[1])
        first.close()
        with BlockStore(directory, net.genesis) as store:
            assert store.height == 2
            store.verify_all()
    # a lock file that is not a plain file
    directory = tmp_path / "odd"
    directory.mkdir()
    os.mkdir(directory / "LOCK")
    with pytest.raises(StorageError):
        BlockStore(directory, net.genesis)
    os.rmdir(directory / "LOCK")
    os.mkfifo(directory / "LOCK")
    with must_not_wait_for(directory / "LOCK"):
        with pytest.raises(StorageError, match="not a regular file"):
            BlockStore(directory, net.genesis)
    assert os.listdir(directory) == ["LOCK"]


def test_a_lock_file_exchanged_while_the_store_is_being_opened_is_noticed(tmp_path, net, monkeypatch):
    # Between opening LOCK and locking it, somebody deletes it and makes a new one (which a
    # second process could lock).  The store must not carry on with a lock on a file that
    # no longer has the name.
    real_flock = fcntl.flock

    def flock_then_exchange(fd, operation):
        real_flock(fd, operation)
        os.unlink(tmp_path / "LOCK")
        (tmp_path / "LOCK").write_bytes(b"")

    monkeypatch.setattr(fcntl, "flock", flock_then_exchange)
    with pytest.raises(StorageError, match="replaced while it was being opened"):
        BlockStore(tmp_path, net.genesis)
    monkeypatch.undo()
    assert os.listdir(tmp_path) == ["LOCK"]  # nothing was created under the worthless lock
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 0


def _small_net():
    """A chain whose largest possible record is small, so that 'more than one record' is cheap to build."""
    return Net(params=ChainParams(max_block_bytes=1024 + 65536, max_tx_bytes=1024, max_txs_per_block=50))


def test_more_bytes_than_one_append_can_write_are_never_an_interrupted_append(tmp_path):
    # was: the whole tail was read into memory (300 MiB of zeros in the reviewer's trial) and
    # then cut off as a "torn write", although no single append writes that much.
    net = _small_net()
    chain = net.chain(3)
    largest_record = HEADER_BYTES + net.genesis.params.max_block_bytes + 65536
    fill(tmp_path, net, chain)
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    with open(path, "r+b") as handle:
        handle.truncate(len(whole) + 64 * 1024 * 1024)  # sparse: costs no disk space
    tracemalloc.start()
    try:
        with pytest.raises(StorageError, match="damaged"):
            BlockStore(tmp_path, net.genesis)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 * 1024 * 1024  # the 64 MiB were not read
    assert path.stat().st_size == len(whole) + 64 * 1024 * 1024
    # exactly at the limit the old rule still applies: one record's worth of zeros is a torn append
    for extra, recovers in ((largest_record, True), (largest_record + 1, False)):
        with open(path, "r+b") as handle:
            handle.truncate(len(whole) + extra)
        if recovers:
            with BlockStore(tmp_path, net.genesis) as store:
                assert store.height == 3 and store.recovered_bytes == extra
            assert path.read_bytes() == whole
        else:
            with pytest.raises(StorageError):
                BlockStore(tmp_path, net.genesis)
            assert path.stat().st_size == len(whole) + extra


def test_opening_a_store_needs_memory_for_a_record_not_for_a_segment(tmp_path):
    # was: every segment file was read into memory whole (up to 1 GiB each).
    net = Net(3)
    prev = prev_commit = None
    with BlockStore(tmp_path, net.genesis) as store:
        for height in range(1, 41):
            block = net.block(prev, prev_commit, txs=[unsigned_tx(CHAIN, "blob", {"data": "z" * 150_000, "h": height})])
            commit = net.commit_for(block)
            store.append(block, commit)
            prev, prev_commit = block, commit
    size = (tmp_path / SEGMENT).stat().st_size
    assert size > 6_000_000 and os.listdir(tmp_path).count(SEGMENT) == 1
    for verify in ("fast", "full"):
        tracemalloc.start()
        try:
            with BlockStore(tmp_path, net.genesis, verify=verify) as store:
                assert store.height == 40
                peak_open = tracemalloc.get_traced_memory()[1]
                tracemalloc.reset_peak()
                store.verify_all()
                assert sum(1 for _ in store.iter_blocks()) == 40
                peak_use = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak_open < size // 2 and peak_use < size // 2, (verify, peak_open, peak_use, size)


def test_a_full_disk_at_any_point_of_an_append_loses_nothing_and_says_so(tmp_path, net, chain, monkeypatch):
    options = dict(segment_bytes=two_per_segment(chain))

    def no_space(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    real_write = os.write

    def write_some_then_fail(limit):
        written = []

        def write(fd, data):
            room = limit - sum(written)
            if room <= 0:
                raise OSError(errno.ENOSPC, "No space left on device")
            count = real_write(fd, bytes(data[:room]))
            written.append(count)
            return count

        return write

    def fail_call(real, number):
        calls = []

        def replacement(*args):
            calls.append(args)
            if len(calls) == number:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(*args)

        return replacement

    record = len(record_for(*chain[2]))
    after = chain[2][0]
    failures = {
        # (what fails, bytes of the new record on disk afterwards, is the block there after reopening?)
        "no byte of the record fits": (("write", write_some_then_fail(0)), 0, False),
        "one byte fits": (("write", write_some_then_fail(1)), 1, False),
        "the header fits": (("write", write_some_then_fail(HEADER_BYTES)), HEADER_BYTES, False),
        "all but one byte fits": (("write", write_some_then_fail(record - 1)), record - 1, False),
        "the new segment file cannot be created": (("open", no_space), None, False),
        "the new segment file cannot be made durable": (("fsync", fail_call(os.fsync, 1)), 0, False),
        "the record cannot be made durable": (("fsync", fail_call(os.fsync, 2)), record, True),
        "the mark cannot be written": (("pwrite", no_space), record, True),
        "the mark cannot be made durable": (("fsync", fail_call(os.fsync, 3)), record, True),
    }
    for number, (name, ((function, replacement), on_disk, stored)) in enumerate(failures.items()):
        directory = tmp_path / f"full{number}"
        store = BlockStore(directory, net.genesis, **options)
        store.append(*chain[0])
        store.append(*chain[1])  # the next block starts blocks-000002.seg
        mark = (directory / MARK).read_bytes()
        monkeypatch.setattr(os, function, replacement)
        with pytest.raises(StorageError, match="could not store block 3.*No space left"):
            store.append(*chain[2])
        monkeypatch.undo()
        # not acknowledged, and the store knows it does not know what is on disk
        assert store.height == 2 and store.tip_hash == chain[1][0].hash(), name
        with pytest.raises(StorageError, match="reopen"):
            store.append(*chain[2])
        assert store.get_block(2) == chain[1][0] and list(store.iter_blocks()) == chain[:2], name
        second = directory / "blocks-000002.seg"
        assert (second.stat().st_size if second.exists() else None) == on_disk, name
        # the mark never runs ahead of the record: it only moves once the record is durable
        if name == "the mark cannot be made durable":
            assert max(_read_mark(directory)) == (3, after.hash()) and on_disk == record
        else:
            assert (directory / MARK).read_bytes() == mark, name
        store.close()
        with BlockStore(directory, net.genesis, **options) as store:
            assert store.height == (3 if stored else 2), name
            assert store.recovered_bytes == (0 if stored or on_disk is None else on_disk), name
            for block, commit in chain[store.height :]:
                store.append(block, commit)
            assert list(store.iter_blocks()) == chain, name
            store.verify_all()
    # a full disk while the store is being created: an error, and the next attempt starts clean
    directory = tmp_path / "new"
    monkeypatch.setattr(os, "write", no_space)
    with pytest.raises(StorageError, match="No space left"):
        BlockStore(directory, net.genesis)
    monkeypatch.undo()
    assert sorted(os.listdir(directory)) == ["LOCK"]
    with BlockStore(directory, net.genesis) as store:
        assert store.height == 0
        store.append(*chain[0])
    # ... and while recovery is under way (the mark has to be brought forward): refused, intact
    (directory / MARK).write_bytes(_mark_file(0, net.genesis.hash()))
    before = _snapshot(directory)
    monkeypatch.setattr(os, "pwrite", no_space)
    with pytest.raises(StorageError, match="No space left"):
        BlockStore(directory, net.genesis)
    monkeypatch.undo()
    assert _snapshot(directory) == before
    with BlockStore(directory, net.genesis) as store:
        assert store.height == 1 and max(_read_mark(directory)) == (1, chain[0][0].hash())


def test_the_stores_own_files_are_only_trusted_as_far_as_they_verify(tmp_path, net, chain):
    # Somebody with write access rewrites blocks AND mark consistently: the store alone cannot
    # know (documented).  What it guarantees is that whatever it serves is a chain of final
    # blocks from the genesis document: a rewritten history has to be validly committed.
    fill(tmp_path / "a", net, chain[:4])
    shorter = tmp_path / "rolled-back"
    fill(shorter, net, chain[:2])
    with BlockStore(shorter, net.genesis) as store:  # an older, consistent copy: opens (see docstring)
        assert store.height == 2
    forged = tmp_path / "forged"
    stranger = Net()  # other validators, same chain id
    theirs = stranger.chain(2)
    fill(forged, stranger, theirs)
    # their blocks and mark under our genesis: every record fails verification in full mode
    (forged / "store.json").write_bytes((tmp_path / "a" / "store.json").read_bytes())
    with pytest.raises(StorageError, match="fails verification"):
        BlockStore(forged, net.genesis)
    with pytest.raises(StorageError, match="fails verification"):
        BlockStore(forged, net.genesis, verify="fast")  # prev_hash of block 1 is not our genesis hash
