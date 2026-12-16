"""Merkle trees: checked against two independent reference constructions."""
import hashlib
import random

import pytest

from medivote.crypto import merkle
from medivote.crypto.merkle import (
    EMPTY_ROOT,
    MAX_LEAVES,
    leaf_hash,
    merkle_proof,
    merkle_root,
    node_hash,
    verify_merkle_proof,
)
from medivote.errors import CryptoError

SIZES = range(0, 18)


def _leaves(n: int, salt: str = "") -> list[bytes]:
    return [f"leaf-{salt}{i}".encode() for i in range(n)]


# -- reference implementations, written from the specification, not from the module --


def _tagged(tag: str, *parts: bytes) -> bytes:
    digest = hashlib.sha256(tag.encode()).digest()
    h = hashlib.sha256(digest + digest)
    for part in parts:
        h.update(len(part).to_bytes(8, "big") + part)
    return h.digest()


def _ref_leaf(data: bytes) -> bytes:
    return _tagged("medivote/merkle/leaf", data)


def _ref_node(left: bytes, right: bytes) -> bytes:
    return _tagged("medivote/merkle/node", left, right)


def _ref_tree_hash(leaves: list[bytes]) -> bytes:
    """RFC 6962 section 2.1, by slicing."""
    if len(leaves) == 1:
        return _ref_leaf(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return _ref_node(_ref_tree_hash(leaves[:k]), _ref_tree_hash(leaves[k:]))


def _ref_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return _tagged("medivote/merkle/root", (0).to_bytes(8, "big"), _tagged("medivote/merkle/empty"))
    return _tagged("medivote/merkle/root", len(leaves).to_bytes(8, "big"), _ref_tree_hash(leaves))


def _ref_tree_hash_levels(leaves: list[bytes]) -> bytes:
    """The same tree built bottom-up: pair neighbours, carry an odd last node up unchanged."""
    level = [_ref_leaf(leaf) for leaf in leaves]
    while len(level) > 1:
        paired = [_ref_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            paired.append(level[-1])
        level = paired
    return level[0]


def _ref_path(leaves: list[bytes], index: int) -> list[bytes]:
    """RFC 6962 section 2.1.1 PATH(m, D[n])."""
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if index < k:
        return _ref_path(leaves[:k], index) + [_ref_tree_hash(leaves[k:])]
    return _ref_path(leaves[k:], index - k) + [_ref_tree_hash(leaves[:k])]


# -- construction -------------------------------------------------------------


def test_hash_construction_is_the_documented_one():
    assert leaf_hash(b"x") == _ref_leaf(b"x")
    assert node_hash(b"\x01" * 32, b"\x02" * 32) == _ref_node(b"\x01" * 32, b"\x02" * 32)
    assert EMPTY_ROOT == merkle_root([]) == _ref_root([])
    assert len(EMPTY_ROOT) == 32


@pytest.mark.parametrize("n", list(SIZES) + [31, 32, 33, 100, 255, 257])
def test_root_matches_both_references(n):
    leaves = _leaves(n)
    assert merkle_root(leaves) == _ref_root(leaves)
    if n:
        assert _ref_tree_hash(leaves) == _ref_tree_hash_levels(leaves)


def test_known_answers_pin_the_format():
    # Changing any tag or the layout changes these; that would fork every chain.
    assert EMPTY_ROOT.hex() == _ref_root([]).hex()
    assert merkle_root([b""]) == _tagged(
        "medivote/merkle/root", (1).to_bytes(8, "big"), _tagged("medivote/merkle/leaf", b"")
    )
    three = merkle_root([b"a", b"b", b"c"])
    by_hand = _tagged(
        "medivote/merkle/root",
        (3).to_bytes(8, "big"),
        _ref_node(_ref_node(_ref_leaf(b"a"), _ref_leaf(b"b")), _ref_leaf(b"c")),
    )
    assert three == by_hand


def test_roots_are_distinct_and_order_sensitive():
    roots = {merkle_root(_leaves(n)) for n in range(0, 40)}
    assert len(roots) == 40
    assert merkle_root([b"a", b"b"]) != merkle_root([b"b", b"a"])
    assert merkle_root([b"a"]) != merkle_root([b"a", b"a"])
    assert merkle_root([]) != merkle_root([b""])
    assert merkle_root([b"ab"]) != merkle_root([b"a", b"b"])
    assert merkle_root((b"a", b"b")) == merkle_root([b"a", b"b"])
    assert merkle_root([bytearray(b"a")]) == merkle_root([b"a"])


def test_no_duplicate_last_node_ambiguity():
    # The Bitcoin-style tree gives [a, b, c] and [a, b, c, c] the same root.
    for n in range(1, 18):
        leaves = _leaves(n)
        assert merkle_root(leaves) != merkle_root(leaves + [leaves[-1]])


# -- proofs -------------------------------------------------------------------


@pytest.mark.parametrize("n", SIZES)
def test_every_index_proves_and_matches_the_reference_path(n):
    leaves = _leaves(n)
    root = merkle_root(leaves)
    for index in range(n):
        proof = merkle_proof(leaves, index)
        assert proof == _ref_path(leaves, index)
        assert verify_merkle_proof(root, leaves[index], index, n, proof)
        assert verify_merkle_proof(root, leaves[index], index, n, tuple(proof))
        assert verify_merkle_proof(bytearray(root), bytearray(leaves[index]), index, n, proof)


@pytest.mark.parametrize("n", SIZES)
def test_proof_is_bound_to_its_exact_index_and_size(n):
    leaves = _leaves(n)
    root = merkle_root(leaves)
    for index in range(n):
        proof = merkle_proof(leaves, index)
        for other_index in range(n + 2):
            if other_index != index:
                assert not verify_merkle_proof(root, leaves[index], other_index, n, proof)
        for other_size in range(0, 40):
            if other_size != n:
                assert not verify_merkle_proof(root, leaves[index], index, other_size, proof)
                for other_index in range(min(other_size, n + 2)):
                    assert not verify_merkle_proof(root, leaves[index], other_index, other_size, proof)


def test_size_is_sealed_into_the_root():
    # In plain RFC 6962 leaf 0 has the same audit path shape in trees of 5 to 8 leaves,
    # so a verifier that is lied to about the size cannot tell.  Here it can.
    leaves = _leaves(5)
    proof = merkle_proof(leaves, 0)
    assert len(proof) == 3
    root = merkle_root(leaves)
    assert verify_merkle_proof(root, leaves[0], 0, 5, proof)
    for size in (6, 7, 8):
        assert len(merkle_proof(_leaves(size), 0)) == 3
        assert not verify_merkle_proof(root, leaves[0], 0, size, proof)


@pytest.mark.parametrize("n", range(1, 18))
def test_wrong_leaf_sibling_root_or_shape_is_rejected(n):
    leaves = _leaves(n)
    root = merkle_root(leaves)
    for index in range(n):
        proof = merkle_proof(leaves, index)
        assert not verify_merkle_proof(root, leaves[index] + b"!", index, n, proof)
        assert not verify_merkle_proof(root, b"", index, n, proof)
        assert not verify_merkle_proof(root, leaf_hash(leaves[index]), index, n, proof)
        assert not verify_merkle_proof(merkle_root(_leaves(n, "x")), leaves[index], index, n, proof)
        assert not verify_merkle_proof(bytes(32), leaves[index], index, n, proof)
        flipped_root = bytes([root[0] ^ 1]) + root[1:]
        assert not verify_merkle_proof(flipped_root, leaves[index], index, n, proof)
        for position in range(len(proof)):
            sibling = proof[position]
            tampered = proof[:position] + [sibling[:-1] + bytes([sibling[-1] ^ 0x80])] + proof[position + 1 :]
            assert not verify_merkle_proof(root, leaves[index], index, n, tampered)
            assert not verify_merkle_proof(root, leaves[index], index, n, proof[:position] + proof[position + 1 :])
        assert not verify_merkle_proof(root, leaves[index], index, n, proof + [bytes(32)])
        assert not verify_merkle_proof(root, leaves[index], index, n, [bytes(32)] + proof)
        if len(proof) > 1 and len(set(proof)) > 1:
            assert not verify_merkle_proof(root, leaves[index], index, n, proof[::-1])
        if n > 1:
            other = (index + 1) % n
            assert not verify_merkle_proof(root, leaves[other], index, n, proof)


def test_second_preimage_a_leaf_cannot_pose_as_a_node():
    a, b, c, d = _leaves(4)
    two = merkle_root([a, b])
    fake_leaf = leaf_hash(a) + leaf_hash(b)  # 64 bytes: exactly what an interior node hashes
    assert len(fake_leaf) == 64
    assert merkle_root([fake_leaf]) != two
    assert leaf_hash(fake_leaf) != node_hash(leaf_hash(a), leaf_hash(b))
    assert not verify_merkle_proof(two, fake_leaf, 0, 1, [])
    assert not verify_merkle_proof(two, fake_leaf, 0, 2, [])
    four = merkle_root([a, b, c, d])
    right = node_hash(leaf_hash(c), leaf_hash(d))
    left = node_hash(leaf_hash(a), leaf_hash(b))
    # Present the left subtree as if it were a single leaf of a two-leaf tree.
    assert merkle_root([fake_leaf, leaf_hash(c) + leaf_hash(d)]) != four
    for size in (1, 2, 3, 4):
        for index in range(size):
            assert not verify_merkle_proof(four, fake_leaf, index, size, [right])
            assert not verify_merkle_proof(four, left, index, size, [right])
    # And an interior node cannot pose as a leaf hash either: the proof for a real leaf,
    # cut one level short, does not prove the node's preimage.
    assert not verify_merkle_proof(four, fake_leaf, 0, 4, merkle_proof([a, b, c, d], 0)[1:])


def test_equal_leaves_prove_a_true_statement_only():
    leaves = [b"same", b"same", b"other"]
    root = merkle_root(leaves)
    proof = merkle_proof(leaves, 0)
    assert verify_merkle_proof(root, b"same", 0, 3, proof)
    # The same path also fits position 1, where the leaf really is b"same".
    assert verify_merkle_proof(root, b"same", 1, 3, proof)
    assert not verify_merkle_proof(root, b"same", 2, 3, proof)
    assert not verify_merkle_proof(root, b"other", 0, 3, proof)


def test_larger_trees_random_indices():
    rng = random.Random(6962)
    for n in (64, 65, 127, 500, 1000):
        leaves = _leaves(n)
        root = merkle_root(leaves)
        for index in {0, n - 1, n // 2} | {rng.randrange(n) for _ in range(12)}:
            proof = merkle_proof(leaves, index)
            assert len(proof) <= (n - 1).bit_length()
            assert verify_merkle_proof(root, leaves[index], index, n, proof)
            assert not verify_merkle_proof(root, leaves[index], index, n + 1, proof)
            assert not verify_merkle_proof(root, leaves[index], (index + 1) % n, n, proof)


def test_verify_returns_false_for_malformed_input_and_never_raises():
    leaves = _leaves(4)
    root = merkle_root(leaves)
    proof = merkle_proof(leaves, 1)
    assert verify_merkle_proof(root, leaves[1], 1, 4, proof)
    bad_calls = [
        (root[:-1], leaves[1], 1, 4, proof),
        (root + b"\x00", leaves[1], 1, 4, proof),
        (root.hex(), leaves[1], 1, 4, proof),
        (None, leaves[1], 1, 4, proof),
        (root, "leaf-1", 1, 4, proof),
        (root, None, 1, 4, proof),
        (root, leaves[1], True, 4, proof),
        (root, leaves[1], 1.0, 4, proof),
        (root, leaves[1], "1", 4, proof),
        (root, leaves[1], None, 4, proof),
        (root, leaves[1], -1, 4, proof),
        (root, leaves[1], 4, 4, proof),
        (root, leaves[1], 1, 4.0, proof),
        (root, leaves[1], 1, None, proof),
        (root, leaves[1], 1, 0, proof),
        (root, leaves[1], 1, -4, proof),
        (root, leaves[1], 1, MAX_LEAVES + 1, proof),
        (root, leaves[1], 1, 2**70, proof),
        (root, leaves[1], 1, 4, None),
        (root, leaves[1], 1, 4, b"".join(proof)),
        (root, leaves[1], 1, 4, "ab"),
        (root, leaves[1], 1, 4, [p.hex() for p in proof]),
        (root, leaves[1], 1, 4, [proof[0], proof[1][:-1]]),
        (root, leaves[1], 1, 4, [proof[0], proof[1] + b"\x00"]),
        (root, leaves[1], 1, 4, [proof[0], None]),
        (root, leaves[1], 1, 4, [proof[0], 5]),
        (root, leaves[1], 1, 4, iter(proof)),
    ]
    for args in bad_calls:
        assert verify_merkle_proof(*args) is False  # type: ignore[arg-type]
    # a size that does not fit the 8-byte size field, with a proof of the matching length
    assert verify_merkle_proof(root, leaves[1], 1, 2**70, [bytes(32)] * 70) is False
    assert verify_merkle_proof(root, leaves[1], 1, 2**64, [bytes(32)] * 64) is False
    assert verify_merkle_proof(root, leaves[1], 1, MAX_LEAVES + 1, [bytes(32)] * 33) is False
    # size 1: the only valid proof is the empty one
    single = merkle_root([b"only"])
    assert verify_merkle_proof(single, b"only", 0, 1, [])
    assert not verify_merkle_proof(single, b"only", 0, 1, [bytes(32)])
    # nothing can be proven in the empty tree
    assert not verify_merkle_proof(EMPTY_ROOT, b"", 0, 0, [])
    assert not verify_merkle_proof(EMPTY_ROOT, b"", 0, 1, [])


def test_true_is_not_accepted_as_size_one():
    single = merkle_root([b"only"])
    assert verify_merkle_proof(single, b"only", 0, 1, [])
    assert not verify_merkle_proof(single, b"only", 0, True, [])  # type: ignore[arg-type]
    assert not verify_merkle_proof(single, b"only", False, 1, [])  # type: ignore[arg-type]


def test_building_rejects_bad_arguments():
    leaves = _leaves(3)
    for bad_index in (-1, 3, 100, True, 1.0, "1", None):
        with pytest.raises(CryptoError):
            merkle_proof(leaves, bad_index)  # type: ignore[arg-type]
    with pytest.raises(CryptoError):
        merkle_proof([], 0)
    for bad_leaves in (["text"], [b"ok", None], [1, 2], b"abc", bytearray(b"abc"), "abc", b"", ""):
        with pytest.raises(CryptoError):
            merkle_root(bad_leaves)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            merkle_proof(bad_leaves, 0)  # type: ignore[arg-type]
    with pytest.raises(CryptoError):
        leaf_hash("text")  # type: ignore[arg-type]
    for left, right in ((b"short", bytes(32)), (bytes(32), bytes(33)), (bytes(32), None), ("a" * 32, bytes(32))):
        with pytest.raises(CryptoError):
            node_hash(left, right)  # type: ignore[arg-type]


# -- seal_root: the public way to finish a tree kept by the caller -----------


def test_seal_root_matches_merkle_root_for_a_caller_built_tree() -> None:
    leaves = [bytes([i]) * 3 for i in range(5)]
    hashes = [merkle.leaf_hash(leaf) for leaf in leaves]
    # RFC 6962 shape for five leaves: ((0,1),(2,3)),4
    left = merkle.node_hash(merkle.node_hash(hashes[0], hashes[1]), merkle.node_hash(hashes[2], hashes[3]))
    top = merkle.node_hash(left, hashes[4])
    assert merkle.seal_root(5, top) == merkle.merkle_root(leaves)
    assert merkle.seal_root(1, hashes[0]) == merkle.merkle_root(leaves[:1])


@pytest.mark.parametrize("size", [0, -1, True, 1.0, "1", 2**63])
def test_seal_root_refuses_bad_sizes(size: object) -> None:
    with pytest.raises(CryptoError):
        merkle.seal_root(size, b"\x00" * 32)  # type: ignore[arg-type]


@pytest.mark.parametrize("top", [b"", b"\x00" * 31, b"\x00" * 33, "00" * 32, None])
def test_seal_root_refuses_bad_hashes(top: object) -> None:
    with pytest.raises(CryptoError):
        merkle.seal_root(1, top)  # type: ignore[arg-type]
