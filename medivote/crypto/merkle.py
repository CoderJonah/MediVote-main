"""Merkle trees over an ordered list of byte strings, in the style of RFC 6962.

The tree shape is the one from RFC 6962 section 2.1: a list of ``n > 1``
leaves is split at ``k``, the largest power of two strictly less than ``n``;
the left subtree covers the first ``k`` leaves and the right subtree the
rest.  There is no "duplicate the last node" rule, so the classic Bitcoin
ambiguity (two different lists with the same root) does not exist.

Three things differ from the RFC, all of them on purpose:

* Hashes are ``codec.tagged_hash`` with a separate tag for leaves, interior
  nodes and roots (the RFC uses the prefixes 0x00 and 0x01).  A leaf can
  therefore never be reinterpreted as an interior node, whatever its content:
  that is the second-preimage defence.
* The root commits to the number of leaves:
  ``root = H_root(n as 8 bytes || top)`` where ``top`` is the RFC 6962 tree
  hash.  In plain RFC 6962 the size travels next to the root (in the signed
  tree head) and one audit path can be valid for several sizes (leaf 0 has
  the same path shape in trees of 5, 6, 7 and 8 leaves).  Sealing the size
  into the root makes a proof valid for exactly one ``(index, size)``.
* The empty list has its own tagged root.

What a proof proves: if ``verify_merkle_proof(root, leaf, index, size, proof)``
is true then, unless SHA-256 is broken, ``leaf`` is the element at position
``index`` of the one list of ``size`` elements whose root is ``root``.  (If a
list holds equal elements a proof for one of them can also be valid for the
position of another: the statement it proves is still true.)
"""

from __future__ import annotations

from typing import Sequence

from ..codec import tagged_hash
from ..errors import CryptoError

HASH_BYTES = 32
MAX_LEAVES = 2**32

_TAG_LEAF = "medivote/merkle/leaf"
_TAG_NODE = "medivote/merkle/node"
_TAG_ROOT = "medivote/merkle/root"
_TAG_EMPTY = "medivote/merkle/empty"


def leaf_hash(data: bytes) -> bytes:
    """Hash of one leaf.  ``data`` is the leaf's content, not a hash of it."""
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoError("a Merkle leaf must be bytes")
    return tagged_hash(_TAG_LEAF, bytes(data))


def node_hash(left: bytes, right: bytes) -> bytes:
    """Hash of an interior node from the hashes of its two children."""
    for child in (left, right):
        if not isinstance(child, (bytes, bytearray)) or len(child) != HASH_BYTES:
            raise CryptoError("a Merkle node has two 32-byte children")
    return tagged_hash(_TAG_NODE, bytes(left), bytes(right))


def _seal(size: int, top: bytes) -> bytes:
    """The root: the tree hash bound to the number of leaves."""
    return tagged_hash(_TAG_ROOT, size.to_bytes(8, "big"), top)


def seal_root(size: int, top: bytes) -> bytes:
    """Root of a tree of ``size`` leaves whose top node hash is ``top``.

    For callers that keep their own tree of ``leaf_hash`` / ``node_hash``
    values (the chain state does, to update it incrementally) and need exactly
    the root :func:`merkle_root` would give.  ``size`` must be at least one:
    the empty tree's root is :data:`EMPTY_ROOT`.
    """
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size < 2**63:
        raise CryptoError("a Merkle tree size is an integer of at least one")
    if not isinstance(top, (bytes, bytearray)) or len(top) != HASH_BYTES:
        raise CryptoError("a Merkle tree hash is 32 bytes")
    return _seal(size, bytes(top))


EMPTY_ROOT: bytes = _seal(0, tagged_hash(_TAG_EMPTY))


def _split(size: int) -> int:
    """Largest power of two strictly less than ``size`` (``size >= 2``)."""
    return 1 << ((size - 1).bit_length() - 1)


def _subtree(hashes: Sequence[bytes], lo: int, hi: int) -> bytes:
    """RFC 6962 tree hash of the leaf hashes ``hashes[lo:hi]`` (non-empty)."""
    if hi - lo == 1:
        return hashes[lo]
    mid = lo + _split(hi - lo)
    return node_hash(_subtree(hashes, lo, mid), _subtree(hashes, mid, hi))


def _leaf_hashes(leaves: Sequence[bytes]) -> list[bytes]:
    if isinstance(leaves, (bytes, bytearray, str)):
        raise CryptoError("Merkle leaves must be a sequence of byte strings")
    hashes = [leaf_hash(leaf) for leaf in leaves]
    if len(hashes) > MAX_LEAVES:
        raise CryptoError("too many Merkle leaves")
    return hashes


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Root of the tree over ``leaves`` in the given order."""
    hashes = _leaf_hashes(leaves)
    if not hashes:
        return EMPTY_ROOT
    return _seal(len(hashes), _subtree(hashes, 0, len(hashes)))


def merkle_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Audit path for ``leaves[index]``: sibling hashes from the leaf up to the top."""
    hashes = _leaf_hashes(leaves)
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(hashes):
        raise CryptoError("Merkle leaf index out of range")
    path: list[bytes] = []
    lo, hi = 0, len(hashes)
    while hi - lo > 1:  # walk down from the top, collecting the subtree we do not enter
        mid = lo + _split(hi - lo)
        if index < mid:
            path.append(_subtree(hashes, mid, hi))
            hi = mid
        else:
            path.append(_subtree(hashes, lo, mid))
            lo = mid
    path.reverse()
    return path


def verify_merkle_proof(
    root: bytes, leaf: bytes, index: int, size: int, proof: Sequence[bytes]
) -> bool:
    """True iff ``proof`` shows ``leaf`` at position ``index`` of a ``size``-leaf tree with ``root``.

    Returns ``False`` for anything else, including malformed arguments.
    """
    if not isinstance(root, (bytes, bytearray)) or len(root) != HASH_BYTES:
        return False
    if not isinstance(leaf, (bytes, bytearray)):
        return False
    for number in (index, size):
        if isinstance(number, bool) or not isinstance(number, int):
            return False
    if not 0 <= index < size or size > MAX_LEAVES:
        return False
    if not isinstance(proof, (list, tuple)):
        return False
    # Which side we are on at every level, from the top down.  The shape is
    # fixed by (index, size) alone, so the proof cannot choose its own path.
    we_are_left: list[bool] = []
    position, width = index, size
    while width > 1:
        k = _split(width)
        if position < k:
            we_are_left.append(True)
            width = k
        else:
            we_are_left.append(False)
            position -= k
            width -= k
    if len(proof) != len(we_are_left):
        return False
    for sibling in proof:
        if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != HASH_BYTES:
            return False
    current = leaf_hash(leaf)
    for is_left, sibling in zip(reversed(we_are_left), proof):
        current = node_hash(current, sibling) if is_left else node_hash(sibling, current)
    return _seal(size, current) == bytes(root)
