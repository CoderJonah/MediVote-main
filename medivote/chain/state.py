"""The replicated state: a deterministic key-value store with a Merkle root.

Everything the chain remembers lives here as ``key -> value`` pairs.  Every
honest node that has executed the same blocks holds the same pairs, and
``root()`` commits to all of them, which is what a block header's
``state_root`` carries.

* **Keys** are printable ASCII strings of 1 to ``MAX_KEY_CHARS`` characters
  (``"election/<hex>/ballot/000042"``).
* **Values** are anything ``codec.canonical_bytes`` accepts, up to
  ``MAX_VALUE_BYTES`` encoded.  The canonical bytes are what is stored, and
  every read decodes a fresh copy, so nothing a caller does to a value it
  read or wrote can change the state.  (``None`` is a legal value: use
  ``has`` to tell a stored ``None`` from an absent key.)
* **The root** is ``crypto.merkle.merkle_root`` of the list of leaves
  ``canonical_bytes([key, value])`` in key order.  It depends only on the
  pairs, never on the order in which they were written, on whether the state
  was replayed or loaded from a snapshot, or on forks taken along the way.
* **Forks** are copy-on-write children.  A fork records its own writes and
  reads everything else through its parent *as the parent is now*, so a
  parent must not be changed while a fork of it is in use.  A transaction is
  executed on a fork and the fork is either committed into its parent or
  dropped, which is how a failing transaction leaves no trace.
* **Snapshots** are one canonical byte string per state (pairs in key order).
  ``from_snapshot`` accepts nothing else and recomputes the root; whoever
  loads a snapshot must compare that root with one they trust (a block
  header), because the snapshot itself proves nothing.

Speed: the Merkle tree is kept level by level.  Changing the value of an
existing key recomputes one path (``O(log n)`` hashes).  Adding or removing a
key shifts every later leaf, so everything from that position to the end is
recomputed (at most ``n`` hashes; about 0.2 s for 100,000 keys, leaf hashes
are never recomputed).  A fork computes its root from its base's tree without
touching it, and committing the fork hands the finished tree to the base.

Errors: a bad key or a value without a canonical encoding raises
``ValidationError`` (so a transaction handler that trips over one is simply
an invalid transaction); a malformed snapshot raises ``StorageError``;
committing something that is not a fork raises ``ChainError``.

Not thread safe: one state and its forks belong to one thread.
"""

from __future__ import annotations

import json
from bisect import bisect_left
from dataclasses import dataclass
from typing import Any, Iterator, Mapping, Optional, Protocol

from ..codec import canonical_bytes, canonical_loads, from_hex, to_hex
from ..crypto import merkle
from ..errors import ChainError, EncodingError, StorageError, ValidationError

MAX_KEY_CHARS = 256
MAX_VALUE_BYTES = 1024 * 1024
MAX_SNAPSHOT_BYTES = 1024 * 1024 * 1024
SNAPSHOT_MAGIC = b"MVSTATE1"

_KEY_LENGTH_BYTES = 2
_VALUE_LENGTH_BYTES = 4
_COUNT_BYTES = 8
_MAX_PROOF_PATH = 64
_PROOF_KEYS = frozenset({"index", "key", "path", "size", "value"})


def is_state_key(key: object) -> bool:
    """True iff ``key`` is a valid state key: 1 to 256 printable ASCII characters."""
    return (
        isinstance(key, str)
        and 1 <= len(key) <= MAX_KEY_CHARS
        and key.isascii()
        and key.isprintable()
    )


def _require_key(key: object) -> str:
    if not is_state_key(key):
        raise ValidationError("a state key is 1 to 256 printable ASCII characters")
    assert isinstance(key, str)
    return key


def _encode_value(value: Any) -> bytes:
    try:
        data = canonical_bytes(value)
    except EncodingError as exc:
        raise ValidationError(f"state value has no canonical encoding: {exc}") from exc
    except RecursionError as exc:
        raise ValidationError("state value is nested too deeply") from exc
    if len(data) > MAX_VALUE_BYTES:
        raise ValidationError(f"state value is larger than {MAX_VALUE_BYTES} bytes")
    return data


def leaf_bytes(key: str, value: bytes) -> bytes:
    """The Merkle leaf of one pair: ``canonical_bytes([key, value])``.

    ``value`` is the canonical encoding of the value.  A canonical list is its
    canonical elements between brackets, so no re-encoding is needed.
    """
    return b"[" + canonical_bytes(key) + b"," + value + b"]"


def _leaf_hash(key: str, value: bytes) -> bytes:
    return merkle.leaf_hash(leaf_bytes(key, value))


def _seal(size: int, top: bytes) -> bytes:
    # The root must be exactly the one ``merkle_root`` computes.
    return merkle.seal_root(size, top)


# -- the Merkle tree, level by level -----------------------------------------


class _Tree:
    """The tree over a sorted list of leaves.  Never changed after it is built.

    ``levels[0]`` holds the leaf hashes in key order.  ``levels[i + 1][j]`` is
    the node over ``levels[i][2j]`` and ``levels[i][2j + 1]``, or
    ``levels[i][2j]`` itself when it has no right neighbour.  Carrying an
    unpaired node up unchanged gives exactly the RFC 6962 tree that
    ``crypto.merkle`` defines by splitting at the largest power of two.
    """

    __slots__ = ("keys", "levels", "root")

    def __init__(self, keys: list[str], levels: list[list[bytes]], root: bytes) -> None:
        self.keys = keys
        self.levels = levels
        self.root = root

    def index(self, key: str) -> Optional[int]:
        at = bisect_left(self.keys, key)
        return at if at < len(self.keys) and self.keys[at] == key else None

    def path(self, index: int) -> list[bytes]:
        """Audit path of leaf ``index``: sibling hashes from the leaf up to the top."""
        out: list[bytes] = []
        for level in self.levels[:-1]:
            sibling = index ^ 1
            if sibling < len(level):
                out.append(level[sibling])
            index >>= 1
        return out

    def apply(self, changes: Mapping[str, Optional[bytes]]) -> "_Tree":
        """A new tree with the given leaf hashes set, and the keys mapped to ``None`` removed.

        Reuses every node of this tree that is still correct: the ones that
        lie entirely before the first position where a key was added or
        removed, except those above a leaf whose hash changed.
        """
        old_keys, old_leaves = self.keys, self.levels[0]
        count = len(old_keys)
        keys: list[str] = []
        leaves: list[bytes] = []
        changed: set[int] = set()  # positions before ``shift`` whose leaf hash changed
        shift: Optional[int] = None  # first position from which leaves moved
        done = 0  # how many old leaves have been copied or dropped
        for key in sorted(changes):
            leaf = changes[key]
            at = bisect_left(old_keys, key, done)
            present = at < count and old_keys[at] == key
            if (leaf is None and not present) or (present and leaf == old_leaves[at]):
                continue  # nothing to do for this key
            keys.extend(old_keys[done:at])
            leaves.extend(old_leaves[done:at])
            if leaf is None:
                if shift is None:
                    shift = len(keys)
            else:
                if shift is None:
                    if present:
                        changed.add(len(keys))
                    else:
                        shift = len(keys)
                keys.append(key)
                leaves.append(leaf)
            done = at + 1 if present else at
        if shift is None and not changed:
            return self
        keys.extend(old_keys[done:])
        leaves.extend(old_leaves[done:])

        size = len(leaves)
        if size == 0:
            return _EMPTY
        if size > merkle.MAX_LEAVES:
            raise ValidationError("the state holds too many keys")
        node = merkle.node_hash
        start = size if shift is None else shift  # nodes from here on are recomputed
        levels = [leaves]
        child = leaves
        depth = 0
        while len(child) > 1:
            depth += 1
            start >>= 1
            parent = self.levels[depth][:start] if depth < len(self.levels) else []
            if len(parent) != start:  # cannot happen: the unchanged prefix is in the old tree
                raise AssertionError("Merkle level cache is inconsistent")
            changed = {position >> 1 for position in changed}
            for position in changed:
                if position < start:
                    parent[position] = node(child[2 * position], child[2 * position + 1])
            last = len(child) - 1
            for position in range(start, (len(child) + 1) // 2):
                left = 2 * position
                parent.append(node(child[left], child[left + 1]) if left < last else child[left])
            levels.append(parent)
            child = parent
        return _Tree(keys, levels, _seal(size, child[0]))


_EMPTY = _Tree([], [[]], merkle.EMPTY_ROOT)


# -- proofs --------------------------------------------------------------------


@dataclass(frozen=True)
class StateProof:
    """Proof that ``key`` has a given value in the state with a given root.

    ``value`` is the canonical encoding of the value.  The proof is a
    ``crypto.merkle`` audit path for the leaf ``canonical_bytes([key, value])``
    at position ``index`` of ``size`` leaves.  It proves membership only: it
    cannot show that a key is absent.
    """

    key: str
    value: bytes
    index: int
    size: int
    path: tuple[bytes, ...]

    def decoded_value(self) -> Any:
        """The value the proof is about.  Raises ``EncodingError`` if it is not canonical."""
        return canonical_loads(self.value, max_bytes=MAX_VALUE_BYTES)

    def verify(self, root: bytes) -> bool:
        """True iff this proves ``key -> value`` under ``root``.  Never raises."""
        if not is_state_key(self.key) or not isinstance(self.value, bytes):
            return False
        if not isinstance(self.path, tuple) or len(self.path) > _MAX_PROOF_PATH:
            return False
        try:
            canonical_loads(self.value, max_bytes=MAX_VALUE_BYTES)
        except EncodingError:
            return False
        return merkle.verify_merkle_proof(
            root, leaf_bytes(self.key, self.value), self.index, self.size, list(self.path)
        )

    def to_obj(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "key": self.key,
            "path": [to_hex(item) for item in self.path],
            "size": self.size,
            "value": to_hex(self.value),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "StateProof":
        if not isinstance(obj, dict) or set(obj) != _PROOF_KEYS:
            raise ValidationError("malformed state proof")
        if not is_state_key(obj["key"]):
            raise ValidationError("malformed state proof key")
        for name in ("index", "size"):
            number = obj[name]
            if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= merkle.MAX_LEAVES:
                raise ValidationError(f"malformed state proof {name}")
        if not isinstance(obj["path"], list) or len(obj["path"]) > _MAX_PROOF_PATH:
            raise ValidationError("malformed state proof path")
        value_hex = obj["value"]
        if not isinstance(value_hex, str) or len(value_hex) > 2 * MAX_VALUE_BYTES:
            raise ValidationError("malformed state proof value")
        try:
            value = from_hex(value_hex)
            path = tuple(from_hex(item, merkle.HASH_BYTES) for item in obj["path"])
            canonical_loads(value, max_bytes=MAX_VALUE_BYTES)
        except EncodingError as exc:
            raise ValidationError(f"malformed state proof: {exc}") from exc
        return cls(key=obj["key"], value=value, index=obj["index"], size=obj["size"], path=path)


# -- the state -------------------------------------------------------------------


class StateView(Protocol):
    """What code that only reads the state may rely on."""

    def get(self, key: str) -> Any | None:
        """A fresh copy of the value under ``key``, or ``None`` if there is none."""
        ...

    def has(self, key: str) -> bool:
        ...

    def iter_prefix(self, prefix: str) -> Iterator[tuple[str, Any]]:
        """``(key, value)`` for every key that starts with ``prefix``, in key order."""
        ...


class State:
    """A key-value state with a Merkle root, forks and snapshots.  See the module docstring."""

    __slots__ = ("_parent", "_data", "_overlay", "_version", "_tree", "_stale", "_cache")

    def __init__(self) -> None:
        self._parent: Optional[State] = None
        self._data: dict[str, bytes] = {}  # a base state: every pair
        self._overlay: dict[str, Optional[bytes]] = {}  # a fork: its own writes; None = deleted
        self._version = 0  # goes up with every change
        self._tree: _Tree = _EMPTY  # a base state: the tree as of the last time it was needed
        self._stale: set[str] = set()  # a base state: keys changed since ``_tree`` was built
        # a fork: the tree computed for these versions of the fork and its ancestors
        self._cache: Optional[tuple[tuple[int, ...], _Tree]] = None

    # -- reading ---------------------------------------------------------------

    @property
    def is_fork(self) -> bool:
        return self._parent is not None

    @property
    def version(self) -> int:
        """A counter that goes up whenever this state object changes.

        It lets the holder of a cached result notice that the state it was
        computed from has moved on.  Changes to a parent do not show here.
        """
        return self._version

    def _lookup(self, key: str) -> Optional[bytes]:
        node = self
        while node._parent is not None:
            if key in node._overlay:
                return node._overlay[key]
            node = node._parent
        return node._data.get(key)

    def get(self, key: str) -> Any | None:
        """A fresh copy of the value under ``key``, or ``None`` if there is none."""
        data = self._lookup(_require_key(key))
        return None if data is None else json.loads(data)

    def get_bytes(self, key: str) -> Optional[bytes]:
        """The canonical encoding of the value under ``key``, or ``None`` if there is none."""
        return self._lookup(_require_key(key))

    def has(self, key: str) -> bool:
        return self._lookup(_require_key(key)) is not None

    def __contains__(self, key: object) -> bool:
        return is_state_key(key) and isinstance(key, str) and self._lookup(key) is not None

    def __len__(self) -> int:
        """The number of keys."""
        parent = self._parent
        if parent is None:
            return len(self._data)
        count = len(parent)
        for key, value in self._overlay.items():
            count += (value is not None) - (parent._lookup(key) is not None)
        return count

    def _pairs(self, prefix: str) -> list[tuple[str, bytes]]:
        """Every ``(key, canonical value)`` whose key starts with ``prefix``, in key order."""
        parent = self._parent
        if parent is None:
            keys = self._tree.keys
            low = bisect_left(keys, prefix)
            high = bisect_left(keys, prefix + "\x7f", low)  # 0x7f sorts after every key character
            names = keys[low:high]
            if self._stale:
                recent = {key for key in self._stale if key.startswith(prefix)}
                if recent:
                    names = sorted(recent.union(names))
            data = self._data
            return [(key, data[key]) for key in names if key in data]
        pairs = parent._pairs(prefix)
        mine = {key: value for key, value in self._overlay.items() if key.startswith(prefix)}
        if not mine:
            return pairs
        merged: dict[str, bytes] = dict(pairs)
        for key, value in mine.items():
            if value is None:
                merged.pop(key, None)
            else:
                merged[key] = value
        return sorted(merged.items())

    def iter_prefix(self, prefix: str) -> Iterator[tuple[str, Any]]:
        """``(key, fresh copy of value)`` for every key that starts with ``prefix``, in key order.

        The pairs are collected when this is called, so the state may be
        changed while the result is being consumed.
        """
        if prefix != "" and not is_state_key(prefix):
            raise ValidationError("a key prefix is at most 256 printable ASCII characters")
        pairs = self._pairs(prefix)
        return ((key, json.loads(data)) for key, data in pairs)

    # -- writing ---------------------------------------------------------------

    def set(self, key: str, value: Any) -> None:
        """Store a copy of ``value`` under ``key``."""
        _require_key(key)
        data = _encode_value(value)
        if self._parent is None:
            if self._data.get(key) == data:
                return
            self._data[key] = data
            self._stale.add(key)
        else:
            self._overlay[key] = data
            self._cache = None
        self._version += 1

    def delete(self, key: str) -> None:
        """Remove ``key``.  Removing a key that is not there does nothing."""
        _require_key(key)
        if self._lookup(key) is None:
            return
        if self._parent is None:
            del self._data[key]
            self._stale.add(key)
        else:
            self._overlay[key] = None
            self._cache = None
        self._version += 1

    # -- forks -------------------------------------------------------------------

    def fork(self) -> "State":
        """A child that sees this state and keeps its own changes to itself."""
        child = State()
        child._parent = self
        return child

    def commit_into_parent(self) -> None:
        """Apply this fork's changes to its parent and leave the fork with none of its own."""
        parent = self._parent
        if parent is None:
            raise ChainError("only a fork can be committed into a parent")
        if not self._overlay:
            return
        if parent._parent is None:
            ready: Optional[_Tree] = None
            if self._cache is not None and self._cache[0] == (parent._version, self._version) and not parent._stale:
                ready = self._cache[1]  # the tree of exactly the state the parent is about to have
            for key, value in self._overlay.items():
                if value is None:
                    parent._data.pop(key, None)
                else:
                    parent._data[key] = value
            if ready is not None:
                parent._tree = ready
            else:
                parent._stale.update(self._overlay)
        else:
            parent._overlay.update(self._overlay)
            parent._cache = None
        parent._version += 1
        self._overlay = {}
        self._cache = None
        self._version += 1

    # -- the commitment ------------------------------------------------------------

    def _settled(self) -> _Tree:
        """The Merkle tree of this state as it is now."""
        if self._parent is None:
            if self._stale:
                data = self._data
                self._tree = self._tree.apply(
                    {key: _leaf_hash(key, data[key]) if key in data else None for key in sorted(self._stale)}
                )
                self._stale = set()
            return self._tree
        chain: list[State] = []
        node = self
        while node._parent is not None:
            chain.append(node)
            node = node._parent
        chain.reverse()  # oldest fork first, so that later writes win
        stamp = (node._version, *(fork._version for fork in chain))
        if self._cache is not None and self._cache[0] == stamp:
            return self._cache[1]
        merged: dict[str, Optional[bytes]] = {}
        for fork in chain:
            merged.update(fork._overlay)
        tree = node._settled().apply(
            {key: None if value is None else _leaf_hash(key, value) for key, value in merged.items()}
        )
        self._cache = (stamp, tree)
        return tree

    def root(self) -> bytes:
        """The Merkle root over ``canonical_bytes([key, value])`` for every pair, in key order."""
        return self._settled().root

    def proof(self, key: str) -> Optional[StateProof]:
        """A proof that ``key`` has its current value under ``root()``; ``None`` if the key is absent."""
        data = self._lookup(_require_key(key))
        if data is None:
            return None
        tree = self._settled()
        index = tree.index(key)
        if index is None:  # cannot happen: the tree was built from the same pairs
            raise AssertionError("Merkle tree does not match the state")
        return StateProof(key=key, value=data, index=index, size=len(tree.keys), path=tuple(tree.path(index)))

    # -- snapshots -------------------------------------------------------------------

    def to_snapshot(self) -> bytes:
        """The one canonical byte string for this set of pairs.

        ``MVSTATE1``, the number of pairs (8 bytes, big endian), then for each
        pair in key order: key length (2 bytes), key, value length (4 bytes),
        canonical value.
        """
        pairs = self._pairs("")
        parts = [SNAPSHOT_MAGIC, len(pairs).to_bytes(_COUNT_BYTES, "big")]
        for key, data in pairs:
            raw = key.encode("ascii")
            parts.append(len(raw).to_bytes(_KEY_LENGTH_BYTES, "big"))
            parts.append(raw)
            parts.append(len(data).to_bytes(_VALUE_LENGTH_BYTES, "big"))
            parts.append(data)
        return b"".join(parts)

    @classmethod
    def from_snapshot(cls, data: bytes) -> "State":
        """Load a snapshot, accepting only the exact bytes ``to_snapshot`` writes.

        The root is recomputed from the pairs.  The caller must compare
        ``root()`` with a root it trusts before relying on the result.
        """
        if not isinstance(data, (bytes, bytearray)):
            raise StorageError("a state snapshot must be bytes")
        if len(data) > MAX_SNAPSHOT_BYTES:
            raise StorageError("state snapshot is too large")
        view = bytes(data)
        offset = len(SNAPSHOT_MAGIC)
        if view[:offset] != SNAPSHOT_MAGIC:
            raise StorageError("not a state snapshot")
        if len(view) < offset + _COUNT_BYTES:
            raise StorageError("state snapshot is truncated")
        count = int.from_bytes(view[offset : offset + _COUNT_BYTES], "big")
        offset += _COUNT_BYTES
        # every pair takes at least 2 + 1 + 4 + 1 bytes, which bounds the count before any allocation
        if count > (len(view) - offset) // (_KEY_LENGTH_BYTES + _VALUE_LENGTH_BYTES + 2):
            raise StorageError("state snapshot is truncated")
        pairs: dict[str, bytes] = {}
        leaves: dict[str, Optional[bytes]] = {}
        previous = ""
        for _ in range(count):
            key_end = offset + _KEY_LENGTH_BYTES
            if key_end > len(view):
                raise StorageError("state snapshot is truncated")
            key_start, key_end = key_end, key_end + int.from_bytes(view[offset:key_end], "big")
            value_start = key_end + _VALUE_LENGTH_BYTES
            if value_start > len(view):
                raise StorageError("state snapshot is truncated")
            try:
                key = view[key_start:key_end].decode("ascii")
            except UnicodeDecodeError as exc:
                raise StorageError("state snapshot holds a key that is not ASCII") from exc
            if not is_state_key(key):
                raise StorageError("state snapshot holds an invalid key")
            if key <= previous:
                raise StorageError("state snapshot keys are not in strictly increasing order")
            length = int.from_bytes(view[key_end:value_start], "big")
            offset = value_start + length
            if length > MAX_VALUE_BYTES or offset > len(view):
                raise StorageError("state snapshot holds a value that is too long or truncated")
            value = view[value_start:offset]
            try:
                canonical_loads(value, max_bytes=MAX_VALUE_BYTES)
            except EncodingError as exc:
                raise StorageError(f"state snapshot holds a value that is not canonical: {exc}") from exc
            pairs[key] = value
            leaves[key] = _leaf_hash(key, value)
            previous = key
        if offset != len(view):
            raise StorageError("state snapshot has trailing bytes")
        state = cls()
        state._data = pairs
        state._tree = _EMPTY.apply(leaves)
        return state


class ReadOnlyState:
    """A view of a state that can be read but not written through."""

    __slots__ = ("_state",)

    def __init__(self, state: State) -> None:
        self._state = state

    def get(self, key: str) -> Any | None:
        return self._state.get(key)

    def get_bytes(self, key: str) -> Optional[bytes]:
        return self._state.get_bytes(key)

    def has(self, key: str) -> bool:
        return self._state.has(key)

    def __contains__(self, key: object) -> bool:
        return key in self._state

    def __len__(self) -> int:
        return len(self._state)

    def iter_prefix(self, prefix: str) -> Iterator[tuple[str, Any]]:
        return self._state.iter_prefix(prefix)

    def root(self) -> bytes:
        return self._state.root()

    def proof(self, key: str) -> Optional[StateProof]:
        return self._state.proof(key)

    def to_snapshot(self) -> bytes:
        return self._state.to_snapshot()
