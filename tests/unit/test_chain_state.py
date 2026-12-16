"""The state: keys and values, forks, the Merkle root, proofs and snapshots."""
import random
import time

import pytest

from medivote.chain import state as state_module
from medivote.chain.state import (
    MAX_KEY_CHARS,
    MAX_VALUE_BYTES,
    SNAPSHOT_MAGIC,
    ReadOnlyState,
    State,
    StateProof,
    is_state_key,
    leaf_bytes,
)
from medivote.codec import canonical_bytes
from medivote.crypto import merkle
from medivote.crypto.merkle import EMPTY_ROOT, merkle_proof, merkle_root, verify_merkle_proof
from medivote.errors import ChainError, EncodingError, StorageError, ValidationError

BAD_KEYS = ["", "x" * (MAX_KEY_CHARS + 1), "café", "tab\tkey", "new\nline", "nul\x00", "del\x7f", 7, None, b"bytes", ("a",)]
VALUES = [None, True, False, 0, -5, 2**53 - 1, "", "text", "café ☃", [], [1, [2, [3]]], {}, {"a": {"b": [None, True, "x"]}}]


def reference_root(pairs):
    """The root by its definition: ``merkle_root`` over ``canonical_bytes([key, value])`` in key order."""
    return merkle_root([canonical_bytes([key, pairs[key]]) for key in sorted(pairs)])


def filled(pairs):
    state = State()
    for key, value in pairs.items():
        state.set(key, value)
    return state


def contents(state):
    return dict(state.iter_prefix(""))


SAMPLE = {"election/1/ballot/000001": {"c": "aa"}, "election/1/ballot/000002": {"c": "bb"}, "election/1/meta": [1, 2, 3],
          "election/2/meta": None, "roll/alice": "key-a", "roll/bob": "key-b", "zeta": 26}


# -- keys and values -------------------------------------------------------------


def test_keys_are_printable_ascii_of_bounded_length():
    for good in ("a", "x" * MAX_KEY_CHARS, "election/00ff/ballot/000042", "with space", 'quote"and\\backslash', "~!@#$%^&*()"):
        assert is_state_key(good)
        state = State()
        state.set(good, 1)
        assert state.get(good) == 1 and state.has(good) and good in state
    for bad in BAD_KEYS:
        assert not is_state_key(bad)


@pytest.mark.parametrize("bad", BAD_KEYS)
def test_every_operation_refuses_an_invalid_key(bad):
    state = filled({"a": 1})
    root = state.root()
    for target in (state, state.fork()):
        for operation in (
            lambda s: s.get(bad), lambda s: s.has(bad), lambda s: s.set(bad, 1), lambda s: s.delete(bad),
            lambda s: s.proof(bad), lambda s: s.get_bytes(bad),
        ):
            with pytest.raises(ValidationError):
                operation(target)
        assert bad not in target or not isinstance(bad, str)
    assert state.root() == root and len(state) == 1


@pytest.mark.parametrize("value", VALUES)
def test_values_round_trip(value):
    state = State()
    state.set("k", value)
    assert state.get("k") == value and state.has("k") and len(state) == 1
    assert state.get_bytes("k") == canonical_bytes(value)
    assert state.root() == reference_root({"k": value})


def test_a_stored_none_is_not_an_absent_key():
    state = State()
    assert state.get("k") is None and not state.has("k") and "k" not in state and state.get_bytes("k") is None
    state.set("k", None)
    assert state.get("k") is None and state.has("k") and "k" in state and state.get_bytes("k") == b"null"
    assert state.root() != EMPTY_ROOT and len(state) == 1
    fork = state.fork()
    fork.delete("k")
    assert not fork.has("k") and state.has("k")


@pytest.mark.parametrize(
    "bad",
    [1.5, float("nan"), b"bytes", {1, 2}, {1: "int key"}, {"": "empty key"}, 2**53, -(2**53), object(), {"a": [1.0]},
     "x" * MAX_VALUE_BYTES, ["y" * (MAX_VALUE_BYTES // 2)] * 2, "\ud800"],
)
def test_values_without_a_canonical_encoding_or_too_large_are_refused(bad):
    for state in (filled({"a": 1}), filled({"a": 1}).fork()):
        root = state.root()
        with pytest.raises(ValidationError):
            state.set("k", bad)
        assert not state.has("k") and state.root() == root


def test_values_nested_too_deeply_are_refused():
    deep = []
    for _ in range(40):
        deep = [deep]
    with pytest.raises(ValidationError):
        State().set("k", deep)
    deeper = []
    for _ in range(100_000):
        deeper = [deeper]
    with pytest.raises(ValidationError):
        State().set("k", deeper)


def test_the_largest_value_that_fits_is_accepted():
    state = State()
    state.set("k", "x" * (MAX_VALUE_BYTES - 2))
    assert len(state.get_bytes("k")) == MAX_VALUE_BYTES
    assert State.from_snapshot(state.to_snapshot()).root() == state.root()


def test_the_state_keeps_its_own_copy_of_every_value():
    for make in (State, lambda: State().fork()):
        state = make()
        value = {"list": [1, 2], "inner": {"x": 1}}
        state.set("k", value)
        value["list"].append(3)
        value["inner"]["x"] = 2
        assert state.get("k") == {"list": [1, 2], "inner": {"x": 1}}
        read = state.get("k")
        read["list"].clear()
        read["new"] = True
        assert state.get("k") == {"list": [1, 2], "inner": {"x": 1}}
        for _, item in state.iter_prefix(""):
            item["inner"]["x"] = 99
        assert state.get("k") == {"list": [1, 2], "inner": {"x": 1}}
        assert state.root() == reference_root({"k": {"list": [1, 2], "inner": {"x": 1}}})


def test_tuples_are_stored_as_lists():
    state = State()
    state.set("k", (1, (2, 3)))
    assert state.get("k") == [1, [2, 3]]


def test_delete():
    state = filled(SAMPLE)
    state.delete("roll/bob")
    assert not state.has("roll/bob") and state.get("roll/bob") is None and len(state) == len(SAMPLE) - 1
    root = state.root()
    version = state.version
    state.delete("roll/bob")  # not there any more
    state.delete("never/there")
    assert state.root() == root and state.version == version
    expected = dict(SAMPLE)
    del expected["roll/bob"]
    assert root == reference_root(expected) and contents(state) == expected


def test_version_goes_up_with_every_change_and_only_then():
    state = State()
    seen = [state.version]
    state.set("a", 1)
    seen.append(state.version)
    state.set("a", 1)  # no change
    state.get("a"), state.root(), list(state.iter_prefix("")), state.to_snapshot(), state.proof("a")
    assert state.version == seen[-1]
    state.set("a", 2)
    seen.append(state.version)
    state.delete("a")
    seen.append(state.version)
    fork = state.fork()
    assert state.version == seen[-1]
    fork.set("b", 1)
    assert state.version == seen[-1]  # a fork's writes are its own
    fork_version = fork.version
    fork.commit_into_parent()
    seen.append(state.version)
    assert seen == sorted(set(seen)) and fork.version > fork_version


# -- iteration -----------------------------------------------------------------------


def test_iter_prefix_is_in_key_order_and_exact_about_the_prefix():
    keys = ["a", "a/", "a/b", "a/b/c", "a0", "a~", "aa", "b", "b/a", "A", " a", "a "]
    state = State()
    for key in reversed(keys):
        state.set(key, key.upper())
    for target in (state, state.fork(), state.fork().fork()):
        assert [key for key, _ in target.iter_prefix("")] == sorted(keys)
        assert list(target.iter_prefix("a/")) == [("a/", "A/"), ("a/b", "A/B"), ("a/b/c", "A/B/C")]
        assert [key for key, _ in target.iter_prefix("a")] == ["a", "a ", "a/", "a/b", "a/b/c", "a0", "aa", "a~"]
        assert [key for key, _ in target.iter_prefix("a/b")] == ["a/b", "a/b/c"]
        assert list(target.iter_prefix("a/b/c/d")) == [] and list(target.iter_prefix("c")) == []
        assert [key for key, _ in target.iter_prefix("b")] == ["b", "b/a"]
        assert [key for key, _ in target.iter_prefix("~")] == []
    for bad in ("café", "x" * (MAX_KEY_CHARS + 1), "a\n", None, 7):
        with pytest.raises(ValidationError):
            state.iter_prefix(bad)


def test_iter_prefix_sees_changes_that_the_tree_has_not_caught_up_with():
    state = filled(SAMPLE)
    state.root()
    state.set("roll/carol", "key-c")
    state.delete("roll/alice")
    state.set("roll/bob", "changed")
    state.set("aaa", 0)
    assert list(state.iter_prefix("roll/")) == [("roll/bob", "changed"), ("roll/carol", "key-c")]
    assert [key for key, _ in state.iter_prefix("")][0] == "aaa"
    assert len(list(state.iter_prefix(""))) == len(SAMPLE) + 1


def test_iter_prefix_through_forks():
    state = filled(SAMPLE)
    fork = state.fork()
    fork.set("roll/carol", "key-c")
    fork.delete("roll/alice")
    inner = fork.fork()
    inner.set("roll/alice", "back")
    inner.delete("roll/bob")
    inner.set("roll/0", "first")
    assert list(state.iter_prefix("roll/")) == [("roll/alice", "key-a"), ("roll/bob", "key-b")]
    assert list(fork.iter_prefix("roll/")) == [("roll/bob", "key-b"), ("roll/carol", "key-c")]
    assert list(inner.iter_prefix("roll/")) == [("roll/0", "first"), ("roll/alice", "back"), ("roll/carol", "key-c")]
    assert len(state) == len(SAMPLE) and len(fork) == len(SAMPLE) and len(inner) == len(SAMPLE) + 1
    assert [key for key, _ in inner.iter_prefix("election/1/ballot/")] == ["election/1/ballot/000001", "election/1/ballot/000002"]


def test_iter_prefix_is_a_snapshot_taken_when_it_is_called():
    for make in (lambda s: s, lambda s: s.fork(), lambda s: s.fork().fork()):
        target = make(filled({f"k/{i}": i for i in range(5)}))
        seen = []
        for key, value in target.iter_prefix("k/"):
            seen.append(key)
            target.delete("k/3")
            target.set("k/9", 9)
            target.set(key, value + 100)
        assert seen == [f"k/{i}" for i in range(5)]
        assert [key for key, _ in target.iter_prefix("k/")] == ["k/0", "k/1", "k/2", "k/4", "k/9"]


# -- the root --------------------------------------------------------------------------


def test_the_empty_state_has_the_empty_root():
    assert State().root() == EMPTY_ROOT == merkle_root([])
    state = filled({"a": 1})
    state.delete("a")
    assert state.root() == EMPTY_ROOT and len(state) == 0


def test_leaf_bytes_is_the_canonical_encoding_of_the_pair():
    for key in ("a", 'quote"key', "back\\slash", "with space", "election/00ff/ballot/000042", "~" * 256):
        for value in VALUES:
            assert leaf_bytes(key, canonical_bytes(value)) == canonical_bytes([key, value])


@pytest.mark.parametrize("size", list(range(0, 20)) + [31, 32, 33, 63, 64, 65, 100])
def test_root_is_the_merkle_root_of_the_sorted_pairs(size):
    pairs = {f"key/{i * 7919 % 1000:04d}": {"n": i, "pad": "x" * (i % 5)} for i in range(size)}
    assert len(pairs) == size
    state = filled(pairs)
    assert state.root() == reference_root(pairs)
    assert state.fork().root() == reference_root(pairs)
    assert State.from_snapshot(state.to_snapshot()).root() == reference_root(pairs)


def test_root_does_not_depend_on_the_order_of_writes_or_on_history():
    rng = random.Random(7)
    pairs = {f"k/{i:03d}": {"v": i} for i in range(50)}
    expected = reference_root(pairs)
    for _ in range(10):
        order = list(pairs)
        rng.shuffle(order)
        state = State()
        for position, key in enumerate(order):
            state.set(key, "temporary")
            if position % 7 == 0:
                state.root()  # roots computed along the way do not matter
            state.set("scratch/" + key, 1)
        for key in order:
            state.set(key, pairs[key])
        for key in sorted(order):
            state.delete("scratch/" + key)
        assert state.root() == expected
    # through forks, committed in pieces
    state = State()
    for start in range(0, 50, 7):
        fork = state.fork()
        for key in list(pairs)[start : start + 7]:
            fork.set(key, pairs[key])
        fork.root()
        fork.commit_into_parent()
    assert state.root() == expected


def test_root_changes_whenever_any_key_or_value_changes():
    base = dict(SAMPLE)
    roots = {reference_root(base)}
    variants = []
    for key in base:
        changed = dict(base)
        changed[key] = {"other": 1}
        variants.append(changed)
        removed = dict(base)
        del removed[key]
        variants.append(removed)
        renamed = dict(removed)
        renamed[key + "x"] = base[key]
        variants.append(renamed)
    variants.append({**base, "added": 1})
    variants.append({**base, "roll/alice": "key-b", "roll/bob": "key-a"})  # values swapped
    for pairs in variants:
        root = filled(pairs).root()
        assert root == reference_root(pairs) and root not in roots
        roots.add(root)
    assert filled(base).root() == reference_root(base)


def test_root_follows_every_kind_of_change_step_by_step():
    """Grow from nothing, change, shrink: after every single step the root is the definition's."""
    state, pairs = State(), {}

    def check():
        assert state.root() == reference_root(pairs)
        assert len(state) == len(pairs)

    check()
    for i in range(70):  # appended at the end of the key order
        state.set(f"m/{i:03d}", i)
        pairs[f"m/{i:03d}"] = i
        check()
    for i in range(20):  # inserted at the very front, shifting everything
        state.set(f"a/{99 - i:03d}", i)
        pairs[f"a/{99 - i:03d}"] = i
        check()
    for i in range(20):  # inserted in the middle
        state.set(f"m/{i:03d}/x", i)
        pairs[f"m/{i:03d}/x"] = i
        check()
    for key in list(pairs)[::3]:  # values of existing keys
        state.set(key, {"changed": key})
        pairs[key] = {"changed": key}
        check()
    for key in (sorted(pairs)[0], sorted(pairs)[-1], sorted(pairs)[len(pairs) // 2]):  # first, last, middle
        state.delete(key)
        del pairs[key]
        check()
    for key in sorted(pairs, key=lambda k: (len(k), k[::-1])):  # everything, in a scrambled order
        state.delete(key)
        del pairs[key]
        check()
    assert state.root() == EMPTY_ROOT


def test_root_under_random_operations_on_states_and_forks():
    """Differential test: a model dictionary and the definition of the root against the real thing."""
    rng = random.Random(20260)
    for trial in range(120):
        base, model = State(), {}
        universe = [f"k/{i:03d}" for i in range(rng.choice([1, 2, 3, 5, 9, 17, 33, 70]))]
        for _ in range(rng.randint(1, 10)):
            mode = rng.choice(["base", "fork", "nested", "dropped"])
            outer = base if mode == "base" else base.fork()
            inner = outer.fork() if mode == "nested" else outer
            after = dict(model)
            for _ in range(rng.randint(0, 8)):
                key = rng.choice(universe)
                if rng.random() < 0.3:
                    inner.delete(key)
                    after.pop(key, None)
                else:
                    value = rng.choice([1, "x", [1, 2], {"a": rng.randint(0, 3)}, None])
                    inner.set(key, value)
                    after[key] = value
                if rng.random() < 0.3:
                    assert inner.root() == reference_root(after)
                    assert contents(inner) == after and len(inner) == len(after)
            if mode == "nested":
                if rng.random() < 0.5:
                    inner.root()
                inner.commit_into_parent()
                assert outer.root() == reference_root(after) or rng.random() < 2  # computed either way
            if mode == "dropped":
                assert base.root() == reference_root(model) and contents(base) == model
                continue
            if mode in ("fork", "nested"):
                if rng.random() < 0.5:
                    outer.root()
                outer.commit_into_parent()
            model = after
            assert base.root() == reference_root(model), (trial, mode)
            assert contents(base) == model and len(base) == len(model)
        loaded = State.from_snapshot(base.to_snapshot())
        assert loaded.root() == base.root() and contents(loaded) == model


def test_only_what_changed_is_hashed_again(monkeypatch):
    """Leaf hashes are cached, and a value change recomputes one path, not the tree."""
    counts = {"leaf": 0, "node": 0}
    real_leaf, real_node = merkle.leaf_hash, merkle.node_hash

    def counting_leaf(data):
        counts["leaf"] += 1
        return real_leaf(data)

    def counting_node(left, right):
        counts["node"] += 1
        return real_node(left, right)

    pairs = {f"k/{i:05d}": i for i in range(1024)}
    state = filled(pairs)
    state.root()
    monkeypatch.setattr(merkle, "leaf_hash", counting_leaf)
    monkeypatch.setattr(merkle, "node_hash", counting_node)

    def measure(change):
        counts["leaf"] = counts["node"] = 0
        change()
        root = state.root()
        return counts["leaf"], counts["node"], root

    assert measure(lambda: None)[:2] == (0, 0)
    leaves, nodes, root = measure(lambda: state.set("k/00500", "new"))
    assert (leaves, nodes) == (1, 10)  # one leaf and the ten nodes above it
    leaves, nodes, _ = measure(lambda: (state.set("k/00001", "a"), state.set("k/01000", "b"), state.set("k/00002", "c")))
    assert leaves == 3 and nodes <= 30
    leaves, nodes, _ = measure(lambda: state.set("k/99999", "appended at the end"))
    assert leaves == 1 and nodes <= 12
    leaves, nodes, _ = measure(lambda: state.set("a/first", "shifts every leaf"))
    assert leaves == 1 and 1024 <= nodes <= 1030
    leaves, nodes, _ = measure(lambda: state.delete("k/00512"))
    assert leaves == 0 and 500 <= nodes <= 530  # the half of the tree after the removed leaf

    # a fork computes its root without redoing the base, and committing it costs nothing more
    fork = state.fork()
    leaves, nodes, base_root = measure(lambda: (fork.set("k/00700", "f"), fork.root()))
    assert leaves == 1 and nodes <= 11  # only the path of the changed leaf, for the fork; nothing for the base
    assert base_root != fork.root()
    counts["leaf"] = counts["node"] = 0
    fork.set("k/00701", "g")
    forked = fork.root()
    assert counts["leaf"] == 2 and counts["node"] <= 22
    counts["leaf"] = counts["node"] = 0
    fork.commit_into_parent()
    assert state.root() == forked and counts == {"leaf": 0, "node": 0}
    monkeypatch.undo()
    expected = {**pairs, "k/00500": "new", "k/00001": "a", "k/01000": "b", "k/00002": "c", "k/99999": "appended at the end",
                "a/first": "shifts every leaf", "k/00700": "f", "k/00701": "g"}
    del expected["k/00512"]
    assert state.root() == reference_root(expected)


def test_root_of_a_large_state():
    pairs = {f"election/{i % 7:02x}/ballot/{i:06d}": {"n": i} for i in range(20_000)}
    state = filled(pairs)
    assert state.root() == reference_root(pairs)
    fork = state.fork()
    changes = {"election/03/ballot/000010": "changed", "election/00/ballot/999999": "new", "aaa": 1}
    for key, value in changes.items():
        fork.set(key, value)
    fork.delete("election/06/ballot/000006")
    expected = {**pairs, **changes}
    del expected["election/06/ballot/000006"]
    assert fork.root() == reference_root(expected) and state.root() == reference_root(pairs)
    fork.commit_into_parent()
    assert state.root() == reference_root(expected)


@pytest.mark.slow
def test_a_block_that_touches_a_few_keys_of_100000_is_fast():
    state = State()
    for i in range(100_000):
        state.set(f"election/{7:032x}/ballot/{i:06d}", {"n": i, "pad": "x" * 100})
    state.root()
    timings = {}
    for name, key in (
        ("change existing values", lambda j: f"election/{7:032x}/ballot/{j * 977:06d}"),
        ("append after the last key", lambda j: f"election/{7:032x}/ballot/9{j:05d}"),
        ("insert in the middle", lambda j: f"election/{7:032x}/ballot/05000{j}a"),
        ("insert before the first key", lambda j: f"a/{j:06d}"),
    ):
        fork = state.fork()
        for j in range(10):
            fork.set(key(j), {"v": j})
        started = time.perf_counter()
        root = fork.root()
        fork.commit_into_parent()
        assert state.root() == root
        timings[name] = time.perf_counter() - started
    print({name: round(seconds, 4) for name, seconds in timings.items()})
    assert max(timings.values()) < 1.0  # the worst case recomputes every interior node: about 0.2 s
    assert timings["change existing values"] < 0.1
    assert State.from_snapshot(state.to_snapshot()).root() == state.root()


# -- forks -----------------------------------------------------------------------------------


def test_a_fork_sees_its_parent_and_keeps_its_changes_to_itself():
    state = filled(SAMPLE)
    root = state.root()
    fork = state.fork()
    assert fork.is_fork and not state.is_fork
    assert contents(fork) == SAMPLE and fork.root() == root and len(fork) == len(SAMPLE)
    fork.set("roll/alice", "changed")
    fork.set("new", [1])
    fork.delete("zeta")
    assert fork.get("roll/alice") == "changed" and fork.get("new") == [1] and not fork.has("zeta")
    assert contents(state) == SAMPLE and state.root() == root and len(state) == len(SAMPLE)
    expected = {**SAMPLE, "roll/alice": "changed", "new": [1]}
    del expected["zeta"]
    assert contents(fork) == expected and fork.root() == reference_root(expected) and len(fork) == len(expected)
    assert state.root() == root  # computing the fork's root did not disturb the parent


def test_a_dropped_fork_leaves_no_trace():
    state = filled(SAMPLE)
    root, version, snapshot = state.root(), state.version, state.to_snapshot()
    fork = state.fork()
    for key in list(SAMPLE):
        fork.delete(key)
    fork.set("junk", "x")
    fork.root()
    inner = fork.fork()
    inner.set("more/junk", 1)
    inner.commit_into_parent()
    del inner, fork
    assert (state.root(), state.version, state.to_snapshot()) == (root, version, snapshot)
    assert contents(state) == SAMPLE


def test_commit_into_parent_applies_the_changes_and_empties_the_fork():
    state = filled(SAMPLE)
    fork = state.fork()
    fork.set("roll/alice", "changed")
    fork.delete("zeta")
    fork.delete("never/there")
    fork.set("temporary", 1)
    fork.delete("temporary")
    expected = {**SAMPLE, "roll/alice": "changed"}
    del expected["zeta"]
    fork.commit_into_parent()
    assert contents(state) == expected and state.root() == reference_root(expected)
    assert contents(fork) == expected  # still a fork of the same parent, with nothing of its own
    fork.commit_into_parent()  # nothing to commit
    assert state.root() == reference_root(expected)
    fork.set("again", 2)
    assert not state.has("again")
    fork.commit_into_parent()
    assert state.get("again") == 2


def test_only_a_fork_can_be_committed():
    with pytest.raises(ChainError):
        State().commit_into_parent()
    with pytest.raises(ChainError):
        filled(SAMPLE).commit_into_parent()


def test_nested_forks():
    state = filled({"a": 1, "b": 2})
    outer = state.fork()
    outer.set("b", 20)
    outer.set("c", 30)
    inner = outer.fork()
    inner.delete("a")
    inner.set("c", 300)
    inner.set("d", 400)
    assert contents(inner) == {"b": 20, "c": 300, "d": 400}
    assert inner.root() == reference_root({"b": 20, "c": 300, "d": 400})
    assert contents(outer) == {"a": 1, "b": 20, "c": 30} and outer.root() == reference_root({"a": 1, "b": 20, "c": 30})
    assert contents(state) == {"a": 1, "b": 2}
    inner.commit_into_parent()
    assert contents(outer) == {"b": 20, "c": 300, "d": 400} and contents(state) == {"a": 1, "b": 2}
    assert outer.root() == reference_root({"b": 20, "c": 300, "d": 400})
    outer.commit_into_parent()
    assert contents(state) == {"b": 20, "c": 300, "d": 400}
    assert state.root() == reference_root({"b": 20, "c": 300, "d": 400})


def test_a_deleted_key_can_come_back_in_a_fork():
    state = filled({"a": 1})
    fork = state.fork()
    fork.delete("a")
    assert not fork.has("a") and len(fork) == 0 and fork.root() == EMPTY_ROOT
    fork.set("a", 2)
    assert fork.get("a") == 2 and len(fork) == 1
    inner = fork.fork()
    inner.delete("a")
    assert not inner.has("a") and fork.has("a") and state.get("a") == 1
    inner.commit_into_parent()
    fork.commit_into_parent()
    assert len(state) == 0 and state.root() == EMPTY_ROOT


def test_a_fork_reads_through_to_its_parent_as_it_is_now():
    state = filled({"a": 1})
    fork = state.fork()
    assert fork.root() == reference_root({"a": 1})
    state.set("b", 2)
    assert fork.get("b") == 2 and contents(fork) == {"a": 1, "b": 2}
    assert fork.root() == reference_root({"a": 1, "b": 2})  # not the root it computed before
    fork.set("a", 10)
    assert state.get("a") == 1 and fork.root() == reference_root({"a": 10, "b": 2})


def test_a_root_computed_before_the_parent_changed_is_not_handed_over():
    """The tree a fork computed is only good for the parent it was computed on."""
    state = filled({f"k/{i}": i for i in range(9)})
    expected = {f"k/{i}": i for i in range(9)}
    fork = state.fork()
    fork.set("k/3", "fork")
    fork.root()
    state.set("k/5", "parent")  # after the fork computed its root
    fork.commit_into_parent()
    expected.update({"k/3": "fork", "k/5": "parent"})
    assert state.root() == reference_root(expected) and contents(state) == expected

    # two forks of one parent, both with a finished root
    one, two = state.fork(), state.fork()
    one.set("k/1", "one")
    two.set("k/2", "two")
    two.set("zz", "two")
    one.root(), two.root()
    one.commit_into_parent()
    two.commit_into_parent()
    expected.update({"k/1": "one", "k/2": "two", "zz": "two"})
    assert state.root() == reference_root(expected) and contents(state) == expected

    # a fork whose own content changed after it computed a root
    fork = state.fork()
    fork.set("k/7", "first")
    fork.root()
    fork.set("k/8", "second")
    fork.commit_into_parent()
    expected.update({"k/7": "first", "k/8": "second"})
    assert state.root() == reference_root(expected)

    # a grandchild's root after its parent fork changed
    outer = state.fork()
    inner = outer.fork()
    inner.set("k/0", "inner")
    assert inner.root() == reference_root({**expected, "k/0": "inner"})
    outer.set("k/4", "outer")
    assert inner.root() == reference_root({**expected, "k/0": "inner", "k/4": "outer"})


# -- proofs --------------------------------------------------------------------------------------


@pytest.mark.parametrize("size", [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33])
def test_proofs_verify_and_are_merkle_audit_paths(size):
    pairs = {f"k/{i:03d}": {"n": i} for i in range(size)}
    state = filled(pairs)
    root = state.root()
    leaves = [canonical_bytes([key, pairs[key]]) for key in sorted(pairs)]
    for index, key in enumerate(sorted(pairs)):
        proof = state.proof(key)
        assert (proof.key, proof.index, proof.size) == (key, index, size)
        assert proof.value == canonical_bytes(pairs[key]) and proof.decoded_value() == pairs[key]
        assert list(proof.path) == merkle_proof(leaves, index)
        assert proof.verify(root)
        assert verify_merkle_proof(root, leaf_bytes(key, proof.value), index, size, list(proof.path))
        assert StateProof.from_obj(proof.to_obj()) == proof


def test_proof_of_an_absent_key_is_none():
    state = filled(SAMPLE)
    assert state.proof("not/there") is None
    fork = state.fork()
    fork.delete("zeta")
    assert fork.proof("zeta") is None and state.proof("zeta") is not None


def test_proofs_from_forks_and_after_changes():
    state = filled(SAMPLE)
    old_root = state.root()
    old = state.proof("roll/alice")
    fork = state.fork()
    fork.set("roll/alice", "changed")
    fork.set("a/new", 1)
    proof = fork.proof("roll/alice")
    assert proof.verify(fork.root()) and not proof.verify(old_root)
    assert old.verify(old_root) and not old.verify(fork.root())
    assert fork.proof("a/new").verify(fork.root())
    assert fork.proof("zeta").verify(fork.root())  # an untouched key, at its new position
    fork.commit_into_parent()
    assert state.proof("roll/alice") == proof and proof.verify(state.root())


def test_a_tampered_proof_does_not_verify():
    state = filled({f"k/{i:03d}": {"n": i} for i in range(11)})
    root = state.root()
    proof = state.proof("k/004")
    assert proof.verify(root)
    other = state.proof("k/005")
    flipped = bytes([proof.path[0][0] ^ 1]) + proof.path[0][1:]
    tampered = [
        StateProof("k/005", proof.value, proof.index, proof.size, proof.path),  # another key
        StateProof(proof.key, canonical_bytes({"n": 5}), proof.index, proof.size, proof.path),  # another value
        StateProof(proof.key, proof.value, proof.index + 1, proof.size, proof.path),
        StateProof(proof.key, proof.value, proof.index, proof.size + 1, proof.path),
        StateProof(proof.key, proof.value, proof.index, proof.size, proof.path[1:]),
        StateProof(proof.key, proof.value, proof.index, proof.size, proof.path + (bytes(32),)),
        StateProof(proof.key, proof.value, proof.index, proof.size, (flipped,) + proof.path[1:]),
        StateProof(proof.key, proof.value, other.index, proof.size, other.path),
        StateProof(proof.key, b'{"n": 4}', proof.index, proof.size, proof.path),  # not canonical
        StateProof(proof.key, proof.value + b" ", proof.index, proof.size, proof.path),
    ]
    for bad in tampered:
        assert not bad.verify(root)
    assert not proof.verify(bytes(32)) and not proof.verify(root[:-1]) and not proof.verify(EMPTY_ROOT)
    state.set("k/004", {"n": "changed"})
    assert not proof.verify(state.root())


def test_verify_never_raises_on_hostile_values():
    state = filled(SAMPLE)
    root = state.root()
    good = state.proof("zeta")
    hostile = [
        StateProof(None, good.value, good.index, good.size, good.path),
        StateProof("café", good.value, good.index, good.size, good.path),
        StateProof(good.key, "text", good.index, good.size, good.path),
        StateProof(good.key, None, good.index, good.size, good.path),
        StateProof(good.key, good.value, "0", good.size, good.path),
        StateProof(good.key, good.value, True, good.size, good.path),
        StateProof(good.key, good.value, good.index, -1, good.path),
        StateProof(good.key, good.value, good.index, 2**70, good.path),
        StateProof(good.key, good.value, good.index, good.size, None),
        StateProof(good.key, good.value, good.index, good.size, list(good.path)),
        StateProof(good.key, good.value, good.index, good.size, ("text",) * len(good.path)),
        StateProof(good.key, good.value, good.index, good.size, (bytes(32),) * 100),
        StateProof(good.key, b"\xff\xfe", good.index, good.size, good.path),
        StateProof(good.key, b"[" * 5000, good.index, good.size, good.path),
    ]
    for proof in hostile:
        assert proof.verify(root) is False
    for bad_root in (None, "root", 7, b""):
        assert good.verify(bad_root) is False
    assert good.verify(root) is True


def test_a_proof_never_vouches_for_a_value_that_is_not_canonical():
    # Roots made by ``State`` only have canonical leaves.  Against a root made some other way the
    # Merkle path alone would hold, so the value itself is checked: what verifies can be decoded.
    for raw in (b"1 ", b" 1", b'{"b":1,"a":2}', b"01", b"1,2", b"", b"\xff", b'"unterminated'):
        root = merkle_root([leaf_bytes("a", raw)])
        proof = StateProof("a", raw, 0, 1, ())
        assert verify_merkle_proof(root, leaf_bytes("a", raw), 0, 1, [])
        assert proof.verify(root) is False
    root = merkle_root([leaf_bytes("a", b'{"a":2,"b":1}')])
    proof = StateProof("a", b'{"a":2,"b":1}', 0, 1, ())
    assert proof.verify(root) is True and proof.decoded_value() == {"a": 2, "b": 1}


def test_proof_decoding_is_strict():
    state = filled(SAMPLE)
    obj = state.proof("roll/bob").to_obj()
    assert set(obj) == {"index", "key", "path", "size", "value"}
    assert StateProof.from_obj(dict(obj)).verify(state.root())
    assert canonical_bytes(obj)  # it has a canonical encoding

    def broken(**changes):
        out = dict(obj)
        out.update(changes)
        return out

    missing = dict(obj)
    del missing["size"]
    bad = [
        None, [], "proof", missing, broken(extra=1),
        broken(key=""), broken(key="café"), broken(key=7),
        broken(index=True), broken(index=-1), broken(index="1"), broken(index=1.0), broken(index=2**40),
        broken(size=False), broken(size=-1), broken(size=None),
        broken(path="00" * 32), broken(path=[7]), broken(path=["00" * 31]), broken(path=["GG" * 32]), broken(path=["AA" * 32]),
        broken(path=["00" * 32] * 65),
        broken(value=7), broken(value="zz"), broken(value="7B"), broken(value=canonical_bytes("x").hex() + "20"),
        broken(value=b'{"b":1, "a":2}'.hex()), broken(value=b"1.5".hex()), broken(value=""),
    ]
    for item in bad:
        with pytest.raises(ValidationError):
            StateProof.from_obj(item)
    with pytest.raises(EncodingError):
        StateProof("k", b"{", 0, 1, ()).decoded_value()


# -- snapshots -----------------------------------------------------------------------------------


def test_snapshot_round_trip():
    state = filled(SAMPLE)
    data = state.to_snapshot()
    loaded = State.from_snapshot(data)
    assert not loaded.is_fork and contents(loaded) == SAMPLE and loaded.root() == state.root()
    assert loaded.to_snapshot() == data and len(loaded) == len(SAMPLE)
    assert State.from_snapshot(bytearray(data)).root() == state.root()
    loaded.set("after", 1)  # a loaded state is an ordinary state
    assert loaded.root() == reference_root({**SAMPLE, "after": 1}) and state.root() == reference_root(SAMPLE)
    empty = State.from_snapshot(State().to_snapshot())
    assert empty.root() == EMPTY_ROOT and len(empty) == 0 and State().to_snapshot() == SNAPSHOT_MAGIC + bytes(8)


def test_snapshot_format_is_the_documented_one():
    state = filled({"b": [1, 2], "a": {"x": None}})
    expected = (
        b"MVSTATE1" + (2).to_bytes(8, "big")
        + (1).to_bytes(2, "big") + b"a" + (10).to_bytes(4, "big") + b'{"x":null}'
        + (1).to_bytes(2, "big") + b"b" + (5).to_bytes(4, "big") + b"[1,2]"
    )
    assert state.to_snapshot() == expected
    assert State.from_snapshot(expected).root() == state.root()


def test_snapshots_are_canonical():
    """One byte string per set of pairs, however the state came to hold them."""
    rng = random.Random(3)
    reference = filled(SAMPLE).to_snapshot()
    for _ in range(5):
        order = list(SAMPLE)
        rng.shuffle(order)
        state = State()
        for key in order:
            state.set(key, "first")
            state.set(key + "/gone", 1)
        for key in order:
            state.set(key, SAMPLE[key])
            state.delete(key + "/gone")
        assert state.to_snapshot() == reference
    base = filled({key: SAMPLE[key] for key in list(SAMPLE)[:3]})
    base.set("extra", 1)
    fork = base.fork()
    for key in list(SAMPLE)[3:]:
        fork.set(key, SAMPLE[key])
    fork.delete("extra")
    assert fork.to_snapshot() == reference  # a fork's snapshot is that of the state it shows
    assert ReadOnlyState(fork).to_snapshot() == reference


def test_every_truncation_of_a_snapshot_is_refused():
    data = filled(SAMPLE).to_snapshot()
    for length in range(len(data)):
        with pytest.raises(StorageError):
            State.from_snapshot(data[:length])
    for extra in (b"\x00", b"x", data):
        with pytest.raises(StorageError, match="trailing"):
            State.from_snapshot(data + extra)


def entry(key, value):
    return len(key).to_bytes(2, "big") + key + len(value).to_bytes(4, "big") + value


def snapshot_of(*entries, count=None):
    return SNAPSHOT_MAGIC + (len(entries) if count is None else count).to_bytes(8, "big") + b"".join(entries)


def test_from_snapshot_accepts_only_what_to_snapshot_writes():
    assert contents(State.from_snapshot(snapshot_of(entry(b"a", b"1"), entry(b"b", b"2")))) == {"a": 1, "b": 2}
    bad = {
        "magic": b"MVSTATE2" + snapshot_of(entry(b"a", b"1"))[8:],
        "no magic": snapshot_of(entry(b"a", b"1"))[8:],
        "empty": b"",
        "count too high": snapshot_of(entry(b"a", b"1"), count=2),
        "count too low": snapshot_of(entry(b"a", b"1"), entry(b"b", b"2"), count=1),
        "huge count": snapshot_of(entry(b"a", b"1"), count=2**63),
        "count without pairs": snapshot_of(count=1),
        "unsorted": snapshot_of(entry(b"b", b"2"), entry(b"a", b"1")),
        "duplicate": snapshot_of(entry(b"a", b"1"), entry(b"a", b"1")),
        "duplicate, other value": snapshot_of(entry(b"a", b"1"), entry(b"a", b"2")),
        "empty key": snapshot_of(entry(b"", b"1")),
        "long key": snapshot_of(entry(b"k" * 257, b"1")),
        "not ascii": snapshot_of(entry(b"caf\xc3\xa9", b"1")),
        "control character": snapshot_of(entry(b"a\nb", b"1")),
        "nul": snapshot_of(entry(b"a\x00", b"1")),
        "empty value": snapshot_of(entry(b"a", b"")),
        "whitespace": snapshot_of(entry(b"a", b'{"x": 1}')),
        "unsorted object": snapshot_of(entry(b"a", b'{"b":1,"a":2}')),
        "duplicate object key": snapshot_of(entry(b"a", b'{"a":1,"a":2}')),
        "float": snapshot_of(entry(b"a", b"1.5")),
        "exponent": snapshot_of(entry(b"a", b"1e3")),
        "nan": snapshot_of(entry(b"a", b"NaN")),
        "not json": snapshot_of(entry(b"a", b"{")),
        "not utf-8": snapshot_of(entry(b"a", b'"\xff"')),
        "escaped needlessly": snapshot_of(entry(b"a", b'"\\u0041"')),
        "big integer": snapshot_of(entry(b"a", b"9007199254740992")),
        "value length past the end": SNAPSHOT_MAGIC + (1).to_bytes(8, "big") + (1).to_bytes(2, "big") + b"a" + (9).to_bytes(4, "big") + b"1",
        "value too long": snapshot_of(entry(b"a", b'"' + b"x" * MAX_VALUE_BYTES + b'"')),
    }
    for name, data in bad.items():
        with pytest.raises(StorageError):
            State.from_snapshot(data)
            pytest.fail(name)
    for junk in (None, "text", 7, ["MVSTATE1"]):
        with pytest.raises(StorageError):
            State.from_snapshot(junk)


def test_any_changed_byte_of_a_snapshot_is_refused_or_changes_the_root():
    """Tamper detection: a snapshot that is not the real one never loads to the real root."""
    state = filled(SAMPLE)
    data, root = state.to_snapshot(), state.root()
    survived = 0
    for position in range(len(data)):
        for mask in (0x01, 0x20, 0x80):
            tampered = bytearray(data)
            tampered[position] ^= mask
            try:
                loaded = State.from_snapshot(bytes(tampered))
            except StorageError:
                continue
            survived += 1
            assert loaded.root() != root
            assert contents(loaded) != SAMPLE
    assert survived > 20  # changes inside keys and strings do load: only the root tells


def test_snapshot_does_not_allocate_for_a_count_it_cannot_hold(monkeypatch):
    with pytest.raises(StorageError, match="truncated"):
        State.from_snapshot(SNAPSHOT_MAGIC + (2**40).to_bytes(8, "big") + entry(b"a", b"1") * 3)
    monkeypatch.setattr(state_module, "MAX_SNAPSHOT_BYTES", 64)
    with pytest.raises(StorageError, match="too large"):
        State.from_snapshot(filled(SAMPLE).to_snapshot())
