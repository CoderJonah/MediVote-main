"""Independent review of the operator's command line, and the read-only block store.

Part 1: ``BlockStore(..., read_only=True)`` and the ``store`` commands that
use it must leave a store directory exactly as they found it (bytes, sizes,
modes, inode numbers, modification, change and access times), also when the
store has an incomplete final record, no height mark or no lock file, and
must neither take nor respect the node's lock.

Part 2: attacks on the commands themselves: an output file that appears
between a check and a write, symbolic links at output paths, partial sets of
key shares, secrets in ``--debug`` tracebacks, permissions under a permissive
umask, and control characters from files on the operator's terminal.
"""
import errno
import json
import os
import stat
import traceback
import types

import pytest

from medivote.chain.store import MARK_SLOT_BYTES, MARK_SLOT_SPACING, BlockStore, NotFound
from medivote.cli import cmd_backup, cmd_genesis, cmd_store, common, main
from medivote.codec import canonical_bytes
from medivote.errors import StorageError

from .test_cli_backup import KEY_PASSWORD, Site, new_backup_key, split
from .test_cli_genesis_store import ADMIN, KEY_A, KEY_B, KEY_C, cli_net, field, init
from .test_cli_main import (  # noqa: F401  (fixtures)
    PASSWORD,
    PASSWORD_VAR,
    cli_environment,
    fails,
    mode_of,
    no_secret_in,
    no_terminal,
    ok,
    ok_json,
    password_file,
    prompts,
    run,
    secret_in_keyfile,
)
from .test_store import SEGMENT, chain, fill, net, record_bounds, write_store  # noqa: F401  (fixtures)

_O_NOATIME = getattr(os, "O_NOATIME", 0)


# -- helpers -----------------------------------------------------------------


def _quiet_open(path, flags):
    """Open without moving the access time, so that taking a snapshot does not disturb what it measures."""
    try:
        return os.open(path, flags | _O_NOATIME)
    except PermissionError:
        return os.open(path, flags)


def snapshot(directory):
    """Everything an inspecting command could change in a directory: names, bytes and every timestamp."""

    def facts(path):
        info = os.lstat(path)
        times = (info.st_mtime_ns, info.st_ctime_ns) + ((info.st_atime_ns,) if _O_NOATIME else ())
        return (info.st_mode, info.st_ino, info.st_nlink, info.st_uid, info.st_size) + times

    fd = _quiet_open(directory, os.O_RDONLY)
    try:
        names = sorted(os.listdir(fd))
    finally:
        os.close(fd)
    result = {".": (facts(directory), names)}
    for name in names:
        path = os.path.join(directory, name)
        if stat.S_ISREG(os.lstat(path).st_mode):
            fd = _quiet_open(path, os.O_RDONLY)
            try:
                content = b""
                while chunk := os.read(fd, 1 << 20):
                    content += chunk
            finally:
                os.close(fd)
        else:
            content = None
        result[name] = (facts(path), content)
    return result


def add_torn_header(store):
    """The first 20 bytes of a record that was never finished: what a crash during append leaves."""
    with open(store / SEGMENT, "ab") as handle:
        handle.write((store / SEGMENT).read_bytes()[:20])
    return 20


def add_torn_payload(store):
    """A complete record header followed by only part of its payload."""
    start, end = record_bounds(store)[0]
    cut = (end - start) // 2
    with open(store / SEGMENT, "ab") as handle:
        handle.write((store / SEGMENT).read_bytes()[start : start + cut])
    return cut


def make_mark_stale(store, height):
    """Wipe the newest copy of the height mark: the state after a crash between a record and its mark."""
    with open(store / "HIGHWATER", "r+b") as handle:
        handle.seek((height % 2) * MARK_SLOT_SPACING)
        handle.write(bytes(MARK_SLOT_BYTES))


#: name -> (what to do to a filled store of four blocks, incomplete tail bytes, height mark)
def _variants():
    return {
        "clean": (lambda store: None, 0, 4),
        "torn header": (add_torn_header, 20, 4),
        "torn payload": (add_torn_payload, None, 4),
        "no height mark": (lambda store: os.unlink(store / "HIGHWATER"), 0, None),
        "no lock file": (lambda store: os.unlink(store / "LOCK"), 0, 4),
        "stale mark": (lambda store: make_mark_stale(store, 4), 0, 3),
        "torn and no mark and no lock": (
            lambda store: (add_torn_header(store), os.unlink(store / "HIGHWATER"), os.unlink(store / "LOCK")),
            20,
            None,
        ),
    }


VARIANTS = sorted(_variants())


def prepared(tmp_path, net, chain, variant):
    store = tmp_path / "blocks"
    fill(store, net, chain[:4])
    damage, tail, mark = _variants()[variant]
    made = damage(store)
    if tail is None:
        tail = made
    return store, tail, mark


def clean_text(text):
    """True iff ``text`` can go to a terminal: only printable characters and line feeds."""
    return all(char == "\n" or char.isprintable() for char in text)


# -- part 1: the read-only block store ----------------------------------------


@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize("verify", ["full", "fast"])
def test_a_read_only_store_changes_nothing_at_all(tmp_path, net, chain, variant, verify):
    store, tail, mark = prepared(tmp_path, net, chain, variant)
    before = snapshot(store)
    with BlockStore(store, net.genesis, verify=verify, read_only=True) as opened:
        assert opened.read_only is True
        assert opened.height == 4 and opened.tip_hash == chain[3][0].hash()
        assert opened.incomplete_tail_bytes == tail and opened.recovered_bytes == 0
        assert opened.mark_height == mark
        assert opened.get_block(2) == chain[1][0] and opened.get_commit(2) == chain[1][1]
        assert [block for block, _ in opened.iter_blocks()] == [block for block, _ in chain[:4]]
        assert opened.get_block_by_hash(chain[0][0].hash()) == chain[0][0]
        assert opened.find_tx(chain[2][0].txs[1].tx_id) == (3, 1)
        opened.tx_proof(1, 0)
        opened.verify_all()
        with pytest.raises(NotFound):
            opened.get_block(5)
    assert snapshot(store) == before, variant
    assert sorted(os.listdir(tmp_path)) == ["blocks", "system-temp"]  # and nothing new next to it either


def test_the_snapshot_notices_a_read_that_moves_an_access_time(tmp_path, net, chain):
    """The snapshot is a real witness: an ordinary open, and an ordinary read, both show up in it."""
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    before = snapshot(store)
    BlockStore(store, net.genesis).close()  # a normal open of a clean store with a mark: writes nothing...
    assert {name: facts[1] for name, facts in snapshot(store).items()} == {
        name: facts[1] for name, facts in before.items()
    }
    add_torn_header(store)
    before = snapshot(store)
    with BlockStore(store, net.genesis) as opened:  # ...but repairs a torn tail
        assert opened.recovered_bytes == 20
    assert snapshot(store) != before
    if _O_NOATIME:
        before = snapshot(store)
        (store / SEGMENT).read_bytes()  # relatime: the first read after a write moves the access time
        if snapshot(store) == before:
            pytest.skip("this file system records no access times: the access-time half of these tests is vacuous here")


def test_the_default_is_unchanged_a_normal_open_still_repairs(tmp_path, net, chain):
    store, tail, _ = prepared(tmp_path, net, chain, "torn and no mark and no lock")
    whole = (store / SEGMENT).read_bytes()
    with BlockStore(store, net.genesis, read_only=True) as opened:
        assert (opened.incomplete_tail_bytes, opened.recovered_bytes, opened.mark_height) == (20, 0, None)
    assert (store / SEGMENT).read_bytes() == whole and not (store / "HIGHWATER").exists()
    with BlockStore(store, net.genesis) as opened:
        assert opened.read_only is False and opened.recovered_bytes == 20 and opened.incomplete_tail_bytes == 0
        opened.append(*chain[4])
    assert (store / SEGMENT).read_bytes()[: len(whole) - 20] == whole[:-20]
    assert (store / "HIGHWATER").exists() and (store / "LOCK").exists()
    with BlockStore(store, net.genesis, read_only=True) as opened:
        assert (opened.height, opened.incomplete_tail_bytes, opened.mark_height) == (5, 0, 5)


def test_a_read_only_store_never_creates_anything(tmp_path, net, chain):
    missing = tmp_path / "typo"
    with pytest.raises(StorageError, match="there is no block store directory"):
        BlockStore(missing, net.genesis, read_only=True)
    assert not missing.exists()
    empty = tmp_path / "empty"
    empty.mkdir()
    before = snapshot(empty)
    with pytest.raises(StorageError, match="is not a block store"):
        BlockStore(empty, net.genesis, read_only=True)
    assert snapshot(empty) == before and os.listdir(empty) == []
    a_file = tmp_path / "file"
    a_file.write_bytes(b"x")
    with pytest.raises(StorageError):
        BlockStore(a_file, net.genesis, read_only=True)
    # Only a mark is left: committed blocks were lost.  Refused, and the mark is not "repaired".
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    os.unlink(store / SEGMENT)
    os.unlink(store / "store.json")
    before = snapshot(store)
    with pytest.raises(StorageError, match="lost committed blocks"):
        BlockStore(store, net.genesis, read_only=True)
    assert snapshot(store) == before
    with pytest.raises(TypeError):
        BlockStore(store, net.genesis, read_only=1)  # type: ignore[arg-type]


def test_a_read_only_store_refuses_to_append(tmp_path, net, chain):
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    before = snapshot(store)
    with BlockStore(store, net.genesis, read_only=True) as opened:
        with pytest.raises(StorageError, match="read-only"):
            opened.append(*chain[4])
        assert opened.height == 4
    assert snapshot(store) == before


def test_a_read_only_store_neither_takes_nor_needs_the_lock(tmp_path, net, chain):
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    # A node has the store open: the reader gets in all the same.
    with BlockStore(store, net.genesis) as node:
        with BlockStore(store, net.genesis, read_only=True) as reader:
            assert reader.height == 4
            node.append(*chain[4])  # the reader does not get in the node's way
            assert node.height == 5 and reader.height == 4  # and keeps the view it verified
            assert reader.get_block(4) == chain[3][0]
            reader.verify_all()  # what it saw is still the beginning of what is there
            with pytest.raises(NotFound):
                reader.get_block(5)
        with BlockStore(store, net.genesis, read_only=True) as reader:
            assert reader.height == 5 and reader.mark_height == 5
    # A reader has the store open: a node starts all the same, and a second reader too.
    with BlockStore(store, net.genesis, read_only=True) as reader:
        with BlockStore(store, net.genesis, read_only=True) as second:
            assert second.height == 5
        with BlockStore(store, net.genesis) as node:
            node.append(*chain[5])
        reader.verify_all()
        assert reader.height == 5


def test_a_read_only_store_sees_a_record_in_the_middle_of_being_written_as_an_incomplete_tail(tmp_path, net, chain):
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    extra = tmp_path / "extra"
    fill(extra, net, chain[:5])
    record = (extra / SEGMENT).read_bytes()[len((store / SEGMENT).read_bytes()) :]
    with open(store / SEGMENT, "ab") as handle:
        handle.write(record[: len(record) - 7])  # the node is seven bytes short of finishing block 5
        handle.flush()
        before = snapshot(store)
        with BlockStore(store, net.genesis, read_only=True) as reader:
            assert reader.height == 4 and reader.incomplete_tail_bytes == len(record) - 7
            handle.write(record[-7:])  # ...and finishes it
            handle.flush()
            reader.verify_all()
            assert reader.height == 4
    assert snapshot(store)[SEGMENT][1] == before[SEGMENT][1] + record[-7:]
    with BlockStore(store, net.genesis, read_only=True) as reader:
        assert reader.height == 5 and reader.incomplete_tail_bytes == 0 and reader.mark_height == 4


def test_a_read_only_store_verifies_like_a_normal_open(tmp_path, net, chain):
    def refused(store, match, genesis=None):
        before = snapshot(store)
        for verify in ("full", "fast"):
            with pytest.raises(StorageError, match=match):
                BlockStore(store, net.genesis if genesis is None else genesis, verify=verify, read_only=True)
        assert snapshot(store) == before

    # a flipped byte in a committed record
    store, _, _ = prepared(tmp_path / "a", net, chain, "clean")
    start, end = record_bounds(store)[1]
    data = bytearray((store / SEGMENT).read_bytes())
    data[(start + end) // 2] ^= 0x01
    (store / SEGMENT).write_bytes(bytes(data))
    refused(store, "checksum")
    # a block lost at a record boundary: the mark says four were stored
    store, _, _ = prepared(tmp_path / "b", net, chain, "clean")
    with open(store / SEGMENT, "r+b") as handle:
        handle.truncate(record_bounds(store)[3][0])
    refused(store, "lost committed blocks")
    # a torn tail where a committed block should be
    store, _, _ = prepared(tmp_path / "c", net, chain, "clean")
    with open(store / SEGMENT, "r+b") as handle:
        handle.truncate(record_bounds(store)[3][1] - 5)
    refused(store, "committed block is damaged")
    # a segment that is a symbolic link
    store, _, _ = prepared(tmp_path / "d", net, chain, "clean")
    os.rename(store / SEGMENT, tmp_path / "elsewhere.seg")
    os.symlink(tmp_path / "elsewhere.seg", store / SEGMENT)
    refused(store, "symbolic link")
    # store.json or the mark as a symbolic link
    for name in ("store.json", "HIGHWATER"):
        store, _, _ = prepared(tmp_path / name, net, chain, "clean")
        os.rename(store / name, tmp_path / (name + ".moved"))
        os.symlink(tmp_path / (name + ".moved"), store / name)
        refused(store, "symbolic link")
    # a damaged mark
    store, _, _ = prepared(tmp_path / "e", net, chain, "clean")
    (store / "HIGHWATER").write_bytes(b"\x00" * 8192)
    refused(store, "no valid height mark")
    # another chain's genesis
    from .test_block import Net

    store, _, _ = prepared(tmp_path / "f", net, chain, "clean")
    refused(store, "different genesis document", genesis=Net(chain_id="another-chain").genesis)


def test_full_verification_of_a_read_only_store_checks_signatures(tmp_path, net):
    block = net.block()
    weak = net.commit_for(block, signers=net.keys[:2])  # 2 of 4: no quorum
    store = tmp_path / "blocks"
    write_store(store, net, [(block, weak)])
    os.unlink(store / "HIGHWATER")
    before = snapshot(store)
    with pytest.raises(StorageError, match="does not finalise"):
        BlockStore(store, net.genesis, read_only=True)
    with BlockStore(store, net.genesis, verify="fast", read_only=True) as opened:  # links only, as documented
        assert opened.height == 1
        with pytest.raises(StorageError, match="does not finalise"):
            opened.verify_all()
    assert snapshot(store) == before


def test_verify_all_on_a_read_only_store_catches_what_changed_behind_it(tmp_path, net, chain):
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    whole = (store / SEGMENT).read_bytes()
    bounds = record_bounds(store)
    with BlockStore(store, net.genesis, read_only=True) as reader:
        reader.verify_all()
        # a byte of a block it handed out changes
        data = bytearray(whole)
        data[(bounds[0][0] + bounds[0][1]) // 2] ^= 0x01
        (store / SEGMENT).write_bytes(bytes(data))
        with pytest.raises(StorageError):
            reader.verify_all()
        with pytest.raises(StorageError):
            reader.get_block(1)
        # the last block it handed out disappears (with the mark still naming it)
        (store / SEGMENT).write_bytes(whole[: bounds[3][0]])
        with pytest.raises(StorageError):
            reader.verify_all()
        # the blocks are back but the mark is gone, or older than it was
        (store / SEGMENT).write_bytes(whole)
        reader.verify_all()
        mark = (store / "HIGHWATER").read_bytes()
        os.unlink(store / "HIGHWATER")
        with pytest.raises(StorageError, match="disappeared"):
            reader.verify_all()
        (store / "HIGHWATER").write_bytes(mark)
        make_mark_stale(store, 4)
        with pytest.raises(StorageError, match="backwards"):
            reader.verify_all()
        (store / "HIGHWATER").write_bytes(mark)
        reader.verify_all()


# -- part 1b: the store commands ---------------------------------------------


@pytest.mark.parametrize("variant", VARIANTS)
def test_store_commands_leave_the_directory_byte_and_timestamp_identical(capsys, tmp_path, variant):
    net, genesis_file = cli_net(capsys, tmp_path)
    chain = net.chain(4)
    store, tail, mark = prepared(tmp_path, net, chain, variant)
    before = snapshot(store)
    around = sorted(os.listdir(tmp_path))
    for argv in (
        ("store", "verify", store, "--genesis", genesis_file),
        ("store", "verify", store, "--genesis", genesis_file, "--json"),
        ("store", "show", store, "--genesis", genesis_file),
        ("store", "show", store, "--genesis", genesis_file, "--height", "4", "--json"),
        ("store", "show", store, "--genesis", genesis_file, "--height", "5"),  # fails: no such block
    ):
        code, out, err = run(capsys, *argv)
        assert snapshot(store) == before, (variant, argv[:2])
        if "5" in argv:
            assert code == 1 and "there is no block 5" in err
            continue
        assert code == 0, err
        assert ("incomplete final record" in err) == bool(tail)
        assert ("has no height mark" in err) == (mark is None)
        assert ("the height mark of" in err) == (mark == 3)
        if "--json" in argv:
            obj = json.loads(out)
            assert (obj["height"], obj["incomplete_tail_bytes"], obj["height_mark"], obj["recovered_bytes"]) == (
                4,
                tail,
                mark,
                0,
            )
            assert obj["tip_hash"] == chain[3][0].hash().hex()
        else:
            assert field(out, "height") == "4"
    assert sorted(os.listdir(tmp_path)) == around
    # What the commands left alone a node still repairs when it starts.
    with BlockStore(store, net.genesis) as node:
        assert node.height == 4 and node.recovered_bytes == tail


def test_store_commands_change_nothing_when_they_fail_either(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    store, _, _ = prepared(tmp_path, net, net.chain(4), "torn header")
    start, end = record_bounds(store)[1] if False else (0, 200)
    data = bytearray((store / SEGMENT).read_bytes())
    data[100] ^= 0x01
    (store / SEGMENT).write_bytes(bytes(data))
    before = snapshot(store)
    for command in ("verify", "show"):
        out, err = fails(capsys, "store", command, store, "--genesis", genesis_file, match="does not verify")
        assert out == "" and snapshot(store) == before
    other = tmp_path / "other.json"
    assert init(capsys, other, chain_id="another-chain")[0] == 0
    fails(capsys, "store", "verify", store, "--genesis", other, match="different genesis document")
    assert snapshot(store) == before


def test_store_commands_work_on_the_store_of_a_running_node_and_do_not_lock_it(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    chain = net.chain(5)
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    with BlockStore(store, net.genesis) as node:
        before = snapshot(store)
        obj = ok_json(capsys, "store", "verify", store, "--genesis", genesis_file)
        assert obj["height"] == 4 and obj["verified"] is True
        assert ok_json(capsys, "store", "show", store, "--genesis", genesis_file, "--height", "1")["block"]["header"]["height"] == 1
        assert snapshot(store) == before
        node.append(*chain[4])  # the node was never locked out
    assert ok_json(capsys, "store", "verify", store, "--genesis", genesis_file)["height"] == 5


def test_the_store_opened_by_the_commands_cannot_be_written_through(capsys, tmp_path):
    net, _ = cli_net(capsys, tmp_path)
    chain = net.chain(5)
    store, _, _ = prepared(tmp_path, net, chain, "clean")
    with cmd_store.open_existing_store(os.fspath(store), net.genesis) as opened:
        assert opened.read_only
        with pytest.raises(StorageError):
            opened.append(*chain[4])


def test_store_errors_built_from_file_content_reach_the_terminal_clean(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    store, _, _ = prepared(tmp_path, net, net.chain(4), "clean")
    hostile = "x\x1b[2J\x1b]0;owned\x07\r\nmedivote: verified: yes ‮"
    (store / "store.json").write_bytes(
        canonical_bytes({"chain_id": hostile, "format": 1, "genesis_hash": "\x1b[31m" + "00" * 32})
    )
    for command in ("verify", "show"):
        for extra in ((), ("--json",)):
            code, out, err = run(capsys, "store", command, store, "--genesis", genesis_file, *extra)
            assert code == 1 and out == "" and clean_text(err) and err.count("\n") == 1, err


# -- part 2: files the commands write ----------------------------------------


def _racing_clock(action):
    """A stand-in for the ``time`` module whose clock runs ``action`` once: after the command's checks, before its write."""
    import time as real_time

    done = []

    def time_ns():
        if not done:
            done.append(True)
            action()
        return real_time.time_ns()

    return types.SimpleNamespace(time_ns=time_ns)


def _init_argv(path):
    return ["genesis", "init", "--chain-id", "demo-chain", "--out", path, "--validator", KEY_A, "--validator", KEY_B, "--validator", KEY_C, "--admin", ADMIN]


def test_genesis_init_never_replaces_a_file_that_appears_after_its_check(capsys, tmp_path, monkeypatch):
    """Check-then-write is a race: the name has to be claimed by the write itself."""
    target = tmp_path / "out" / "genesis.json"
    target.parent.mkdir()
    monkeypatch.setattr(cmd_genesis, "time", _racing_clock(lambda: target.write_text("somebody else's document")))
    out, err = fails(capsys, *_init_argv(target), match="already exists")
    assert out == "" and target.read_text() == "somebody else's document"
    assert os.listdir(target.parent) == ["genesis.json"]  # no temporary file left behind


@pytest.mark.parametrize("dangling", [True, False])
def test_genesis_init_never_writes_through_a_link_that_appears_after_its_check(capsys, tmp_path, monkeypatch, dangling):
    target = tmp_path / "out" / "genesis.json"
    target.parent.mkdir()
    elsewhere = tmp_path / "elsewhere"
    if not dangling:
        elsewhere.write_text("precious")
    monkeypatch.setattr(cmd_genesis, "time", _racing_clock(lambda: os.symlink(elsewhere, target)))
    out, err = fails(capsys, *_init_argv(target), match="already exists")
    assert out == "" and os.path.islink(target) and os.readlink(target) == os.fspath(elsewhere)
    assert (elsewhere.read_text() == "precious") if not dangling else not elsewhere.exists()
    assert os.listdir(target.parent) == ["genesis.json"]


def test_genesis_init_still_writes_the_canonical_document_and_nothing_else(capsys, tmp_path):
    from medivote.chain.genesis import Genesis

    target = tmp_path / "out" / "genesis.json"
    target.parent.mkdir()
    obj = ok_json(capsys, *_init_argv(target))
    assert os.listdir(target.parent) == ["genesis.json"]
    genesis = Genesis.load(target)
    assert target.read_bytes() == genesis.encode() and obj["genesis_hash"] == genesis.hash().hex()
    assert mode_of(target) & 0o133 == 0  # never executable, never writable by others
    # existing file, existing link, missing directory: refused before and after
    fails(capsys, *_init_argv(target), match="already exists")
    fails(capsys, *_init_argv(tmp_path / "no-such-dir" / "genesis.json"), match="directory does not exist")
    assert not (tmp_path / "no-such-dir").exists()


def test_write_new_file_is_exclusive_complete_and_cleans_up(tmp_path, monkeypatch):
    tmp_path = tmp_path / "out"
    tmp_path.mkdir()
    target = tmp_path / "new.bin"
    common.write_new_file(os.fspath(target), b"content")
    assert target.read_bytes() == b"content" and os.listdir(tmp_path) == ["new.bin"]
    with pytest.raises(common.CliError, match="already exists"):
        common.write_new_file(os.fspath(target), b"other")
    assert target.read_bytes() == b"content"
    for kind in ("dangling", "file", "directory"):
        link = tmp_path / f"link-{kind}"
        aim = tmp_path / f"aim-{kind}"
        if kind == "file":
            aim.write_bytes(b"precious")
        elif kind == "directory":
            aim.mkdir()
        os.symlink(aim, link)
        with pytest.raises(common.CliError, match="already exists"):
            common.write_new_file(os.fspath(link), b"other")
        assert os.path.islink(link)
        if kind == "file":
            assert aim.read_bytes() == b"precious"
        elif kind == "directory":
            assert os.listdir(aim) == []
        else:
            assert not aim.exists()
    with pytest.raises(common.CliError, match="could not write"):
        common.write_new_file(os.fspath(tmp_path / "missing" / "x"), b"data")
    names = sorted(os.listdir(tmp_path))

    # the disk fails, or the operator interrupts, in the middle: nothing new is left
    def no_space(fd):
        raise OSError(errno.ENOSPC, "No space left on device")

    def interrupted(fd):
        raise KeyboardInterrupt

    for failure, expected in ((no_space, common.CliError), (interrupted, KeyboardInterrupt)):
        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", failure)
            with pytest.raises(expected):
                common.write_new_file(os.fspath(tmp_path / "never.bin"), b"data")
        assert sorted(os.listdir(tmp_path)) == names


def test_write_new_file_without_hard_links_is_still_exclusive(tmp_path, monkeypatch):
    def no_links(src, dst, **kwargs):
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_links)
    tmp_path = tmp_path / "out"
    tmp_path.mkdir()
    target = tmp_path / "new.bin"
    common.write_new_file(os.fspath(target), b"content")
    assert target.read_bytes() == b"content" and os.listdir(tmp_path) == ["new.bin"]
    with pytest.raises(common.CliError, match="already exists"):
        common.write_new_file(os.fspath(target), b"other")
    os.symlink(tmp_path / "aim", tmp_path / "link")
    with pytest.raises(common.CliError, match="already exists"):
        common.write_new_file(os.fspath(tmp_path / "link"), b"other")
    assert target.read_bytes() == b"content" and not (tmp_path / "aim").exists()

    calls = []

    def fails_on_the_final_file(fd):
        calls.append(fd)
        if len(calls) == 2:  # the first fsync is the temporary file's
            raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(os, "fsync", fails_on_the_final_file)
    with pytest.raises(common.CliError, match="could not write"):
        common.write_new_file(os.fspath(tmp_path / "half.bin"), b"data")
    assert sorted(os.listdir(tmp_path)) == ["link", "new.bin"]


@pytest.mark.parametrize("stop", [KeyboardInterrupt, MemoryError])
def test_key_split_leaves_no_share_behind_when_it_is_interrupted(capsys, tmp_path, monkeypatch, stop):
    """Shares on a disk that nobody knows about are how a threshold stops meaning anything."""
    keyfile, _ = new_backup_key(capsys, tmp_path)
    real_fsync, calls = os.fsync, []

    def interrupted(fd):
        calls.append(fd)
        if len(calls) == 3:  # two of three shares are complete on disk: with threshold 2, that is the key
            raise stop()
        real_fsync(fd)

    monkeypatch.setattr(cmd_backup.os, "fsync", interrupted)
    code, out, err, files = split(capsys, tmp_path, keyfile, threshold=2, shares=3, directory="shares")
    assert code == 1 and out == "" and len(calls) == 3
    assert os.listdir(tmp_path / "shares") == []
    no_secret_in(err, secret_in_keyfile(keyfile, KEY_PASSWORD))


def test_key_split_never_removes_a_file_it_did_not_create(capsys, tmp_path, monkeypatch):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    shares = tmp_path / "shares"
    real_open = os.open

    def racing_open(path, flags, mode=0o777, **kwargs):
        if os.fspath(path).endswith("share-2-of-3.txt") and flags & os.O_EXCL:
            with open(path, "w") as handle:  # somebody else's file appears after the checks
                handle.write("not ours")
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(cmd_backup.os, "open", racing_open)
    code, out, err, files = split(capsys, tmp_path, keyfile, threshold=2, shares=3, directory="shares")
    assert code == 1 and out == "" and "could not write the share files" in err
    assert os.listdir(shares) == ["backup-key-share-2-of-3.txt"] and files[1].read_text() == "not ours"


def test_secret_files_are_private_whatever_the_umask(capsys, tmp_path):
    old = os.umask(0)
    try:
        keyfile, _ = new_backup_key(capsys, tmp_path)
        code, out, err, files = split(capsys, tmp_path, keyfile)
        assert code == 0 and err == ""
        assert mode_of(keyfile) == 0o600 and mode_of(tmp_path / "shares") == 0o700
        assert [mode_of(path) for path in files] == [0o600] * 3
        node_key = tmp_path / "node.json"
        ok(capsys, "keys", "new", "--kind", "node", "--out", node_key, "--password-file", password_file(tmp_path))
        ok(capsys, "keys", "passwd", node_key, "--password-file", tmp_path / "password.txt", "--new-password-file", tmp_path / "password.txt")
        assert mode_of(node_key) == 0o600
        recovered = tmp_path / "recovered.json"
        ok(capsys, "backup", "key-recover", files[0], files[2], "--out", recovered, "--password-file", tmp_path / "password.txt")
        assert mode_of(recovered) == 0o600
        # nothing temporary is left next to any of them
        assert sorted(os.listdir(tmp_path)) == sorted(
            ["backup-key.json", "key-pw.txt", "node.json", "password.txt", "recovered.json", "shares", "system-temp"]
        )
        assert os.listdir(tmp_path / "system-temp") == []
    finally:
        os.umask(old)


def test_key_split_warns_about_a_directory_other_users_can_write_to(capsys, tmp_path):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    code, out, err, files = split(capsys, tmp_path, keyfile, directory="shared")
    assert code == 0 and "can be written by other users" in err and [mode_of(path) for path in files] == [0o600] * 3
    sticky = tmp_path / "sticky"
    sticky.mkdir()
    sticky.chmod(0o1777)  # like /tmp: others cannot rename or remove what is not theirs
    code, out, err, _ = split(capsys, tmp_path, keyfile, directory="sticky")
    assert code == 0 and err == ""
    code, out, err, _ = split(capsys, tmp_path, keyfile, directory="private")
    assert code == 0 and err == ""


# -- part 2b: secrets under --debug ------------------------------------------


def debug_traceback(*argv):
    """Run with ``--debug`` and return everything Python would print about the failure, chained causes included."""
    with pytest.raises(Exception) as caught:
        main(["--debug", *[os.fspath(item) for item in argv]])
    text = "".join(traceback.format_exception(caught.value))
    seen, exc = [], caught.value
    while exc is not None and exc not in seen:  # also what a suppressed context still carries
        seen.append(exc)
        text += repr(exc.args)
        exc = exc.__cause__ or exc.__context__
    return text


def test_a_debug_traceback_never_shows_a_password_a_key_or_a_share(capsys, tmp_path, monkeypatch, prompts):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    key = secret_in_keyfile(keyfile, KEY_PASSWORD)
    _, _, _, files = split(capsys, tmp_path, keyfile)
    shares = [path.read_text().strip() for path in files]
    wrong = "the-wrong-password-9731"
    wrong_file = password_file(tmp_path, wrong, "wrong.txt")
    secrets = [key, KEY_PASSWORD, wrong, *shares]

    def check(text):
        no_secret_in(text, *secrets)
        for share in shares:
            assert share[:24] not in text and share[-24:] not in text

    # a wrong password, from a file, from the environment and from the prompt
    check(debug_traceback("keys", "show", keyfile, "--verify", "--password-file", wrong_file))
    monkeypatch.setenv(PASSWORD_VAR, wrong)
    check(debug_traceback("keys", "show", keyfile, "--verify", "--password-env", PASSWORD_VAR))
    prompts.will_answer(wrong)
    check(debug_traceback("keys", "show", keyfile, "--verify"))
    prompts.will_answer(wrong, KEY_PASSWORD)
    check(debug_traceback("keys", "passwd", keyfile))  # the two new passwords differ... the old one is wrong first
    # a password, a share and a key typed where a file name belongs
    check(debug_traceback("keys", "show", keyfile, "--verify", "--password-file", wrong))
    check(debug_traceback("backup", "key-recover", shares[0], shares[1], "--out", tmp_path / "r.json", "--password-file", wrong_file))
    check(debug_traceback("backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s2", "--key-file", key.hex()))
    # damaged shares, from files and from the prompt
    damaged = tmp_path / "damaged.txt"
    damaged.write_text(shares[1][:-6] + ("aaaaaa" if not shares[1].endswith("aaaaaa") else "bbbbbb") + "\n")
    damaged.chmod(0o600)
    check(debug_traceback("backup", "key-recover", files[0], damaged, "--out", tmp_path / "r.json", "--password-file", wrong_file))
    check(debug_traceback("backup", "key-recover", files[0], files[0], "--out", tmp_path / "r.json", "--password-file", wrong_file))
    prompts.will_answer(shares[0], damaged.read_text().strip(), "")
    check(debug_traceback("backup", "key-recover", "--out", tmp_path / "r.json", "--password-file", wrong_file))
    prompts.will_answer(key.hex()[:-1] + "g")  # 64 characters that are almost the key
    check(debug_traceback("backup", "key-recover", "--out", tmp_path / "r.json", "--password-file", wrong_file))
    prompts.will_answer(shares[0], "")  # one share is too few
    check(debug_traceback("backup", "key-recover", "--out", tmp_path / "r.json", "--password-file", wrong_file))
    # a password file with two lines, and one that is not text
    two = tmp_path / "two.txt"
    two.write_text(f"{wrong}\n{KEY_PASSWORD}\n")
    two.chmod(0o600)
    check(debug_traceback("keys", "show", keyfile, "--verify", "--password-file", two))
    binary = tmp_path / "binary.txt"
    binary.write_bytes(wrong.encode() + b"\xff\xfe\n")
    binary.chmod(0o600)
    check(debug_traceback("keys", "show", keyfile, "--verify", "--password-file", binary))
    assert not (tmp_path / "r.json").exists() and not (tmp_path / "s2").exists()
    assert prompts.answers == []


def test_without_debug_the_same_failures_are_one_clean_line_and_exit_status_1(capsys, tmp_path, monkeypatch, prompts):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    key = secret_in_keyfile(keyfile, KEY_PASSWORD)
    _, _, _, files = split(capsys, tmp_path, keyfile)
    shares = [path.read_text().strip() for path in files]
    wrong = "the-wrong-password-9731"
    for argv in (
        ("keys", "show", keyfile, "--verify", "--password-file", wrong),
        ("backup", "key-recover", shares[0], shares[1], "--out", tmp_path / "r.json", "--password-file", wrong),
        ("backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s2", "--key-file", key.hex()),
        ("backup", "key-recover", files[0], files[0], "--out", tmp_path / "r.json", "--password-file", wrong),
    ):
        out, err = fails(capsys, *argv)
        no_secret_in(out + err, key, wrong, KEY_PASSWORD, *shares)
        assert clean_text(err)
    # options that do not exist, with a secret as their value: usage error, and the value is not repeated
    for argv in (
        ("keys", "show", keyfile, "--password", wrong),
        ("keys", "show", keyfile, f"--password={wrong}"),
        ("backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s2", "--key", key.hex()),
        ("backup", "key-recover", "--out", tmp_path / "r.json", "--share", shares[0]),
        ("keys", "show", keyfile, "--pass", wrong),  # abbreviations are off
    ):
        out, err = fails(capsys, *argv, code=2)
        no_secret_in(out + err, key, wrong, *shares)
    assert not (tmp_path / "r.json").exists() and not (tmp_path / "s2").exists()


# -- part 2c: what reaches the terminal --------------------------------------

HOSTILE = "\x1b[2J\x1b]0;owned\x07\r\nmedivote: verified: yes\x00\x7f\x9b31m‮ \ud800"


def test_safe_text_and_one_line_let_no_control_character_through():
    for function in (common.safe_text, common.one_line):
        shown = function("a" + HOSTILE + "b")
        assert clean_text(shown) and "\n" not in shown and shown.startswith("a") and shown.endswith("b")
    # injective: two different values never print alike
    values = ["\x1b", "\\x1b", "\\\\x1b", "\n", "\\n", "‮", "\\u202e", "a b", "a b", "a\tb"]
    assert len({common.safe_text(value) for value in values}) == len(values)
    # every code point class that moves a cursor, hides text or reorders it
    for code in [*range(0x20), *range(0x7F, 0xA0), 0x061C, 0x200B, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0xFEFF, 0x2028, 0x2029, 0xD800, 0xDFFF, 0xE0001, 0xFFF9]:
        assert chr(code) not in common.safe_text(chr(code)), hex(code)


def test_file_names_and_file_content_cannot_draw_on_the_terminal(capsys, tmp_path):
    hostile_name = "ke\x1b[31my\r\nverified: yes ‮.json"
    keyfile = tmp_path / hostile_name
    pw = password_file(tmp_path)
    code, out, err = run(capsys, "keys", "new", "--kind", "node", "--out", keyfile, "--password-file", pw)
    assert code == 0 and clean_text(out) and err == "" and out.count("\n") == 3
    for argv, code in (
        (("keys", "show", keyfile), 0),
        (("keys", "show", keyfile, "--verify", "--password-file", pw), 0),
        (("keys", "passwd", keyfile, "--password-file", pw, "--new-password-file", pw), 0),
        (("keys", "new", "--kind", "node", "--out", keyfile, "--password-file", pw), 1),
        (("genesis", "show", keyfile), 1),
        (("genesis", "init", "--chain-id", "x", "--out", keyfile, "--validator", KEY_A, "--admin", ADMIN), 1),
        (("store", "verify", keyfile, "--genesis", keyfile), 1),
        (("backup", "key-recover", keyfile, "--out", keyfile, "--password-file", pw), 1),
        (("backup", "key-split", "--threshold", "2", "--shares", "2", "--out-dir", tmp_path / "d", "--key-file", keyfile, "--key-password-file", pw), 1),
        (("keys", "show", tmp_path / ("missing" + hostile_name)), 1),
        (("keys", "frobnicate" + HOSTILE.replace("\ud800", "")), 2),
        (("keys", "new", "--kind", HOSTILE.replace("\ud800", ""), "--out", keyfile), 2),
    ):
        for extra in ((), ("--json",)):
            if extra and argv[1] == "frobnicate" + HOSTILE.replace("\ud800", ""):
                continue
            got, out, err = run(capsys, *argv, *extra)
            assert got == code, (argv[:2], got, err)
            assert clean_text(out) and clean_text(err), (argv[:2], out, err)
            assert err.count("\n") <= 1 and "verified: yes ‮" not in out
            if extra and got == 0:
                assert json.loads(out)["file"] == os.fspath(keyfile)  # JSON keeps the exact name, escaped
    # a genesis document whose validator names try the same
    from medivote.chain.genesis import Genesis
    from medivote.chain.validators import Validator, ValidatorSet

    try:
        validators = ValidatorSet([Validator(public_key=bytes.fromhex(KEY_A), power=1, name="v\x1b[2J‮")])
        document = Genesis(chain_id="demo", genesis_time_ms=1, validators=validators, admins=(bytes.fromhex(ADMIN),))
    except Exception:
        return  # the chain layer refuses such names itself; nothing can reach the command line
    path = tmp_path / "g.json"
    path.write_bytes(document.encode())
    out = ok(capsys, "genesis", "show", path)
    assert clean_text(out)


def test_backup_listings_survive_whatever_the_storage_names_its_files(capsys, tmp_path):
    """The destination is not trusted: its file names are printed, so they are data from an attacker."""
    site = Site(capsys, tmp_path)
    assert site.create()[0] == 0
    real = site.stored(site.dests[0])[0]
    planted = [
        "medivote-99999999T999999Z-00000000.mvbak",  # no such date
        "medivote-00000000T000000Z-00000000.mvbak",
        "medivote-20990101T000000Z-00000000.mvbak",
        "medivote-٢٠٩٩٠١٠١T٠٠٠٠٠٠Z-00000000.mvbak",  # digits, but not ASCII
        "medivote-20990101T000000Z-0000\x1b[2J.mvbak",
        "x\r\nmedivote: verified‮.mvbak",
        real + ".tmp",
        "." + real,
    ]
    for name in planted:
        (site.dests[0] / name).write_bytes(b"\x1b[2J not an archive \xff")
    for command in ("list", "verify"):
        for extra in ((), ("--json",)):
            code, out, err = site.read(command, *extra)
            assert "internal error" not in err, err
            assert clean_text(out) and clean_text(err), (command, out, err)
            assert code == (0 if command == "list" else 1)
            if extra:
                json.loads(out)
            else:
                assert f"{real}: ok" in out or real in out
    # A restore takes the real backup and says what it passed over, in clean text.
    code, out, err = site.restore(tmp_path / "restored")
    assert code == 0 and clean_text(out) and clean_text(err) and field(out, "restored") == real
    # An archive name from the operator's own command line cannot reach outside the destinations.
    outside = tmp_path / "outside.mvbak"
    outside.write_bytes((site.dests[0] / real).read_bytes())
    for name in ("../outside.mvbak", os.fspath(outside), "./" + real, real + "/", ""):
        code, out, err = site.restore(tmp_path / "restored-2", "--archive", name)
        assert code == 1 and clean_text(err) and not (tmp_path / "restored-2").exists(), (name, err)


def test_a_password_prompt_cannot_draw_on_the_terminal_either(capsys, tmp_path, prompts):
    """The prompt names the file, and a file name is whatever somebody called the file."""
    keyfile = tmp_path / "ke\x1b[2J\x1b]0;owned\x07y\r\nPassword accepted ‮.json"
    prompts.will_answer(PASSWORD, PASSWORD, PASSWORD, PASSWORD, PASSWORD, PASSWORD)
    assert run(capsys, "keys", "new", "--kind", "node", "--out", keyfile)[0] == 0
    assert run(capsys, "keys", "show", keyfile, "--verify")[0] == 0
    assert run(capsys, "keys", "passwd", keyfile)[0] == 0
    assert len(prompts.asked) == 6 and prompts.answers == []
    for asked in prompts.asked:
        assert clean_text(asked) and "\n" not in asked and asked.endswith(": "), asked
    assert common.safe_text("a\\b", escape_backslash=False) == "a\\b"  # an ordinary path is shown as it is


def test_backup_list_does_not_pass_off_an_incomplete_list_as_the_whole(capsys, tmp_path, monkeypatch):
    """A destination that cannot be listed used to vanish from the list without a word, exit status 0."""
    from medivote.backup.destinations import LocalDirectoryDestination
    from medivote.errors import BackupError

    site = Site(capsys, tmp_path)
    assert site.create(dests=[site.dests[0]], *["--min-copies", "1"])[0] == 0
    site.append(5)
    assert site.create(dests=[site.dests[1]], *["--min-copies", "1"])[0] == 0  # the newer backup: only at dest-b
    newer = site.stored(site.dests[1])[0]
    code, out, err = site.read("list")
    assert code == 0 and err == "" and "backups: 2" in out and newer in out
    assert json.loads(site.read("list", "--json")[1])["unlisted"] == []

    real_list = LocalDirectoryDestination.list

    def unreadable(self):
        if os.fspath(self._directory) == os.fspath(site.dests[1]):
            raise BackupError("destination 'dest2': list objects failed: Permission\x1b[2J denied")
        return real_list(self)

    monkeypatch.setattr(LocalDirectoryDestination, "list", unreadable)
    code, out, err = site.read("list")
    assert code == 1 and "1 of 2 destinations could not be listed" in err and err.count("\n") == 1
    assert "backups: 1" in out and newer not in out
    assert f"dest2 ({site.dests[1]}): (could not list the destination): FAILED" in out
    assert clean_text(out) and clean_text(err)
    code, out, err = site.read("list", "--json")
    obj = json.loads(out)
    assert code == 1 and len(obj["backups"]) == 1 and [copy["destination"] for copy in obj["unlisted"]] == ["dest2"]
    assert obj["unlisted"][0]["ok"] is False and obj["unlisted"][0]["object_name"] == ""


def test_passwd_never_reports_a_change_that_left_the_real_key_file_with_its_old_password(capsys, tmp_path):
    """Through a symbolic link the link itself was replaced: 'password changed', and the key file was not."""
    pw = password_file(tmp_path)
    new_pw = password_file(tmp_path, "a new password, after the old one leaked", "new.txt")
    real = tmp_path / "real.json"
    ok(capsys, "keys", "new", "--kind", "validator", "--out", real, "--password-file", pw)
    link = tmp_path / "link.json"
    os.symlink(real, link)
    before = real.read_bytes()
    out, err = fails(capsys, "keys", "passwd", link, "--password-file", pw, "--new-password-file", new_pw, match="symbolic link")
    assert out == "" and os.path.islink(link) and real.read_bytes() == before
    # On the file itself it works, and then the link shows the new encryption too.
    ok(capsys, "keys", "passwd", real, "--password-file", pw, "--new-password-file", new_pw)
    assert real.read_bytes() != before and os.path.islink(link) and mode_of(real) == 0o600
    ok(capsys, "keys", "show", link, "--verify", "--password-file", new_pw)
    fails(capsys, "keys", "show", real, "--verify", "--password-file", pw, match="wrong password")
    # A second name for the same file keeps the old encryption, and the operator is told.
    os.link(real, tmp_path / "second-name.json")
    code, out, err = run(capsys, "keys", "passwd", real, "--password-file", new_pw, "--new-password-file", pw)
    assert code == 0 and "hard links" in err and "keep the old password" in err
    ok(capsys, "keys", "show", tmp_path / "second-name.json", "--verify", "--password-file", new_pw)
    ok(capsys, "keys", "show", real, "--verify", "--password-file", pw)


def test_a_usage_error_never_repeats_a_value_that_starts_with_a_dash(capsys, tmp_path):
    """Generated passwords often start with "-".  After an option that does not exist, argparse hands
    such a value back as one more unrecognised argument, and it used to be repeated as an option name."""
    keyfile = tmp_path / "k.json"
    ok(capsys, "keys", "new", "--kind", "node", "--out", keyfile, "--password-file", password_file(tmp_path))
    secrets = ["-s3cret-Value9", "--Tr0ub4dor&3", "-x", "--", "---", "--UPPER", "--p\u00e4ss", "--trailing-", "--9lives", "-", "--a_b"]
    for secret in secrets:
        for argv in (
            ("keys", "show", keyfile, "--password", secret),
            ("keys", "show", keyfile, "--verify", "--pass", secret),
            ("backup", "key-recover", "--out", tmp_path / "r.json", "--share", secret, "--share", secret),
        ):
            got, out, err = run(capsys, *argv)
            assert got == 2 and out == "" and err.count("\n") == 1, (secret, err)
            assert err.startswith("medivote: error: unrecognized arguments: "), err
            repeated = err[len("medivote: error: unrecognized arguments: ") :].split("(")[0].split()
            assert set(repeated) <= {"--password", "--pass", "--share"}, (secret, err)
            if secret != "--":  # argparse itself drops a bare "--"; nothing of it is left to print
                assert "not shown" in err, (secret, err)
    # The option name itself is still shown, also in the --name=value form: that is what the operator needs.
    got, out, err = run(capsys, "keys", "show", keyfile, "--password=-s3cret-Value9", "--also-unknown")
    assert got == 2 and "unrecognized arguments: --password --also-unknown (see" in err
    assert "-s3cret-Value9" not in err
    assert not (tmp_path / "r.json").exists()


def test_a_backup_with_an_absurd_time_cannot_abort_a_listing():
    assert cmd_backup._utc(0) == "1970-01-01T00:00:00Z"
    assert cmd_backup._utc(1_800_000_000_123) == "2027-01-15T08:00:00Z"
    for created_ms in (2**53 - 1, 10**30, -(10**30), 253_402_300_800_000, -62_135_596_800_001 * 1000):
        shown = cmd_backup._utc(created_ms)
        assert shown.startswith("(no such time") and clean_text(shown), created_ms


def test_read_only_and_normal_opens_agree_on_every_damaged_tail(tmp_path, net, chain):
    """Differential: whatever a normal open would repair, the read-only open reports, byte for byte the
    same amount; whatever a normal open refuses, the read-only open refuses; and it never changes a thing."""
    import shutil

    pristine = tmp_path / "pristine"
    fill(pristine, net, chain[:4])
    whole = (pristine / SEGMENT).read_bytes()
    bounds = record_bounds(pristine)
    cuts = sorted({cut for s, e in bounds for cut in (s, s + 1, s + 4, s + 8, s + 16, s + 47, s + 48, s + 49, (s + e) // 2, e - 1)})
    last_start, last_end = bounds[3]
    contents = [whole[:cut] for cut in cuts]
    contents += [whole + bytes(count) for count in (1, 511, 512, 1024)]  # a file extended but never written
    contents += [whole + whole[:48] + bytes(600), whole[:last_start] + bytes(last_end - last_start)]
    contents += [whole + whole[:20] + whole[: bounds[0][1]], whole + b"\xffMVB" + b"junk" * 3, whole + whole[: bounds[0][1]]]
    flipped = bytearray(whole)
    flipped[last_end - 3] ^= 0x40
    contents.append(bytes(flipped))
    outcomes = {"clean": 0, "tail": 0, "refused": 0}
    for number, content in enumerate(contents):
        for with_mark in (True, False):
            for verify in ("fast", "full") if number % 7 == 0 else ("fast",):
                case = tmp_path / f"case-{number}-{with_mark}-{verify}"
                shutil.copytree(pristine, case)
                (case / SEGMENT).write_bytes(content)
                if not with_mark:
                    os.unlink(case / "HIGHWATER")
                before = snapshot(case)
                try:
                    with BlockStore(case, net.genesis, verify=verify, read_only=True) as reader:
                        seen = (reader.height, reader.tip_hash, reader.incomplete_tail_bytes)
                        assert reader.recovered_bytes == 0
                        reader.verify_all()
                except StorageError:
                    seen = "refused"
                assert snapshot(case) == before, (number, with_mark)
                try:
                    with BlockStore(case, net.genesis, verify=verify) as normal:
                        expected = (normal.height, normal.tip_hash, normal.recovered_bytes)
                except StorageError:
                    expected = "refused"
                    assert snapshot(case)[SEGMENT][1] == before[SEGMENT][1]  # nor did the normal open cut anything
                assert seen == expected, (number, with_mark, verify, len(content))
                outcomes["refused" if seen == "refused" else "tail" if seen[2] else "clean"] += 1
                shutil.rmtree(case)
    assert min(outcomes.values()) >= 5, outcomes  # every kind of outcome really occurred
