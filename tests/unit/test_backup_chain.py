"""Backups of a node: the copy is consistent, the restore re-verifies the whole chain.

Every file and directory lives under pytest's ``tmp_path``.
"""
import base64
import itertools
import json
import os
import shutil
import tempfile

import pytest

from medivote.backup import chain as chain_module
from medivote.backup.chain import (
    BLOCK_STORE_DIR,
    GENESIS_FILE,
    ChainCheck,
    NodeBackupReport,
    NodeRestoreReport,
    backup_node,
    check_restored_chain,
    generate_backup_key,
    recover_backup_key,
    restore_node,
    split_backup_key,
)
from medivote.backup.destinations import LocalDirectoryDestination
from medivote.backup.manager import BackupFailed, BackupManager
from medivote.backup.secretshare import share_to_text, split_secret
from medivote.chain.consensus.signguard import RESTORE_MARKER_FILE
from medivote.chain.store import BlockStore
from medivote.crypto import keystore
from medivote.errors import BackupError, StorageError

from .test_backup_manager import HOUR, KEY, MONDAY, SIGNER, TRUSTED, FakeClock, Wrapped, flip, tree_of
from .test_block import GENESIS_TIME, Net
from .test_store import SEGMENT, fill, record_bounds, record_for, two_per_segment, write_store

SEGMENT_2 = "blocks-000002.seg"
SEGMENT_3 = "blocks-000003.seg"
PASSWORD = "correct horse battery staple"
VALIDATOR_SECRET = bytes(range(100, 132))
RAW = bytes(range(7, 39))  # stands in for a private key that was left lying around
WORDS = "ocean ladder velvet copper window breeze garden marble silver candle forest meadow"
PEM = (
    b"-----BEGIN " + b"PRIVATE KEY-----\n"
    + base64.b64encode(b"not a real key, only a test fixture")
    + b"\n-----END " + b"PRIVATE KEY-----\n"
)


@pytest.fixture(scope="module")
def net():
    return Net()


@pytest.fixture(scope="module")
def chain(net):
    return net.chain(8)


@pytest.fixture(autouse=True)
def system_temp_under_tmp_path(tmp_path, monkeypatch):
    """Whatever falls back to the system temporary directory still lands inside tmp_path."""
    (tmp_path / "system-temp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "system-temp"))


class Node:
    """A node's data directory, three backup destinations and a clock, all under tmp_path."""

    def __init__(self, tmp_path, net, chain, blocks=6):
        self.tmp = tmp_path
        self.net = net
        self.chain = chain
        self.data = tmp_path / "node"
        self.store = self.data / BLOCK_STORE_DIR
        self.work = tmp_path / "work"
        self.scratch = tmp_path / "scratch"
        self.system_temp = tmp_path / "system-temp"
        for directory in (self.data, self.work, self.scratch):
            directory.mkdir()
        self.options = dict(segment_bytes=two_per_segment(chain))
        fill(self.store, net, chain[:blocks], **self.options)
        net.genesis.save(self.data / GENESIS_FILE)
        (self.data / "config.json").write_bytes(b'{"listen":"0.0.0.0:26656","seed_nodes":["10.0.0.1:26656"]}')
        (self.data / "keys").mkdir()
        self.keyfile = keystore.encrypt_key(VALIDATOR_SECRET, PASSWORD, kind="validator", scrypt_n=2**10)
        keystore.save_keyfile(self.data / "keys" / "validator.json", self.keyfile)
        self.directories = {}
        self.destinations = []
        for name in "abc":
            self.directories[name] = tmp_path / f"dest-{name}"
            self.directories[name].mkdir()
            self.destinations.append(Wrapped(LocalDirectoryDestination(name, self.directories[name]), self.scratch))
        self.a, self.b, self.c = self.destinations
        self.clock = FakeClock(MONDAY)

    def manager(self, **overrides):
        arguments = dict(
            destinations=self.destinations,
            key=KEY,
            signer=SIGNER,
            trusted_signers=TRUSTED,
            clock=self.clock,
            work_dir=self.work,
        )
        arguments.update(overrides)
        return BackupManager(**arguments)

    def append(self, *heights):
        with BlockStore(self.store, self.net.genesis, **self.options) as store:
            for height in heights:
                store.append(*self.chain[height - 1])

    def tip(self, height):
        return self.chain[height - 1][0].hash()

    def stored(self, name):
        return sorted(os.listdir(self.directories[name]))

    def all_stored(self):
        return sorted(set().union(*(self.stored(name) for name in "abc")))

    def remove_everywhere(self, object_name):
        for directory in self.directories.values():
            (directory / object_name).unlink()

    def assert_no_litter(self):
        assert os.listdir(self.work) == [] and os.listdir(self.system_temp) == []


@pytest.fixture
def node(tmp_path, net, chain):
    return Node(tmp_path, net, chain)


def without_marker(tree):
    """A restored directory is the backed-up one plus a restore marker (added by the security
    review: sign guards in a restored directory must not sign until the operator allows it)."""
    tree = dict(tree)
    assert RESTORE_MARKER_FILE in tree
    del tree[RESTORE_MARKER_FILE]
    return tree


def segments_in(directory):
    return sorted(path.name for path in directory.glob("*.seg"))


# -- the honest path ---------------------------------------------------------


def test_three_destinations_destroy_the_node_restore_the_same_tip(tmp_path, net, chain, node):
    before = tree_of(node.data)
    assert segments_in(node.store) == [SEGMENT, SEGMENT_2, SEGMENT_3]  # several blocks in several files
    report = backup_node(node.manager(), node.data, label="nightly")
    assert isinstance(report, NodeBackupReport) and report.ok and report.required_copies == 2
    assert report.chain == ChainCheck(6, node.tip(6), 0)
    assert [(copy.destination, copy.ok) for copy in report.copies] == [("a", True), ("b", True), ("c", True)]
    assert report.info.label == "nightly" and report.info.created_ms == MONDAY
    assert report.key_files == ("keys/validator.json",) and report.excluded == ()
    assert all(node.stored(name) == [report.object_name] for name in "abc")
    assert tree_of(node.data) == before  # the data directory is only read
    node.assert_no_litter()

    shutil.rmtree(node.data)
    restored = tmp_path / "restored"
    result = restore_node(node.manager(), restored, net.genesis)
    assert isinstance(result, NodeRestoreReport)
    assert result.chain == report.chain and result.object_name == report.object_name
    assert result.destination == "a" and result.failures == () and result.info == report.info
    assert without_marker(tree_of(restored)) == before
    kind, secret = keystore.decrypt_key(keystore.load_keyfile(restored / "keys" / "validator.json"), PASSWORD)
    assert (kind, secret) == ("validator", VALIDATOR_SECRET)
    with BlockStore(restored / BLOCK_STORE_DIR, net.genesis, **node.options) as store:
        assert store.height == 6 and store.tip_hash == node.tip(6)
        store.append(*chain[6])  # and the restored node carries on from there
        assert store.height == 7
    node.assert_no_litter()


def test_the_data_directory_may_be_the_store_itself_or_keep_it_somewhere_else(tmp_path, net, chain, node):
    bare = tmp_path / "bare"
    fill(bare, net, chain[:3])
    report = backup_node(node.manager(), bare, genesis=net.genesis, store_dir="")
    assert report.chain == ChainCheck(3, node.tip(3), 0)
    assert restore_node(node.manager(), tmp_path / "r1", net.genesis, store_dir="").chain == report.chain
    assert check_restored_chain(tmp_path / "r1", net.genesis, store_dir=".").height == 3

    nested = tmp_path / "nested"
    fill(nested / "chain" / "db", net, chain[:5])
    node.clock.now += HOUR
    report = backup_node(node.manager(), nested, genesis=net.genesis, store_dir="chain/db")
    assert report.chain.height == 5
    result = restore_node(node.manager(), tmp_path / "r2", net.genesis, store_dir="chain/db")
    assert result.chain == ChainCheck(5, node.tip(5), 0) and result.object_name == report.object_name
    # With the wrong idea of where the store is, neither backup is taken for a chain.
    with pytest.raises(BackupError, match="no block store directory"):
        restore_node(node.manager(), tmp_path / "r3", net.genesis)
    assert not (tmp_path / "r3").exists()
    with pytest.raises(BackupError, match="no block store directory"):
        backup_node(node.manager(), nested, genesis=net.genesis)


def test_an_empty_chain_backs_up_and_restores_as_height_zero(tmp_path, net, chain):
    node = Node(tmp_path, net, chain, blocks=0)
    assert backup_node(node.manager(), node.data).chain == ChainCheck(0, net.genesis.hash(), 0)
    assert restore_node(node.manager(), tmp_path / "restored", net.genesis, min_height=0).chain.height == 0


def test_a_named_backup_is_restored_and_checked(tmp_path, net, node):
    older = backup_node(node.manager(), node.data)
    node.append(7, 8)
    node.clock.now += HOUR
    newer = backup_node(node.manager(), node.data)
    assert (older.chain.height, newer.chain.height) == (6, 8)
    result = restore_node(node.manager(), tmp_path / "old", net.genesis, archive_name=older.object_name)
    assert result.object_name == older.object_name and result.chain == ChainCheck(6, node.tip(6), 0)
    with pytest.raises(BackupError, match="rollback refused: this backup ends at height 6"):
        restore_node(node.manager(), tmp_path / "no", net.genesis, archive_name=older.object_name, min_height=7)
    assert not (tmp_path / "no").exists()
    assert restore_node(node.manager(), tmp_path / "new", net.genesis).chain == ChainCheck(8, node.tip(8), 0)


# -- damage ------------------------------------------------------------------


@pytest.mark.parametrize("where", ["first segment", "last record"])
def test_a_store_with_a_flipped_byte_is_never_reported_as_a_good_backup(node, where):
    segment = SEGMENT if where == "first segment" else SEGMENT_3
    start, end = record_bounds(node.store, segment)[-1]
    flip(node.store / segment, (start + end) // 2)
    before = tree_of(node.data)
    with pytest.raises(BackupError, match="does not verify"):
        backup_node(node.manager(), node.data)
    assert node.all_stored() == []  # refused before anything was archived
    assert tree_of(node.data) == before
    node.assert_no_litter()


def test_a_backup_with_a_flipped_byte_in_its_store_is_refused_at_restore_and_an_older_backup_is_used(
    tmp_path, net, chain
):
    node = Node(tmp_path, net, chain, blocks=4)
    manager = node.manager()
    good = backup_node(manager, node.data)
    node.append(5, 6)
    start, end = record_bounds(node.store, SEGMENT_3)[0]
    flip(node.store / SEGMENT_3, (start + end) // 2)
    node.clock.now += HOUR
    bad = manager.backup(node.data)  # the plain manager archives and signs whatever it is given
    assert bad.ok and bad.object_name > good.object_name

    restored = tmp_path / "restored"
    result = restore_node(node.manager(), restored, net.genesis)
    assert result.object_name == good.object_name
    assert result.chain == ChainCheck(4, node.tip(4), 0)
    assert [(failure.object_name, failure.ok) for failure in result.failures] == [(bad.object_name, False)]
    assert "post-restore check rejected it" in result.failures[0].error
    assert "does not verify" in result.failures[0].error
    with BlockStore(restored / BLOCK_STORE_DIR, net.genesis, **node.options) as store:
        assert store.height == 4
    node.assert_no_litter()

    # With nothing older to fall back to, nothing is restored at all.
    node.remove_everywhere(good.object_name)
    with pytest.raises(BackupError, match="post-restore check rejected") as caught:
        restore_node(node.manager(), tmp_path / "nothing", net.genesis)
    assert "does not verify" in str(caught.value)
    assert not (tmp_path / "nothing").exists()
    node.assert_no_litter()


def test_a_damaged_copy_of_the_archive_is_passed_over_for_another_copy(tmp_path, net, node):
    report = backup_node(node.manager(), node.data)
    flip(node.directories["a"] / report.object_name)
    node.b.fail.add("get")
    result = restore_node(node.manager(), tmp_path / "restored", net.genesis, min_height=6)
    assert result.destination == "c" and result.chain == ChainCheck(6, node.tip(6), 0)
    assert [(failure.destination, failure.object_name) for failure in result.failures] == [
        ("a", report.object_name),
        ("b", report.object_name),
    ]
    node.assert_no_litter()


def test_a_backup_of_another_chain_is_not_restored(tmp_path, net, node):
    backup_node(node.manager(), node.data)
    other = Net()
    with pytest.raises(BackupError, match="post-restore check rejected"):
        restore_node(node.manager(), tmp_path / "restored", other.genesis)
    assert not (tmp_path / "restored").exists()
    node.assert_no_litter()


# -- rollback protection -----------------------------------------------------


def test_rollback_protection(tmp_path, net, chain):
    node = Node(tmp_path, net, chain, blocks=4)
    older = backup_node(node.manager(), node.data)
    node.append(5, 6)
    node.clock.now += HOUR
    newer = backup_node(node.manager(), node.data)

    result = restore_node(node.manager(), tmp_path / "exact", net.genesis, min_height=6)
    assert result.object_name == newer.object_name and result.chain.height == 6

    with pytest.raises(BackupError, match="rollback refused: this backup ends at height 6, below the required") as caught:
        restore_node(node.manager(), tmp_path / "ahead", net.genesis, min_height=7)
    assert "no other backup could be restored either" in str(caught.value)
    assert not (tmp_path / "ahead").exists()

    # Storage that withholds the newer backup offers an old state of the chain as the newest there is.
    node.remove_everywhere(newer.object_name)
    with pytest.raises(BackupError, match="rollback refused: this backup ends at height 4"):
        restore_node(node.manager(), tmp_path / "withheld", net.genesis, min_height=6)
    assert not (tmp_path / "withheld").exists()
    node.assert_no_litter()
    # Without a minimum there is nothing to tell the two cases apart, which is why the parameter exists.
    result = restore_node(node.manager(), tmp_path / "unprotected", net.genesis)
    assert result.object_name == older.object_name and result.chain.height == 4


def test_a_backup_below_the_minimum_is_passed_over_like_any_other_bad_backup(tmp_path, net, chain):
    """Not the usual order of things, but the rule is per backup: newest acceptable wins."""
    node = Node(tmp_path, net, chain, blocks=6)
    tall = backup_node(node.manager(), node.data)
    (tmp_path / "second").mkdir()
    short = Node(tmp_path / "second", net, chain, blocks=3)
    node.clock.now += HOUR
    low = backup_node(node.manager(), short.data)
    result = restore_node(node.manager(), tmp_path / "restored", net.genesis, min_height=5)
    assert result.object_name == tall.object_name and result.chain.height == 6
    assert [failure.object_name for failure in result.failures] == [low.object_name]
    assert "rollback refused" in result.failures[0].error


@pytest.mark.parametrize("bad", [-1, True, "6", 6.0])
def test_min_height_must_be_a_height(tmp_path, net, node, bad):
    backup_node(node.manager(), node.data)
    with pytest.raises(BackupError, match="min_height"):
        restore_node(node.manager(), tmp_path / "restored", net.genesis, min_height=bad)
    assert not (tmp_path / "restored").exists()


# -- backing up a node that is running ---------------------------------------


def test_backing_up_while_the_node_appends_gives_a_restorable_prefix(tmp_path, net, chain, monkeypatch):
    node = Node(tmp_path, net, chain, blocks=3)
    assert segments_in(node.store) == [SEGMENT, SEGMENT_2]
    live = BlockStore(node.store, net.genesis, **node.options)  # the running node holds its store open
    waiting = list(chain[3:7])
    copied = []
    real_copy = chain_module._copy_file

    def copy_while_the_node_works(source_dir_fd, name, target_dir_fd, relpath, **options):
        if relpath.startswith("blocks/") and waiting:
            live.append(*waiting.pop(0))  # between the listing of the directory and each read of a file
        copied.append(relpath)
        return real_copy(source_dir_fd, name, target_dir_fd, relpath, **options)

    monkeypatch.setattr(chain_module, "_copy_file", copy_while_the_node_works)
    try:
        report = backup_node(node.manager(), node.data)
        assert live.height == 7 and waiting == []
    finally:
        live.close()
    assert segments_in(node.store) == [SEGMENT, SEGMENT_2, SEGMENT_3, "blocks-000004.seg"]
    # Block 4 went into the second file before that file was read; the files made later were never listed.
    assert [name for name in copied if name.endswith(".seg")] == ["blocks/" + SEGMENT, "blocks/" + SEGMENT_2]
    assert report.chain == ChainCheck(4, node.tip(4), 0)

    restored = tmp_path / "restored"
    result = restore_node(node.manager(), restored, net.genesis)
    assert result.chain == report.chain
    assert segments_in(restored / BLOCK_STORE_DIR) == [SEGMENT, SEGMENT_2]
    with BlockStore(restored / BLOCK_STORE_DIR, net.genesis, **node.options) as store:
        assert [block.hash() for block, _ in store.iter_blocks()] == [block.hash() for block, _ in chain[:4]]
    node.assert_no_litter()


def test_a_copy_that_catches_the_writer_in_the_middle_of_a_record_still_restores(tmp_path, net, chain, monkeypatch):
    node = Node(tmp_path, net, chain, blocks=3)
    record = record_for(*chain[3])
    half = len(record) // 2
    real_copy = chain_module._copy_file

    def append_raw(data):
        with open(node.store / SEGMENT_2, "ab") as handle:
            handle.write(data)

    def copy_around_a_write(source_dir_fd, name, target_dir_fd, relpath, **options):
        if name == SEGMENT_2:
            append_raw(record[:half])  # the node is half way through writing block 4 ...
        result = real_copy(source_dir_fd, name, target_dir_fd, relpath, **options)
        if name == SEGMENT_2:
            append_raw(record[half:])  # ... and finishes after the copy has read the file
        return result

    monkeypatch.setattr(chain_module, "_copy_file", copy_around_a_write)
    report = backup_node(node.manager(), node.data)
    assert report.chain == ChainCheck(3, node.tip(3), half)
    with BlockStore(node.store, net.genesis, **node.options) as store:
        assert store.height == 4 and store.recovered_bytes == 0  # the node itself lost nothing

    result = restore_node(node.manager(), tmp_path / "restored", net.genesis)
    assert result.chain == ChainCheck(3, node.tip(3), half)
    node.assert_no_litter()


def test_a_torn_tail_is_backed_up_as_it_is_and_nothing_is_truncated(tmp_path, net, chain):
    node = Node(tmp_path, net, chain, blocks=5)
    torn = record_for(*chain[5])[:100]
    with open(node.store / SEGMENT_3, "ab") as handle:
        handle.write(torn)
    before = tree_of(node.data)
    report = backup_node(node.manager(), node.data)
    assert report.chain == ChainCheck(5, node.tip(5), len(torn))
    assert tree_of(node.data) == before  # not truncated: that is for the node to do, not for a backup
    node.assert_no_litter()

    # The archive holds the bytes exactly as they were copied, torn tail included ...
    raw = tmp_path / "raw"
    node.manager().restore(raw)
    assert tree_of(raw) == before
    # ... and restoring a node from it drops the tail the way the node's own start would.
    restored = tmp_path / "restored"
    result = restore_node(node.manager(), restored, net.genesis, min_height=5)
    assert result.chain == ChainCheck(5, node.tip(5), len(torn))
    assert (restored / BLOCK_STORE_DIR / SEGMENT_3).read_bytes() == before["blocks/" + SEGMENT_3][: -len(torn)]
    assert check_restored_chain(restored, net.genesis) == ChainCheck(5, node.tip(5), 0)


def test_a_torn_tail_the_size_of_a_key_is_not_taken_for_one(tmp_path, net, chain):
    """The store's own files are verified by opening the store; the rules for key files are not for them."""
    node = Node(tmp_path, net, chain, blocks=2)
    assert segments_in(node.store) == [SEGMENT]
    (node.store / SEGMENT_2).write_bytes(record_for(*chain[2])[:32])  # a new file, and 32 bytes of block 3 so far
    report = backup_node(node.manager(), node.data)
    assert report.chain == ChainCheck(2, node.tip(2), 32)
    assert restore_node(node.manager(), tmp_path / "restored", net.genesis).chain == report.chain
    # Anywhere else, a file like that is refused.
    plant(node.data, "state/" + SEGMENT_2, record_for(*chain[2])[:32])
    with pytest.raises(BackupError, match="refusing to back up 'state/blocks-000002.seg'"):
        backup_node(node.manager(), node.data)


def test_a_file_is_copied_only_up_to_the_size_it_had_when_it_was_opened(tmp_path, monkeypatch):
    source, target = tmp_path / "source", tmp_path / "target"
    source.mkdir()
    target.mkdir()
    original = bytes(range(256)) * 1024  # larger than what is examined in one piece
    (source / "journal").write_bytes(original)

    def a_fast_writer(relpath, data, complete):
        with open(source / "journal", "ab") as handle:
            handle.write(b"appended while the copy was running" * 5000)
        return False

    monkeypatch.setattr(chain_module, "_classify", a_fast_writer)
    source_fd, target_fd = os.open(source, os.O_RDONLY), os.open(target, os.O_RDONLY)
    try:
        assert chain_module._copy_file(source_fd, "journal", target_fd, "journal", look_for_keys=True) is False
    finally:
        os.close(source_fd)
        os.close(target_fd)
    assert (target / "journal").read_bytes() == original
    assert len((source / "journal").read_bytes()) > len(original)


def test_a_file_that_disappears_during_the_copy_is_left_out(tmp_path, net, node, monkeypatch):
    (node.data / "notes.txt").write_bytes(b"temporary")
    (node.data / "old").mkdir()
    (node.data / "old" / "log").write_bytes(b"rotated away")
    real_copy = chain_module._copy_file

    def copy_while_files_go_away(source_dir_fd, name, target_dir_fd, relpath, **options):
        if relpath == "config.json":
            os.unlink(node.data / "notes.txt")
            shutil.rmtree(node.data / "old")
        return real_copy(source_dir_fd, name, target_dir_fd, relpath, **options)

    monkeypatch.setattr(chain_module, "_copy_file", copy_while_files_go_away)
    assert backup_node(node.manager(), node.data).chain.height == 6
    restore_node(node.manager(), tmp_path / "restored", net.genesis)
    assert "notes.txt" not in tree_of(tmp_path / "restored") and "old/log" not in tree_of(tmp_path / "restored")


def test_the_staged_copy_is_archived_exactly_as_copied(tmp_path, net, node, monkeypatch):
    """Verifying the staged copy must not leave a trace in the archive: no lock file that was not copied."""
    report = backup_node(node.manager(), node.data, exclude=["LOCK"])
    assert report.excluded == ("blocks/LOCK",)
    node.manager().restore(tmp_path / "raw")
    expected = tree_of(node.data)
    del expected["blocks/LOCK"]
    assert tree_of(tmp_path / "raw") == expected

    # And if verifying changed anything else in the copy, the copy is not archived.
    real_check = chain_module.check_restored_chain

    def check_and_meddle(directory, genesis, **options):
        result = real_check(directory, genesis, **options)
        with open(os.path.join(directory, BLOCK_STORE_DIR, SEGMENT), "ab") as handle:
            handle.write(b"\x00")
        return result

    monkeypatch.setattr(chain_module, "check_restored_chain", check_and_meddle)
    node.clock.now += HOUR
    with pytest.raises(BackupError, match="changed while it was being verified"):
        backup_node(node.manager(), node.data)
    assert node.all_stored() == [report.object_name]
    node.assert_no_litter()


def test_a_backup_that_too_few_destinations_take_fails_and_leaves_nothing_behind(node):
    node.a.fail.add("put")
    node.b.fail.add("put")
    with pytest.raises(BackupFailed):
        backup_node(node.manager(), node.data)
    node.assert_no_litter()


def test_the_staging_directory(tmp_path, net, node):
    before = tree_of(node.data)
    with pytest.raises(BackupError, match="must not be inside the data directory"):
        backup_node(node.manager(), node.data, staging_dir=node.data)
    with pytest.raises(BackupError, match="must not be inside the data directory"):
        backup_node(node.manager(work_dir=node.data / "keys"), node.data)
    assert tree_of(node.data) == before and node.all_stored() == []

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    seen = []
    real_verify = chain_module._verify_and_leave_as_copied

    def spy(staging, tree, genesis, store_rel):
        assert os.path.dirname(tree) == staging
        seen.append((os.path.dirname(staging), os.stat(staging).st_mode & 0o777))
        return real_verify(staging, tree, genesis, store_rel)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(chain_module, "_verify_and_leave_as_copied", spy)
        backup_node(node.manager(), node.data, staging_dir=elsewhere)
    assert seen == [(str(elsewhere), 0o700)]
    assert os.listdir(elsewhere) == []
    with pytest.raises(BackupError, match="could not back up"):
        backup_node(node.manager(), node.data, staging_dir=tmp_path / "missing")
    with pytest.raises(BackupError, match="data directory does not exist"):
        backup_node(node.manager(), tmp_path / "missing")


# -- private keys ------------------------------------------------------------

RAW_KEYS = {
    "32 raw bytes": ("keys/validator.bin", RAW),
    "64 raw bytes": ("node.dat", RAW + RAW[::-1]),
    "hex": ("node_id", RAW.hex().encode() + b"\n"),
    "hex with 0x": ("keys/old", b"0x" + RAW.hex().upper().encode()),
    "hex of 64 bytes on two lines": ("keys/pair.txt", RAW.hex().encode() + b"\n" + RAW[::-1].hex().encode() + b"\n"),
    "base64": ("keys/k.txt", base64.b64encode(RAW) + b"\n"),
    "url-safe base64 without padding": ("keys/k2.txt", base64.urlsafe_b64encode(RAW + RAW[::-1]).rstrip(b"=")),
    "PEM": ("tls/server.txt", PEM),
    "PEM somewhere in a large file": ("logs/dump.log", b"# start\n" * 50 + PEM + b"y" * 70_000),
    "JSON private_key": ("wallet.json", json.dumps({"address": "v1", "private_key": RAW.hex()}).encode()),
    "JSON nested byte list": ("priv_validator.json", json.dumps({"validator": {"signing_key": list(RAW)}}).encode()),
    "JSON short hex seed": ("account.json", json.dumps([{"Seed": RAW[:16].hex()}]).encode()),
    "JSON mnemonic": ("hd.json", json.dumps({"mnemonic": WORDS}).encode()),
    "JSON secret integer": ("ecdsa.json", json.dumps({"secret_exponent": 2**200 + 12345}).encode()),
    "JSON field given twice": (
        "dup.json",
        b'{"private_key":"' + RAW.hex().encode() + b'","private_key":"see the vault"}',
    ),
    "JSON sk": ("bls.json", json.dumps({"pk": "aa" * 48, "sk": base64.b64encode(RAW).decode()}).encode()),
    "recovery phrase": ("words.txt", WORDS.encode() + b"\n"),
    "named .key": ("keys/validator.key", b"\x01\x02\x03 anything at all"),
    "named .pem": ("tls/server.pem", b"only a certificate, honest"),
    "named like an ssh key": ("ssh/id_ed25519", b"whatever"),
    "named private": ("PRIVATE-notes", b"whatever"),
    "a damaged keystore file under a key name": ("keys/validator.sk", b'{"version":1}\n'),
}


def plant(root, relpath, content):
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


@pytest.mark.parametrize("case", sorted(RAW_KEYS))
def test_a_file_that_looks_like_a_raw_key_stops_the_backup(tmp_path, net, node, case):
    relpath, content = RAW_KEYS[case]
    plant(node.data, relpath, content)
    with pytest.raises(BackupError, match="refusing to back up") as caught:
        backup_node(node.manager(), node.data)
    message = str(caught.value)
    assert repr(relpath) in message and "exclude" in message
    for form in (RAW.hex(), RAW.hex().upper(), base64.b64encode(RAW).decode(), WORDS, repr(content)[2:-1]):
        assert form not in message  # the error names the file, never what is in it
    assert node.all_stored() == []
    node.assert_no_litter()

    # The caller can leave it out by name, and then it is not even opened.
    report = backup_node(node.manager(), node.data, exclude=[relpath])
    assert report.excluded == (relpath,) and report.key_files == ("keys/validator.json",)
    restore_node(node.manager(), tmp_path / "restored", net.genesis)
    restored = tree_of(tmp_path / "restored")
    assert relpath not in restored and "keys/validator.json" in restored
    assert not any(RAW in data or WORDS.encode() in data for data in restored.values() if data is not None)


def test_a_refused_file_is_never_written_to_the_staging_copy(tmp_path):
    source, target = tmp_path / "source", tmp_path / "target"
    source.mkdir()
    target.mkdir()
    (source / "node_key").write_bytes(RAW)
    source_fd, target_fd = os.open(source, os.O_RDONLY), os.open(target, os.O_RDONLY)
    try:
        with pytest.raises(BackupError, match="refusing to back up 'node_key'"):
            chain_module._copy_file(source_fd, "node_key", target_fd, "node_key", look_for_keys=True)
    finally:
        os.close(source_fd)
        os.close(target_fd)
    assert os.listdir(target) == []


def test_exclude_patterns(tmp_path, net, node):
    plant(node.data, "keys/validator.bin", RAW)
    plant(node.data, "keys/old/node.bin", RAW)
    plant(node.data, "tls/server.pem", PEM)
    plant(node.data, "cache/big/blob", b"x" * 1000)
    plant(node.data, "notes.txt", b"kept")
    report = backup_node(node.manager(), node.data, exclude=["*.bin", "tls", "cache/*"])
    assert report.excluded == ("cache/big", "keys/old/node.bin", "keys/validator.bin", "tls")
    restore_node(node.manager(), tmp_path / "restored", net.genesis)
    restored = tree_of(tmp_path / "restored")
    assert restored["notes.txt"] == b"kept" and restored["cache"] is None and restored["keys/old"] is None
    assert not {"keys/validator.bin", "keys/old/node.bin", "tls", "tls/server.pem", "cache/big"} & set(restored)

    for wrong in (["*.BIN", "tls", "cache/*"], ["validator.bin", "tls", "cache/*"]):  # case-sensitive; whole names
        with pytest.raises(BackupError, match="refusing to back up"):
            backup_node(node.manager(), node.data, exclude=wrong)
    for bad in ("*.bin", [""], [b"*.bin"], 5):
        with pytest.raises(BackupError, match="exclude"):
            backup_node(node.manager(), node.data, exclude=bad)
    # Excluding the store itself leaves nothing to verify, so there is no backup.
    with pytest.raises(BackupError, match="no block store directory"):
        backup_node(node.manager(), node.data, exclude=["*.bin", "tls", "blocks"])


def test_ordinary_files_are_not_mistaken_for_keys(tmp_path, net, node):
    harmless = {
        "config.toml": b"moniker = 'node-1'\nsecret_santa = true\n",
        "peers.json": json.dumps({"public_key": RAW.hex(), "seed_nodes": ["10.0.0.1:26656"], "secret": False}).encode(),
        "address": RAW[:20].hex().encode(),
        "hashes.txt": (RAW.hex() + "\n").encode() * 3,
        "state/app.db": bytes(range(256)) * 300,
        "33-bytes": RAW + b"\x00",
        "empty": b"",
        "readme.txt": b"The node keeps its blocks in the blocks directory. Do not edit them by hand!\n",
        "eleven.txt": b"one two three four five six seven eight nine ten eleven\n",
        "numbers.json": json.dumps({"ports": list(range(40)), "seed": 7}).encode(),
        "broken.json": b'{"private_key": ',
    }
    for relpath, content in harmless.items():
        plant(node.data, relpath, content)
    before = tree_of(node.data)
    report = backup_node(node.manager(), node.data)
    assert report.key_files == ("keys/validator.json",)
    restore_node(node.manager(), tmp_path / "restored", net.genesis)
    assert without_marker(tree_of(tmp_path / "restored")) == before


def test_an_encrypted_keystore_file_is_recognised_by_what_it_is_not_by_its_name(tmp_path, net, node):
    other = keystore.encrypt_key(RAW, PASSWORD, kind="admin", public="ab" * 32, scrypt_n=2**10)
    keystore.save_keyfile(node.data / "keys" / "admin.key", other)
    keystore.save_keyfile(node.data / "PRIVATE", other)
    report = backup_node(node.manager(), node.data)
    assert report.key_files == ("PRIVATE", "keys/admin.key", "keys/validator.json")
    restore_node(node.manager(), tmp_path / "restored", net.genesis)
    for name in ("keys/admin.key", "PRIVATE"):
        assert keystore.decrypt_key(keystore.load_keyfile(tmp_path / "restored" / name), PASSWORD) == ("admin", RAW)


def keyfile_variants():
    """Encodings of key files, valid and broken in every way the format can be broken."""
    good = keystore.encrypt_key(RAW, PASSWORD, kind="validator", public="ab" * 32, scrypt_n=2**10)

    def encoded(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    yield encoded(good)
    for name in good:
        yield encoded({key: value for key, value in good.items() if key != name})
    yield encoded({**good, "extra": 1})
    limit = keystore.MAX_SECRET_BYTES + keystore.TAG_BYTES
    changes = [
        ("version", 2), ("version", True), ("version", "1"), ("version", 0),
        ("kdf", "argon2"), ("kdf", 1), ("cipher", "aes-128-gcm"), ("cipher", None),
        ("n", 2**10 + 1), ("n", 2**9), ("n", 2**21), ("n", 2**20), ("n", True), ("n", "1024"), ("n", 0), ("n", -1024),
        ("r", 4), ("r", True), ("p", 2), ("p", "1"),
        ("kind", ""), ("kind", "x" * 65), ("kind", "x" * 64), ("kind", "café"), ("kind", "tab\there"), ("kind", 5),
        ("public", "x" * 1025), ("public", "x" * 1024), ("public", ""), ("public", None), ("public", "é"),
        ("salt", "00" * 15), ("salt", "00" * 17), ("salt", "zz" * 16), ("salt", "AB" * 16), ("salt", 5), ("salt", None),
        ("nonce", "00" * 11), ("nonce", "00" * 13), ("nonce", None), ("nonce", ["00"] * 12),
        ("ct", "00" * 16), ("ct", "00" * 17), ("ct", "0"), ("ct", 7), ("ct", ""), ("ct", "ab" * limit),
        ("ct", "ab" * (limit + 1)), ("ct", "AB" * 20), ("ct", "0x" + "ab" * 20),
    ]
    for name, value in changes:
        yield encoded({**good, name: value})
    yield json.dumps(good, sort_keys=True).encode()  # not canonical: spaces
    yield json.dumps(good, separators=(",", ":")).encode()[::-1]
    yield encoded(good) + b"\n"
    yield b" " + encoded(good)
    yield encoded(good)[:-1]
    yield encoded([good])
    yield encoded(good).replace(b'"version":1', b'"version":1.0')
    yield encoded(good).replace(b'"version":1', b'"version":01')
    yield encoded(good) + b" " * keystore.MAX_KEYFILE_BYTES
    yield from (b"", b"{}", b"[]", b"null", b'"validator"', b"\xff\xfe", RAW)


def test_keystore_files_are_recognised_exactly_as_the_keystore_reads_them(tmp_path):
    """Differential: the bytes-level predicate here against ``keystore.load_keyfile``, the slow way through a file."""
    verdicts = []
    for number, data in enumerate(keyfile_variants()):
        path = tmp_path / f"variant-{number}"
        path.write_bytes(data)
        try:
            keystore.load_keyfile(path)
            expected = True
        except StorageError:
            expected = False
        assert chain_module._is_keystore_file(data) is expected, (number, data[:120])
        verdicts.append(expected)
    assert verdicts.count(True) >= 6 and verdicts.count(False) >= 60


def test_links_and_special_files_in_the_data_directory_stop_the_backup(tmp_path, net, node):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "passwd").write_bytes(b"not the node's business")
    os.symlink(outside, node.data / "shared")
    with pytest.raises(BackupError, match="symbolic link in the data directory: 'shared'"):
        backup_node(node.manager(), node.data)
    assert backup_node(node.manager(), node.data, exclude=["shared"]).excluded == ("shared",)
    os.unlink(node.data / "shared")

    os.symlink(outside / "passwd", node.data / "keys" / "link")
    with pytest.raises(BackupError, match="symbolic link in the data directory: 'keys/link'"):
        backup_node(node.manager(), node.data)
    os.unlink(node.data / "keys" / "link")

    os.mkfifo(node.data / "control")
    with pytest.raises(BackupError, match="named pipe in the data directory: 'control'"):
        backup_node(node.manager(), node.data)
    node.clock.now += HOUR
    assert backup_node(node.manager(), node.data, exclude=["control"]).excluded == ("control",)
    node.assert_no_litter()


def test_a_directory_swapped_for_a_link_during_the_copy_is_not_followed(tmp_path, node, monkeypatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "stolen.txt").write_bytes(b"from outside the data directory")
    plant(node.data, "state/a.txt", b"a")
    real_copy = chain_module._copy_file

    def swap_first(source_dir_fd, name, target_dir_fd, relpath, **options):
        if relpath == "config.json":  # the root is listed, "state" is still to come
            shutil.rmtree(node.data / "state")
            os.symlink(outside, node.data / "state")
        return real_copy(source_dir_fd, name, target_dir_fd, relpath, **options)

    monkeypatch.setattr(chain_module, "_copy_file", swap_first)
    with pytest.raises(BackupError, match="not a directory"):
        backup_node(node.manager(), node.data)
    assert node.all_stored() == []
    node.assert_no_litter()


# -- the genesis document ----------------------------------------------------


def test_which_genesis_document_a_backup_is_verified_against(tmp_path, net, node):
    other = Net()
    with pytest.raises(BackupError, match="different genesis document"):
        backup_node(node.manager(), node.data, genesis=other.genesis)
    with pytest.raises(BackupError, match="genesis must be a Genesis"):
        backup_node(node.manager(), node.data, genesis=net.genesis.to_obj())

    other.genesis.save(node.data / GENESIS_FILE)  # a stale or foreign file next to the right store
    with pytest.raises(BackupError, match="does not verify"):
        backup_node(node.manager(), node.data)
    with pytest.raises(BackupError, match="different genesis document"):
        backup_node(node.manager(), node.data, genesis=net.genesis)
    assert backup_node(node.manager(), node.data, genesis=net.genesis, exclude=[GENESIS_FILE]).chain.height == 6

    (node.data / GENESIS_FILE).write_bytes(b"{}")
    with pytest.raises(BackupError, match="is not a genesis document"):
        backup_node(node.manager(), node.data)
    os.unlink(node.data / GENESIS_FILE)
    with pytest.raises(BackupError, match="genesis document is needed"):
        backup_node(node.manager(), node.data)
    node.clock.now += HOUR
    assert backup_node(node.manager(), node.data, genesis=net.genesis).chain.height == 6
    assert len(node.all_stored()) == 2
    node.assert_no_litter()


# -- check_restored_chain ----------------------------------------------------


def test_check_restored_chain_on_a_good_directory(net, node):
    assert check_restored_chain(node.data, net.genesis) == ChainCheck(6, node.tip(6), 0)
    assert check_restored_chain(str(node.data), net.genesis, store_dir="blocks") == ChainCheck(6, node.tip(6), 0)
    assert check_restored_chain(node.store, net.genesis, store_dir="").height == 6
    os.unlink(node.data / GENESIS_FILE)  # the file is optional; the argument is what is trusted
    assert check_restored_chain(node.data, net.genesis).height == 6


def test_check_restored_chain_does_not_take_a_missing_store_for_an_empty_chain(tmp_path, net):
    """``BlockStore`` creates what it does not find; a restore check must not."""
    empty = tmp_path / "restored"
    empty.mkdir()
    with pytest.raises(BackupError, match="no block store directory"):
        check_restored_chain(empty, net.genesis)
    assert os.listdir(empty) == []
    with pytest.raises(BackupError, match="no block store directory"):
        check_restored_chain(tmp_path / "missing", net.genesis)
    assert not (tmp_path / "missing").exists()

    (empty / BLOCK_STORE_DIR).mkdir()
    with pytest.raises(BackupError, match="is not a block store: it has no store.json"):
        check_restored_chain(empty, net.genesis)
    assert os.listdir(empty / BLOCK_STORE_DIR) == []
    with pytest.raises(BackupError, match="is not a block store"):
        check_restored_chain(empty, net.genesis, store_dir="")

    BlockStore(empty / BLOCK_STORE_DIR, net.genesis).close()  # a real store with no blocks is a different matter
    assert check_restored_chain(empty, net.genesis) == ChainCheck(0, net.genesis.hash(), 0)


def test_check_restored_chain_refuses_a_store_that_is_a_link_or_a_file(tmp_path, net, node):
    restored = tmp_path / "restored"
    restored.mkdir()
    os.symlink(node.store, restored / BLOCK_STORE_DIR)
    with pytest.raises(BackupError, match="no block store directory"):
        check_restored_chain(restored, net.genesis)
    os.unlink(restored / BLOCK_STORE_DIR)
    (restored / BLOCK_STORE_DIR).write_bytes(b"a file")
    with pytest.raises(BackupError, match="no block store directory"):
        check_restored_chain(restored, net.genesis)

    os.rename(node.store / "store.json", tmp_path / "elsewhere.json")
    os.symlink(tmp_path / "elsewhere.json", node.store / "store.json")  # a good file, but not in the directory
    with pytest.raises(BackupError, match="is not a block store"):
        check_restored_chain(node.data, net.genesis)


def test_check_restored_chain_is_tied_to_the_trusted_genesis(tmp_path, net, node):
    other = Net()
    with pytest.raises(BackupError, match="different genesis document"):
        check_restored_chain(node.data, other.genesis)
    os.unlink(node.data / GENESIS_FILE)
    with pytest.raises(BackupError, match="does not verify.*belongs to a different genesis"):
        check_restored_chain(node.data, other.genesis)

    # A genesis.json that is not the trusted one is refused even though the store itself is right:
    # whoever starts the node from this directory would start it on another chain's rules.
    other.genesis.save(node.data / GENESIS_FILE)
    with pytest.raises(BackupError, match="different genesis document"):
        check_restored_chain(node.data, net.genesis)
    os.unlink(node.data / GENESIS_FILE)
    (node.data / GENESIS_FILE).mkdir()
    with pytest.raises(BackupError, match="genesis.json in .* is not a regular file"):
        check_restored_chain(node.data, net.genesis)
    os.rmdir(node.data / GENESIS_FILE)
    (node.data / GENESIS_FILE).write_bytes(b"not json")
    with pytest.raises(BackupError, match="does not verify"):
        check_restored_chain(node.data, net.genesis)
    with pytest.raises(BackupError, match="genesis must be a Genesis"):
        check_restored_chain(node.data, None)


@pytest.mark.parametrize("bad", ["/abs", "../blocks", "blocks/../x", "blocks//x", 5, None, b"blocks"])
def test_store_dir_stays_inside_the_data_directory(tmp_path, net, node, bad):
    with pytest.raises(BackupError, match="store_dir"):
        check_restored_chain(node.data, net.genesis, store_dir=bad)
    with pytest.raises(BackupError, match="store_dir"):
        backup_node(node.manager(), node.data, store_dir=bad)
    with pytest.raises(BackupError, match="store_dir"):
        restore_node(node.manager(), tmp_path / "restored", net.genesis, store_dir=bad)


def test_check_restored_chain_verifies_fully_not_just_the_links(tmp_path, net):
    """A block that only a full check refuses (its time is not after the genesis time), with a real commit."""
    block = net.block(None, None, time_ms=GENESIS_TIME)
    data = tmp_path / "data"
    write_store(data / BLOCK_STORE_DIR, net, [(block, net.commit_for(block))])
    with BlockStore(data / BLOCK_STORE_DIR, net.genesis, verify="fast") as store:
        assert store.height == 1  # the quick open does not notice
    with pytest.raises(BackupError, match="does not verify.*block time"):
        check_restored_chain(data, net.genesis)


def test_check_restored_chain_refuses_what_the_validators_did_not_finalise(tmp_path, net, chain):
    block, _ = chain[0]
    minority = net.commit_for(block, signers=net.keys[:2])  # correctly signed, by too few
    data = tmp_path / "data"
    write_store(data / BLOCK_STORE_DIR, net, [(block, minority)])
    with pytest.raises(BackupError, match="does not verify.*does not finalise"):
        check_restored_chain(data, net.genesis)

    gap = tmp_path / "gap"
    write_store(gap / BLOCK_STORE_DIR, net, [chain[0], chain[2]])
    with pytest.raises(BackupError, match="does not verify"):
        check_restored_chain(gap, net.genesis)

    truncated = tmp_path / "truncated"
    fill(truncated / BLOCK_STORE_DIR, net, chain[:5], segment_bytes=two_per_segment(chain))
    os.unlink(truncated / BLOCK_STORE_DIR / SEGMENT_2)
    with pytest.raises(BackupError, match="does not verify.*missing a segment"):
        check_restored_chain(truncated, net.genesis)


class LyingStore:
    """Hands out whatever it was given: the walk must not rely on the store having checked anything."""

    def __init__(self, pairs):
        self.pairs = pairs

    def iter_blocks(self):
        return iter(self.pairs)


def test_the_walk_checks_the_chain_itself(net, chain):
    walk = chain_module._walk
    walk(LyingStore(chain), net.genesis, 8, chain[7][0].hash())
    walk(LyingStore([]), net.genesis, 0, net.genesis.hash())

    with pytest.raises(BackupError, match="block 1 of the store says it has height 2"):
        walk(LyingStore(chain[1:]), net.genesis, 7, chain[7][0].hash())
    with pytest.raises(BackupError, match="block 2 of the store says it has height 3"):
        walk(LyingStore([chain[0], chain[2]]), net.genesis, 2, chain[2][0].hash())

    fork = net.chain(2)  # another valid chain from the same genesis
    with pytest.raises(BackupError, match="block 2 does not link to the block before it"):
        walk(LyingStore([chain[0], fork[1]]), net.genesis, 2, fork[1][0].hash())

    wrong_commit = [chain[0], (chain[1][0], fork[1][1])]
    with pytest.raises(BackupError, match="commit stored with block 2 does not finalise it"):
        walk(LyingStore(wrong_commit), net.genesis, 2, chain[1][0].hash())
    minority = net.commit_for(chain[0][0], signers=net.keys[:2])
    with pytest.raises(BackupError, match="commit stored with block 1 does not finalise it"):
        walk(LyingStore([(chain[0][0], minority)]), net.genesis, 1, chain[0][0].hash())

    with pytest.raises(BackupError, match="reports height 5 but hands out 4 blocks"):
        walk(LyingStore(chain[:4]), net.genesis, 5, chain[3][0].hash())
    with pytest.raises(BackupError, match="tip is not the last block"):
        walk(LyingStore(chain[:4]), net.genesis, 4, chain[4][0].hash())
    with pytest.raises(BackupError, match="tip is not the last block"):
        walk(LyingStore([]), net.genesis, 0, chain[0][0].hash())


def test_a_store_that_lies_about_itself_is_not_believed(tmp_path, net, chain, node, monkeypatch):
    """End to end: whatever ``BlockStore`` claims on opening, the restore reports only what the walk saw."""

    class Boastful(BlockStore):
        @property
        def height(self):
            return 8

        @property
        def tip_hash(self):
            return chain[7][0].hash()

    monkeypatch.setattr(chain_module, "BlockStore", Boastful)
    with pytest.raises(BackupError, match="reports height 8 but hands out 6 blocks"):
        check_restored_chain(node.data, net.genesis)


# -- arguments ---------------------------------------------------------------


def test_backup_and_restore_need_a_manager_and_a_genesis(tmp_path, net, node):
    with pytest.raises(BackupError, match="manager must be a BackupManager"):
        backup_node(node.destinations, node.data)
    with pytest.raises(BackupError, match="manager must be a BackupManager"):
        restore_node(None, tmp_path / "restored", net.genesis)
    with pytest.raises(BackupError, match="genesis must be a Genesis"):
        restore_node(node.manager(), tmp_path / "restored", net.genesis.to_obj())
    with pytest.raises(BackupError):  # nothing has been backed up yet
        restore_node(node.manager(), tmp_path / "restored", net.genesis)
    backup_node(node.manager(), node.data)
    (tmp_path / "occupied").mkdir()
    (tmp_path / "occupied" / "file").write_bytes(b"in the way")
    with pytest.raises(BackupError):
        restore_node(node.manager(), tmp_path / "occupied", net.genesis)
    assert tree_of(tmp_path / "occupied") == {"file": b"in the way"}


# -- the backup key and its custodians ---------------------------------------


def test_generate_backup_key():
    keys = {generate_backup_key() for _ in range(20)}
    assert len(keys) == 20 and all(isinstance(key, bytes) and len(key) == 32 for key in keys)


def test_split_and_recover_with_custodians():
    key = generate_backup_key()
    shares = split_backup_key(key, 3, 5)
    assert len(shares) == 5 and len(set(shares)) == 5
    assert all(isinstance(share, str) and share.startswith("mvshare1-") and share.isascii() for share in shares)
    assert all(key.hex() not in share for share in shares)
    for chosen in itertools.combinations(shares, 3):
        assert recover_backup_key(chosen) == key
    assert recover_backup_key(list(reversed(shares))) == key  # everyone turned up, in any order
    assert recover_backup_key([shares[4].upper(), f"  {shares[1]}\n", shares[2]]) == key  # as typed from paper
    assert split_backup_key(key, 3, 5) != shares  # a new split every time

    for few in ([], shares[:1], shares[:2]):
        with pytest.raises(BackupError):
            recover_backup_key(few)
    with pytest.raises(BackupError):
        recover_backup_key([shares[0], shares[0], shares[1]])  # the same custodian twice is not three


def test_a_mistyped_share_is_named_by_its_position_and_never_echoed():
    key = generate_backup_key()
    shares = split_backup_key(key, 2, 3)
    body = shares[1]
    position = len(body) - 6
    mistyped = body[:position] + ("a" if body[position] != "a" else "b") + body[position + 1 :]
    with pytest.raises(BackupError, match="share 2 of 3: ") as caught:
        recover_backup_key([shares[0], mistyped, shares[2]])
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    for share in (*shares, mistyped):
        assert share not in str(caught.value) and share[9:30] not in str(caught.value)
    with pytest.raises(BackupError, match="share 1 of 2: "):
        recover_backup_key(["mvshare1-not-a-share", shares[2]])
    with pytest.raises(BackupError, match="share 3 of 3: "):
        recover_backup_key([shares[0], shares[1], b"bytes are not text"])
    with pytest.raises(BackupError, match="sequence of share texts"):
        recover_backup_key(shares[0])  # one string, not a list of them


def test_shares_of_different_splits_do_not_mix():
    key = generate_backup_key()
    first, second = split_backup_key(key, 2, 3), split_backup_key(key, 2, 3)
    with pytest.raises(BackupError):
        recover_backup_key([first[0], second[1]])
    with pytest.raises(BackupError):
        recover_backup_key([first[0], first[1], second[2]])
    other = split_backup_key(generate_backup_key(), 2, 3)
    with pytest.raises(BackupError):
        recover_backup_key([first[0], other[1]])


def test_split_backup_key_rules():
    key = generate_backup_key()
    for bad_key in (key[:31], key + b"\x00", b"", key.hex(), None):
        with pytest.raises(BackupError, match="exactly 32 bytes"):
            split_backup_key(bad_key, 2, 3)
    for threshold in (1, 0, -2, True, "2"):
        with pytest.raises(BackupError, match="threshold must be at least 2"):
            split_backup_key(key, threshold, 3)
    with pytest.raises(BackupError):
        split_backup_key(key, 4, 3)  # more custodians needed than there are
    assert recover_backup_key(split_backup_key(bytearray(key), 2, 2)) == key
    # Shares of something that is not a backup key are not handed back as one.
    for secret in (b"too short", key + key):
        texts = [share_to_text(share) for share in split_secret(secret, 2, 3)]
        with pytest.raises(BackupError, match="not a 32-byte backup key"):
            recover_backup_key(texts[:2])


def test_disaster_recovery_with_the_custodians(tmp_path, net, chain, node):
    """The node, its operator's copy of the key and one destination are gone; three custodians remain."""
    key = generate_backup_key()
    shares = split_backup_key(key, 3, 5)
    report = backup_node(node.manager(key=key), node.data, label="before the flood")
    del key
    shutil.rmtree(node.data)
    shutil.rmtree(node.directories["a"])

    with pytest.raises(BackupError):  # the wrong key opens nothing
        restore_node(node.manager(key=generate_backup_key()), tmp_path / "wrong", net.genesis)
    assert not (tmp_path / "wrong").exists()

    recovered = recover_backup_key([shares[4], shares[0], shares[2]])
    result = restore_node(node.manager(key=recovered), tmp_path / "restored", net.genesis, min_height=report.chain.height)
    assert result.chain == ChainCheck(6, chain[5][0].hash(), 0) and result.destination == "b"
    assert result.info.label == "before the flood"
    assert check_restored_chain(tmp_path / "restored", net.genesis).tip_hash == report.chain.tip_hash
