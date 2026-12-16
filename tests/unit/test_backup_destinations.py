import os
import stat

import pytest

from medivote.backup import destinations
from medivote.backup.destinations import (
    Destination,
    LocalDirectoryDestination,
    check_object_name,
    is_valid_object_name,
)
from medivote.errors import BackupError

GOOD_NAMES = [
    "a",
    "A.b_c-9",
    "medivote-20261216T050103Z-d6c82d21.mvbak",
    ".hidden",
    "...",
    "-leading-dash",
    "x" * 128,
]
BAD_NAMES = [
    "",
    ".",
    "..",
    "a/b",
    "/abs",
    "../up",
    "a\\b",
    "a b",
    "a\n",
    "name\n",
    "\nname",
    "nul\x00",
    "tilde~",
    "ünï",
    "a:b",
    "x" * 129,
    None,
    5,
    b"bytes",
    ["a"],
]


@pytest.fixture
def store(tmp_path):
    (tmp_path / "store").mkdir()
    return LocalDirectoryDestination("disk-a", tmp_path / "store")


def put_bytes(tmp_path, destination, name, data):
    source = tmp_path / "upload.tmp"
    source.write_bytes(data)
    destination.put(name, source)
    source.unlink()


def get_bytes(tmp_path, destination, name):
    target = tmp_path / "download.tmp"
    destination.get(name, target)
    data = target.read_bytes()
    target.unlink()
    return data


def test_object_names():
    for name in GOOD_NAMES:
        assert is_valid_object_name(name) and check_object_name(name) == name
    for name in BAD_NAMES:
        assert not is_valid_object_name(name)
        with pytest.raises(BackupError, match="invalid object name"):
            check_object_name(name)


def test_put_get_list_exists_delete(tmp_path, store):
    assert store.name == "disk-a" and store.directory == str(tmp_path / "store")
    assert store.list() == [] and not store.exists("one")
    put_bytes(tmp_path, store, "one", b"first")
    put_bytes(tmp_path, store, "two.mvbak", b"second" * 300_000)  # larger than one copy block
    put_bytes(tmp_path, store, "Zed", b"")
    assert store.list() == ["Zed", "one", "two.mvbak"]
    assert store.exists("one") and store.exists("Zed") and not store.exists("three")
    assert get_bytes(tmp_path, store, "one") == b"first"
    assert get_bytes(tmp_path, store, "two.mvbak") == b"second" * 300_000
    assert get_bytes(tmp_path, store, "Zed") == b""
    assert stat.S_IMODE(os.stat(tmp_path / "store" / "one").st_mode) == 0o600
    put_bytes(tmp_path, store, "one", b"replaced")  # put replaces
    assert get_bytes(tmp_path, store, "one") == b"replaced"
    store.delete("one")
    assert store.list() == ["Zed", "two.mvbak"] and not store.exists("one")
    with pytest.raises(BackupError, match="delete"):
        store.delete("one")
    with pytest.raises(BackupError, match="fetch"):
        store.get("one", tmp_path / "download.tmp")
    assert not (tmp_path / "download.tmp").exists()
    assert sorted(os.listdir(tmp_path / "store")) == ["Zed", "two.mvbak"]  # no temporary files


def test_it_satisfies_the_protocol(store):
    as_protocol: Destination = store
    for method in ("put", "get", "list", "delete", "exists"):
        assert callable(getattr(as_protocol, method))
    assert "disk-a" in repr(store)


@pytest.mark.parametrize("name", BAD_NAMES)
def test_bad_names_never_reach_the_file_system(tmp_path, store, name):
    source = tmp_path / "source"
    source.write_bytes(b"data")
    outside = tmp_path / "up"
    before = sorted(os.listdir(tmp_path))
    with pytest.raises(BackupError, match="invalid object name"):
        store.put(name, source)
    with pytest.raises(BackupError, match="invalid object name"):
        store.get(name, tmp_path / "target")
    with pytest.raises(BackupError, match="invalid object name"):
        store.delete(name)
    with pytest.raises(BackupError, match="invalid object name"):
        store.exists(name)
    assert sorted(os.listdir(tmp_path)) == before and not outside.exists()
    assert os.listdir(tmp_path / "store") == [] and source.read_bytes() == b"data"


def test_traversal_cannot_delete_or_read_outside(tmp_path, store):
    victim = tmp_path / "victim"
    victim.write_bytes(b"precious")
    for name in ("../victim", "..", "store/../../victim", str(victim)):
        with pytest.raises(BackupError):
            store.delete(name)
        with pytest.raises(BackupError):
            store.get(name, tmp_path / "stolen")
    assert victim.read_bytes() == b"precious" and not (tmp_path / "stolen").exists()


def test_list_shows_only_real_objects(tmp_path, store):
    directory = tmp_path / "store"
    put_bytes(tmp_path, store, "real", b"1")
    (directory / "sub-directory").mkdir()
    (directory / "name with space").write_bytes(b"x")
    (directory / "half-written.0123456789abcdef.tmp~").write_bytes(b"x")
    (directory / "ünï").write_bytes(b"x")
    os.symlink(directory / "real", directory / "link-to-real")
    os.symlink(tmp_path, directory / "link-to-dir")
    os.symlink(tmp_path / "nowhere", directory / "dangling")
    os.mkfifo(directory / "pipe")
    assert store.list() == ["real"]


def test_planted_links_are_not_followed(tmp_path, store):
    """Storage is not trusted: a link dropped into it must not make us read or delete something else."""
    directory = tmp_path / "store"
    secret = tmp_path / "secret"
    secret.write_bytes(b"not an archive")
    os.symlink(secret, directory / "planted")
    assert not store.exists("planted")
    with pytest.raises(BackupError):
        store.get("planted", tmp_path / "download")
    assert not (tmp_path / "download").exists()
    with pytest.raises(BackupError, match="not a stored object"):
        store.delete("planted")
    assert secret.read_bytes() == b"not an archive" and os.path.islink(directory / "planted")
    put_bytes(tmp_path, store, "planted", b"new object")  # put replaces the link itself, not its target
    assert secret.read_bytes() == b"not an archive"
    assert not os.path.islink(directory / "planted") and get_bytes(tmp_path, store, "planted") == b"new object"
    os.mkfifo(directory / "pipe")  # must not hang
    with pytest.raises(BackupError, match="not a regular file"):
        store.get("pipe", tmp_path / "download")
    (directory / "a-directory").mkdir()
    with pytest.raises(BackupError):
        store.put("a-directory", secret)
    with pytest.raises(BackupError):
        store.get("a-directory", tmp_path / "download")
    with pytest.raises(BackupError):
        store.delete("a-directory")
    assert (directory / "a-directory").is_dir() and not store.exists("a-directory")


def test_put_is_atomic(tmp_path, store, monkeypatch):
    directory = tmp_path / "store"
    put_bytes(tmp_path, store, "object", b"old")
    source = tmp_path / "source"
    source.write_bytes(b"new" * 1000)
    seen = []
    real_fsync, real_replace = os.fsync, os.replace

    def watching_fsync(fd):
        # at the moment the data is synced it sits under a temporary name; the object is still the old one
        seen.append((sorted(os.listdir(directory)), (directory / "object").read_bytes()))
        real_fsync(fd)

    monkeypatch.setattr(destinations.os, "fsync", watching_fsync)
    store.put("object", source)
    listing, content = seen[0]
    assert content == b"old" and len(listing) == 2 and listing[0] == "object"
    assert listing[1].startswith("object.") and listing[1].endswith(".tmp~")
    assert not is_valid_object_name(listing[1])
    assert len(seen) >= 2  # the file, then the directory entry
    assert (directory / "object").read_bytes() == b"new" * 1000 and os.listdir(directory) == ["object"]

    def failing_replace(src, dst):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(destinations.os, "fsync", real_fsync)
    monkeypatch.setattr(destinations.os, "replace", failing_replace)
    source.write_bytes(b"newer")
    with pytest.raises(BackupError, match="disk-a.*Input/output error"):
        store.put("object", source)
    assert (directory / "object").read_bytes() == b"new" * 1000 and os.listdir(directory) == ["object"]
    with pytest.raises(BackupError):
        store.put("fresh", source)
    assert os.listdir(directory) == ["object"]  # neither the object nor a temporary file
    monkeypatch.setattr(destinations.os, "replace", real_replace)

    def failing_fsync(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(destinations.os, "fsync", failing_fsync)
    with pytest.raises(BackupError, match="No space left"):
        store.put("fresh", source)
    assert os.listdir(directory) == ["object"]


def test_put_and_get_with_bad_local_paths(tmp_path, store):
    with pytest.raises(BackupError, match="store"):
        store.put("object", tmp_path / "no-such-source")
    with pytest.raises(BackupError):
        store.put("object", tmp_path)  # a directory is not a file to upload
    assert store.list() == [] and os.listdir(tmp_path / "store") == []
    put_bytes(tmp_path, store, "object", b"data")
    with pytest.raises(BackupError):
        store.get("object", tmp_path / "missing-dir" / "target")
    target = tmp_path / "target"
    target.write_bytes(b"stale local copy")
    store.get("object", target)  # replaces a stale local file, atomically
    assert target.read_bytes() == b"data"
    assert sorted(os.listdir(tmp_path)) == ["store", "target"]
    link = tmp_path / "link-to-source"  # the local side is ours: a link to the file to upload is fine
    os.symlink(target, link)
    store.put("via-link", link)
    assert get_bytes(tmp_path, store, "via-link") == b"data"


def test_a_missing_directory_is_an_error_and_is_never_created(tmp_path):
    """An unmounted drive must not turn into a directory on the system disk."""
    mount_point = tmp_path / "not-mounted"
    destination = LocalDirectoryDestination("usb", mount_point)
    source = tmp_path / "source"
    source.write_bytes(b"data")
    for call in (
        lambda: destination.put("object", source),
        lambda: destination.get("object", tmp_path / "target"),
        lambda: destination.list(),
        lambda: destination.delete("object"),
        lambda: destination.exists("object"),
    ):
        with pytest.raises(BackupError, match="usb.*not an existing directory"):
            call()
    assert not mount_point.exists()
    mount_point.write_bytes(b"a file, not a directory")
    with pytest.raises(BackupError, match="not an existing directory"):
        destination.list()
    mount_point.unlink()
    mount_point.mkdir()  # "mounted" later: the same object now works
    destination.put("object", source)
    assert destination.list() == ["object"]


@pytest.mark.parametrize("bad", ["", "x" * 65, "line\nbreak", None, 5, b"name"])
def test_destination_name_is_validated(tmp_path, bad):
    with pytest.raises(BackupError, match="destination name"):
        LocalDirectoryDestination(bad, tmp_path)


def test_relative_directory_is_resolved_once(tmp_path, monkeypatch):
    (tmp_path / "rel").mkdir()
    monkeypatch.chdir(tmp_path)
    destination = LocalDirectoryDestination("rel", "rel")
    monkeypatch.chdir("/")
    assert destination.directory == str(tmp_path / "rel") and destination.list() == []
