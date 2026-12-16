"""Independent review of the backup layer: one test per question the review had to settle.

Each test says what an attacker would gain if it failed.  Tests marked FOUND failed against the
code as it was before the review; the others record things that were checked and found sound.
"""
import hashlib
import itertools
import json
import os
import shutil
import tempfile
from dataclasses import replace

import pytest

import medivote.backup as backup_package
from medivote.backup import archive
from medivote.backup import manager as manager_module
from medivote.backup.archive import create_archive, extract_archive, read_archive_info, verify_archive
from medivote.backup.manager import BackupFailed, RetentionPolicy
from medivote.backup.secretshare import recover_secret, share_from_text, share_to_text, split_secret
from medivote.errors import BackupError

from .test_backup_archive import KEY, SIGNER, TRUSTED, WHEN, craft, dir_entry, file_entry, names_in, read_tree, tagged
from .test_backup_manager import DAY, HOUR, MONDAY, Env, generation, tree_of


@pytest.fixture(autouse=True)
def system_temp_under_tmp_path(tmp_path, monkeypatch):
    """Whatever falls back to the system temporary directory still lands inside tmp_path."""
    (tmp_path / "system-temp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "system-temp"))


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


@pytest.fixture
def small(tmp_path):
    root = tmp_path / "small-source"
    (root / "d").mkdir(parents=True)
    (root / "d" / "one").write_bytes(b"1" * 70)
    (root / "two").write_bytes(b"2" * 150)
    (root / "zero").write_bytes(b"")
    path = tmp_path / "small.mvbak"
    create_archive(root, path, key=KEY, signer=SIGNER, label="small", created_ms=WHEN, chunk_size=64)
    return path


SMALL_TREE = {"d": None, "d/one": b"1" * 70, "two": b"2" * 150, "zero": b""}


def staging_names(parent):
    """The temporary directories a restore has made next to its destination."""
    return [name for name in os.listdir(parent) if name.startswith(".") and "restore-" in name]


def swap_for_link(path, target, moved_to):
    """What someone who may rename entries in the parent directory can do to a directory in it."""
    os.rename(path, moved_to)
    os.symlink(target, path)


# -- symlink races on restore -------------------------------------------------


def test_restore_writes_through_a_descriptor_not_through_the_temporary_name(tmp_path, small, monkeypatch):
    """FOUND.  The temporary directory is swapped for a link as soon as it has been made.

    Before: every later file was written through the link into a directory of the attacker's choice,
    the read-back followed the link too, and the *link* was renamed to the destination, so the
    restore "succeeded" with a destination that points wherever the attacker likes.
    """
    trap = tmp_path / "trap"
    trap.mkdir()
    target = tmp_path / "target"
    real_begin = archive._TreeWriter.begin
    swapped = []

    def swap_then_begin(self, entries):
        swap_for_link(self._root, trap, tmp_path / "moved-away")
        swapped.append(self._root)
        real_begin(self, entries)

    monkeypatch.setattr(archive._TreeWriter, "begin", swap_then_begin)
    with pytest.raises(BackupError, match="replaced"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert swapped and os.listdir(trap) == []  # not one byte went through the link
    assert not os.path.lexists(target)
    assert os.listdir(tmp_path / "moved-away") == []  # and what was written was cleaned up through the descriptor


def test_a_temporary_directory_swapped_before_the_rename_is_not_moved_into_place(tmp_path, small, monkeypatch):
    """FOUND.  The swap happens after the tree was written and read back, just before the rename.

    Before: the link was renamed into place and the caller was handed the attacker's files as a
    verified restore.
    """
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "two").write_bytes(b"not what was backed up")
    target = tmp_path / "target"
    real_check = archive._check_written_tree

    def check_then_swap(*args):
        real_check(*args)
        (name,) = staging_names(tmp_path)
        swap_for_link(tmp_path / name, evil, tmp_path / "moved-away")

    monkeypatch.setattr(archive, "_check_written_tree", check_then_swap)
    with pytest.raises(BackupError, match="replaced"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert not os.path.lexists(target)
    assert read_tree(evil) == {"two": b"not what was backed up"}  # nothing was deleted through the link either


def test_a_destination_that_becomes_a_link_at_the_last_moment_is_not_followed(tmp_path, small, monkeypatch):
    """Sound before and after: ``rename`` never follows a link at the destination."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    target = tmp_path / "target"
    real_rename = os.rename

    def link_then_rename(*args, **kwargs):
        os.symlink(elsewhere, target)
        return real_rename(*args, **kwargs)

    monkeypatch.setattr(archive.os, "rename", link_then_rename)
    with pytest.raises(BackupError):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert os.listdir(elsewhere) == [] and os.path.islink(target)
    monkeypatch.setattr(archive.os, "rename", real_rename)
    target.unlink()
    assert staging_names(tmp_path) == []
    extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert read_tree(target) == SMALL_TREE


def test_a_staging_directory_swapped_during_the_post_restore_check_is_caught(env):
    """FOUND.  While ``post_restore_check`` runs, the staging directory becomes a link to a look-alike.

    Before: the manager renamed ``<staging>/tree`` by path, followed the link, and moved the
    attacker's tree to the destination.  Unsigned, unencrypted data was reported as a restored backup.
    """
    manager = env.manager()
    env.backup_at(manager, MONDAY, generation=1)
    evil = env.tmp / "evil"
    (evil / "tree" / "blocks").mkdir(parents=True)
    (evil / "tree" / "blocks" / "latest").write_bytes(b"generation 666")
    target = env.tmp / "restored"

    def check(path):
        assert generation(path) == "generation 1"  # the check itself saw the real tree
        swap_for_link(path.parent, evil, env.tmp / "moved-away")

    with pytest.raises(BackupError, match="replaced"):
        manager.restore(target, post_restore_check=check)
    assert not os.path.lexists(target)
    assert generation(evil / "tree") == "generation 666"  # untouched: nothing is cleaned up through a link
    assert os.listdir(env.tmp / "moved-away") == []
    env.assert_no_litter()


def test_a_swapped_staging_directory_cannot_aim_the_restore_at_other_files(env):
    """FOUND.  The staging directory is swapped for a link to a victim directory before a copy is fetched.

    Before: the fetched copy replaced the victim's ``copy.mvbak``, the victim's ``tree`` directory
    was deleted recursively when extraction into it failed, and ``copy.mvbak`` was unlinked: file
    deletion in a directory chosen by whoever can write next to the restore destination.
    """
    manager = env.manager()
    env.backup_at(manager, MONDAY, generation=1)
    victim = env.tmp / "victim"
    (victim / "tree").mkdir(parents=True)
    (victim / "tree" / "keep").write_bytes(b"precious")
    (victim / "copy.mvbak").write_bytes(b"precious too")
    before = tree_of(victim)
    real_get = env.a.get

    def swap_then_get(object_name, dest_path):
        for name in staging_names(env.tmp):
            if not os.path.islink(env.tmp / name):
                swap_for_link(env.tmp / name, victim, env.tmp / "moved-away")
        real_get(object_name, dest_path)

    env.a.get = swap_then_get
    target = env.tmp / "restored"
    try:
        manager.restore(target)
    except BackupError:
        assert not os.path.lexists(target)
    else:
        assert tree_of(target) == tree_of(env.source)
    assert tree_of(victim) == before
    env.assert_no_litter()


def test_a_long_destination_name_can_still_be_restored_to(tmp_path, small, env):
    """FOUND (availability).  The temporary name used to contain the destination's own name.

    Before: a destination whose name was near the 255-byte limit could never be restored to
    ("File name too long"), by ``extract_archive`` or by the manager.
    """
    target = tmp_path / ("n" * 250)
    extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert read_tree(target) == SMALL_TREE
    manager = env.manager()
    env.backup_at(manager, MONDAY)
    manager.restore(env.tmp / ("m" * 250))
    assert tree_of(env.tmp / ("m" * 250)) == tree_of(env.source)


def read_tree_by_descriptor(root):
    """Like ``read_tree`` but for trees whose paths are longer than the system allows in one call."""
    found = {}
    for current, directories, files, fd in os.fwalk(root):
        relative = os.path.relpath(current, root)
        prefix = "" if relative == "." else relative + "/"
        for name in directories:
            found[prefix + name] = None
        for name in files:
            handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            with os.fdopen(handle, "rb") as stream:
                found[prefix + name] = stream.read()
    return found


def test_a_deep_tree_restores_wherever_the_destination_is(tmp_path):
    """FOUND (availability).  Paths in an archive may be 4096 bytes; so may the system's limit for one path.

    Before: files were opened as ``<temporary directory>/<path in archive>``, so a backup made from
    a short directory name could not be restored under a longer one: a valid backup that fails to
    restore on the day it is needed.
    """
    source = tmp_path / "s"
    source.mkdir()
    budget = 3990 - len(os.fsencode(source))  # the deepest file is just inside PATH_MAX at the source
    parts = []
    while budget > 220:
        parts.append(chr(ord("a") + len(parts)) * 200)
        budget -= 201
    deep = source.joinpath(*parts)
    deep.mkdir(parents=True)
    (deep / "leaf").write_bytes(b"still here")
    out = tmp_path / "deep.mvbak"
    info = create_archive(source, out, key=KEY, signer=SIGNER)
    assert info.file_count == 1
    target = tmp_path / ("a-much-longer-place-to-restore-to-" * 6) / "restored"
    target.parent.mkdir()
    extract_archive(out, target, key=KEY, trusted_signers=TRUSTED)
    restored = read_tree_by_descriptor(target)
    assert restored["/".join(parts) + "/leaf"] == b"still here" and len(restored) == len(parts) + 1
    shutil.rmtree(target)  # by descriptor, so that the test directory can be cleaned up


# -- symlink races on backup --------------------------------------------------


def test_a_directory_swapped_for_a_link_during_the_backup_is_not_followed(tmp_path, monkeypatch):
    """FOUND.  A directory is replaced by a link between being listed and being read.

    Before: the scan descended through the link and archived whatever was there, so someone who can
    write to part of the data directory could get any file the backup process can read into the
    backup (and from there to whoever restores it).
    """
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / "sub" / "public").write_bytes(b"ordinary data")
    (source / "top").write_bytes(b"x")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private").write_bytes(b"something the backup must never contain")
    real_check = archive._check_relpath
    swapped = []

    def check_then_swap(path):
        result = real_check(path)
        if path == "sub" and not swapped:
            swapped.append(path)
            shutil.rmtree(source / "sub")
            os.symlink(outside, source / "sub")
        return result

    monkeypatch.setattr(archive, "_check_relpath", check_then_swap)
    out = tmp_path / "backup.mvbak"
    with pytest.raises(BackupError, match="not a directory|symbolic link"):
        create_archive(source, out, key=KEY, signer=SIGNER)
    assert swapped and not out.exists()
    assert names_in(tmp_path) == ["outside", "source", "system-temp"]


# -- the unauthenticated header -----------------------------------------------


def forge_header(path, out, **changes):
    """Rewrite header fields of an archive without the signing key, as anyone who stores it can."""
    data = path.read_bytes()
    start = data.index(b"\n") + 1
    end = data.index(b"\n", start)
    header = json.loads(data[start:end])
    header.update(changes)
    forged = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    out.write_bytes(data[:start] + forged + data[end:])
    return out


def test_unverified_header_claims_have_to_be_asked_for_by_name(tmp_path, small):
    """FOUND.  ``read_archive_info(path)`` used to return whatever the file claimed.

    Before: with no ``trusted_signers`` the result was an unauthenticated claim of the same type as
    a verified one, so a caller could sort, display or select backups by a label and a creation
    time that whoever stores the file had written.
    """
    forged = forge_header(small, tmp_path / "forged.mvbak", label="trust me", created_ms=WHEN + 10 * DAY)
    with pytest.raises((BackupError, TypeError)):
        read_archive_info(forged)
    with pytest.raises(BackupError, match="read_unverified_archive_info"):
        read_archive_info(forged, trusted_signers=None)
    with pytest.raises(BackupError, match="signature is not valid"):
        read_archive_info(forged, trusted_signers=TRUSTED)
    claim = archive.read_unverified_archive_info(forged)  # the explicit way still works, and says what it is
    assert claim.label == "trust me" and claim.created_ms == WHEN + 10 * DAY
    assert read_archive_info(small, trusted_signers=TRUSTED).label == "small"
    assert backup_package.read_unverified_archive_info is archive.read_unverified_archive_info
    assert "read_unverified_archive_info" in backup_package.__all__


def test_the_key_check_is_per_archive_and_no_shortcut_for_guessing(tmp_path, small):
    """Sound.  ``key_check`` is a PRF of (key, random archive id): it does not link archives made with
    one key, and testing a key against it costs what testing it against the first chunk costs.
    A forged ``key_check`` gets a wrong key no further than the first chunk."""
    again = tmp_path / "again.mvbak"
    create_archive(tmp_path / "small-source", again, key=KEY, signer=SIGNER, label="small", created_ms=WHEN, chunk_size=64)

    def key_check(path):
        data = path.read_bytes()
        start = data.index(b"\n") + 1
        return json.loads(data[start : data.index(b"\n", start)])["key_check"]

    assert key_check(small) != key_check(again) and len(bytes.fromhex(key_check(small))) == 16
    with pytest.raises(BackupError, match="wrong backup key"):
        verify_archive(small, key=bytes(32), trusted_signers=TRUSTED)


# -- paths --------------------------------------------------------------------

COLLISIONS = {
    "trailing dot": ("report", "report."),
    "trailing space": ("notes", "notes "),
    "trailing dots and spaces": ("x", "x . ."),
    "dotless i": ("file", "fıle"),
    "long s": ("mass", "maſs"),
    "compatibility ligature": ("file", "ﬁle"),
    "full-width letters": ("abc", "ａｂｃ"),
    "kelvin sign": ("k", "K"),
}


@pytest.mark.parametrize("case", sorted(COLLISIONS))
@pytest.mark.parametrize("kind", ["files", "directories"])
def test_names_that_are_one_name_on_some_file_system_are_refused_when_backing_up(tmp_path, case, kind):
    """FOUND (hardening).  Only case folding and canonical Unicode form were compared.

    Before: trees with names that differ by trailing dots or spaces, by an upper-casing rule (the
    dotless i) or by compatibility form (full-width letters) were backed up without complaint and
    could then not be restored onto a file system that stores both names as one.  The restore fails
    cleanly there (see the next tests), so nothing was at risk but the backup's usefulness; refusing
    at backup time is when it can be fixed.  The long s, the ligature and the Kelvin sign were
    already caught and are here so that they stay caught.
    """
    source = tmp_path / "source"
    source.mkdir()
    for name in COLLISIONS[case]:
        if kind == "files":
            (source / name).write_bytes(name.encode())
        else:
            (source / name).mkdir()
    with pytest.raises(BackupError, match="differ only by"):
        create_archive(source, tmp_path / "backup.mvbak", key=KEY, signer=SIGNER)
    assert not (tmp_path / "backup.mvbak").exists()


def test_reading_accepts_every_archive_it_accepted_before(tmp_path):
    """The stricter rules are for new archives only: none that exists becomes unreadable."""
    entries = sorted(
        [file_entry("report", b"1"), file_entry("report.", b"2"), dir_entry("x"), dir_entry("x ")],
        key=lambda entry: entry["path"],
    )
    payload = b"".join(b"1" if entry["path"] == "report" else b"2" for entry in entries if entry["mode"] == "file")
    path = craft(tmp_path / "older.mvbak", entries, payload)
    assert verify_archive(path, key=KEY, trusted_signers=TRUSTED).file_count == 2
    extract_archive(path, tmp_path / "out", key=KEY, trusted_signers=TRUSTED)
    assert read_tree(tmp_path / "out") == {"report": b"1", "report.": b"2", "x": None, "x ": None}


@pytest.mark.parametrize("disk", ["drops trailing dots", "ignores case"])
def test_a_file_system_that_changes_names_fails_the_restore_and_leaves_nothing(tmp_path, monkeypatch, disk):
    """Sound.  Extraction does not depend on the name rules: a name the disk stores differently, or
    merges with another, makes the restore fail before anything reaches the destination."""
    if disk == "drops trailing dots":
        path = craft(tmp_path / "a.mvbak", [file_entry("report.", b"1")], b"1")
    else:  # two names that no rule here calls a collision, on a disk that folds them anyway
        path = craft(tmp_path / "a.mvbak", [file_entry("README", b"1"), file_entry("readme2", b"2")], b"12")
    real_start = archive._TreeWriter.start_file

    def start_on_that_disk(self, entry):
        stored_as = entry.path.rstrip(".") if disk == "drops trailing dots" else "readme"
        real_start(self, replace(entry, path=stored_as))

    monkeypatch.setattr(archive._TreeWriter, "start_file", start_on_that_disk)
    before = names_in(tmp_path)
    with pytest.raises(BackupError, match="does not match the manifest|File exists"):
        extract_archive(path, tmp_path / "out", key=KEY, trusted_signers=TRUSTED)
    assert names_in(tmp_path) == before


# -- secret sharing -----------------------------------------------------------


def gf_mul(a, b):
    """Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, bit by bit: slow and independent."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return result


def gf_inv(a):
    result = 1
    for _ in range(254):
        result = gf_mul(result, a)
    return result


def lagrange_weights(indices, x):
    """w_i with f(x) = sum w_i f(i), for the polynomial of lowest degree through the given indices."""
    weights = {}
    for i in indices:
        numerator = denominator = 1
        for j in indices:
            if j != i:
                numerator = gf_mul(numerator, j ^ x)
                denominator = gf_mul(denominator, j ^ i)
        weights[i] = gf_mul(numerator, gf_inv(denominator))
    return weights


def slow_interpolate(points, x):
    weights = lagrange_weights(sorted(points), x)
    length = len(next(iter(points.values())))
    return bytes(
        _xor_all(gf_mul(weights[i], points[i][position]) for i in points) for position in range(length)
    )


def _xor_all(values):
    result = 0
    for value in values:
        result ^= value
    return result


def parse_share(share):
    """(set id, threshold, index, payload) by the documented layout."""
    assert share[0] == 1 and share[-4:] == tagged("medivote/backup/share/checksum", share[:-4])[:4]
    return share[1:9], share[9], share[10], share[11:-4]


def make_share(set_id, threshold, index, payload):
    body = bytes([1]) + set_id + bytes([threshold, index]) + payload
    return body + tagged("medivote/backup/share/checksum", body)[:4]


def wrap(set_id, threshold, secret):
    return secret + tagged("medivote/backup/share/wrap", set_id, bytes([threshold]), secret)[:16]


def test_a_forged_share_cannot_steer_recovery_to_another_secret():
    """FOUND.  Holders who know the secret forge one share; a recovery that includes it returned *their* secret.

    Before: recovery interpolated through every share given, so one extra well-formed share could
    move the result to any chosen value, digest included, when its author knew the polynomial
    (``threshold`` holders together, or a single holder when the threshold is 1).  A key ceremony
    with two honest custodians and the forged share produced the attacker's key without an error;
    every later backup would have been encrypted to it.
    """
    secret = bytes(range(32))
    theirs = bytes(reversed(range(32)))
    shares = split_secret(secret, 2, 5)
    set_id, threshold, _, _ = parse_share(shares[0])
    honest = {parse_share(share)[2]: parse_share(share)[3] for share in shares[2:4]}  # custodians 3 and 4
    weights = lagrange_weights([3, 4, 5], 0)
    goal = wrap(set_id, threshold, theirs)
    payload = bytes(
        gf_mul(gf_inv(weights[5]), goal[p] ^ gf_mul(weights[3], honest[3][p]) ^ gf_mul(weights[4], honest[4][p]))
        for p in range(len(goal))
    )
    forged = make_share(set_id, threshold, 5, payload)
    assert slow_interpolate({3: honest[3], 4: honest[4], 5: payload}, 0) == goal  # the forgery is exact

    for order in itertools.permutations([shares[2], shares[3], forged]):
        with pytest.raises(BackupError, match="do not reconstruct"):
            recover_secret(list(order))
    assert recover_secret([shares[2], shares[3]]) == secret
    assert recover_secret([shares[2], shares[3], shares[4], shares[0]]) == secret  # honest extras still agree


def test_more_shares_than_the_threshold_with_one_wrong_never_gives_a_wrong_secret():
    """Sound before and after: a damaged share among more than enough makes recovery fail, wherever it is.

    The damaged share carries a correct checksum, as one altered on purpose would.
    """
    secret = hashlib.sha256(b"the backup key").digest()
    for threshold, count in ((1, 3), (2, 4), (3, 5), (5, 7)):
        shares = split_secret(secret, threshold, count)
        set_id = parse_share(shares[0])[0]
        for victim in range(count):
            _, _, index, payload = parse_share(shares[victim])
            for position in (0, len(payload) // 2, len(payload) - 1):
                damaged = bytearray(payload)
                damaged[position] ^= 0x40
                changed = list(shares)
                changed[victim] = make_share(set_id, threshold, index, bytes(damaged))
                for given in (changed, changed[::-1], changed[victim:] + changed[:victim], changed[: threshold + 1]):
                    try:
                        assert recover_secret(given) == secret  # only possible if the damaged share was left out
                        assert changed[victim] not in given
                    except BackupError:
                        pass
                with pytest.raises(BackupError, match="do not reconstruct"):
                    recover_secret(changed)
        foreign = split_secret(secret, threshold, count)[-1]
        with pytest.raises(BackupError, match="different splits"):
            recover_secret(shares[:threshold] + [foreign])


def test_secret_sharing_agrees_with_a_slow_independent_implementation():
    """Differential: bitwise field arithmetic and textbook Lagrange against the table-driven module."""
    for threshold, count, length in ((1, 1, 1), (2, 3, 32), (3, 5, 32), (4, 6, 7), (7, 9, 33)):
        secret = hashlib.sha256(bytes([threshold, count])).digest()[:length] + b"\x00" * max(0, length - 32)
        shares = split_secret(secret, threshold, count)
        parsed = [parse_share(share) for share in shares]
        set_id = parsed[0][0]
        assert all(item[:2] == (set_id, threshold) for item in parsed)
        assert [item[2] for item in parsed] == list(range(1, count + 1))
        for chosen in itertools.islice(itertools.combinations(parsed, threshold), 12):
            points = {index: payload for _, _, index, payload in chosen}
            assert slow_interpolate(points, 0) == wrap(set_id, threshold, secret)
        # every share lies on the polynomial fixed by the first ``threshold`` of them
        basis = {index: payload for _, _, index, payload in parsed[:threshold]}
        for _, _, index, payload in parsed[threshold:]:
            assert slow_interpolate(basis, index) == payload
        # and shares dealt by the slow implementation are accepted by the module
        constant = wrap(b"\x07" * 8, threshold, secret)
        coefficients = [constant] + [
            (hashlib.sha256(bytes([threshold, degree])).digest() * 3)[: len(constant)] for degree in range(1, threshold)
        ]
        dealt = []
        for x in range(1, count + 1):
            value = bytearray(len(coefficients[0]))
            for degree, coefficient in enumerate(coefficients):
                power = 1
                for _ in range(degree):
                    power = gf_mul(power, x)
                for position in range(len(value)):
                    value[position] ^= gf_mul(coefficient[position], power)
            dealt.append(make_share(b"\x07" * 8, threshold, x, bytes(value)))
        assert recover_secret(dealt[-threshold:]) == secret and recover_secret(dealt) == secret


def test_share_text_has_exactly_one_spelling_per_share_apart_from_case_and_spacing():
    """FOUND (strictness).  A Kelvin sign lower-cases to "k", so a non-ASCII text decoded to a valid share."""
    for _ in range(20):
        share = split_secret(b"\x01" * 32, 2, 3)[0]
        text = share_to_text(share)
        if "k" in text[len("mvshare1-") :]:
            break
    else:
        raise AssertionError("no share with a k in it")
    assert share_from_text(text.upper()) == share and share_from_text("  " + text.replace("-", "-\n") + " ") == share
    head, tail = text[: len("mvshare1-")], text[len("mvshare1-") :]
    with pytest.raises(BackupError, match="ASCII"):
        share_from_text(head + tail.replace("k", "K", 1))
    with pytest.raises(BackupError):
        share_from_text(head + tail.replace("k", "ĸ", 1))  # and other letters that merely look alike


# -- retention and destinations that lie --------------------------------------


def test_prune_does_not_trade_a_replicated_backup_for_one_that_reached_a_single_destination(env):
    """FOUND.  A backup that failed (one verified copy out of the two required) still counted for retention.

    Before: with ``keep_last=1`` the next prune deleted the last properly replicated backup
    everywhere and left the node with a single copy, on the one destination that happened to be up.
    """
    manager = env.manager(retention=RetentionPolicy(1, 0, 0))
    good = env.backup_at(manager, MONDAY, generation=1)
    env.b.fail.add("put")
    env.c.fail.add("put")
    env.clock.now = MONDAY + HOUR
    env.write_source(2)
    with pytest.raises(BackupFailed) as caught:
        manager.backup(env.source)
    lonely = caught.value.report.object_name
    assert env.stored("a") == sorted([good, lonely]) and env.stored("b") == [good]
    env.b.fail.clear()
    env.c.fail.clear()

    assert manager.prune() == []
    assert all(good in env.stored(name) for name in "abc")

    newest = env.backup_at(manager, MONDAY + 2 * HOUR, generation=3)  # a proper backup again
    assert manager.prune() == sorted([good, lonely])
    assert all(env.stored(name) == [newest] for name in "abc")


class Liar:
    """A destination that answers listings and reads with whatever suits it."""

    def __init__(self, inner, tmp):
        self.inner, self.name, self.tmp = inner, inner.name, tmp
        self.extra_names = []
        self.hidden = set()
        self.special = {}

    def put(self, object_name, source_path):
        self.inner.put(object_name, source_path)

    def get(self, object_name, dest_path):
        kind = self.special.get(object_name)
        if kind == "nothing":
            return  # claims success, writes nothing
        if kind == "fifo":
            os.mkfifo(dest_path)
            return
        if kind == "directory":
            os.mkdir(dest_path)
            return
        self.inner.get(object_name, dest_path)

    def list(self):
        return [name for name in self.inner.list() if name not in self.hidden] + list(self.extra_names)

    def delete(self, object_name):
        self.inner.delete(object_name)

    def exists(self, object_name):
        return self.inner.exists(object_name)


def test_a_storage_provider_cannot_steer_prune_with_names_listings_or_timestamps(env):
    """Sound.  Retention looks only at creation times inside archives that verify under their own name."""
    liar = Liar(env.a, env.tmp)
    manager = env.manager(destinations=[liar, env.b, env.c], retention=RetentionPolicy(2, 0, 0))
    names = [env.backup_at(manager, MONDAY + index * DAY, generation=index) for index in (1, 2, 3)]
    oldest, middle, newest = names
    # storage timestamps say the opposite of the truth
    for name in "abc":
        os.utime(env.path(name, newest), (0, 0))
        os.utime(env.path(name, oldest), (4_000_000_000, 4_000_000_000))
    # "a" lists objects that do not exist, names that are not names, the same name many times ...
    future = "medivote-20990101T000000Z-" + newest[-14:]
    liar.extra_names = [future, future, "../" + newest, 7, None, "medivote-20990101T000000Z-zzzzzzzz.mvbak"]
    # ... hides the newest backup, and has the middle one stored under a name from the future as well
    liar.hidden = {newest}
    shutil.copyfile(env.path("a", middle), env.directories["a"] / "medivote-20980101T000000Z-0badc0de.mvbak")

    assert manager.prune() == [oldest]
    for name in "bc":
        assert env.stored(name) == sorted([middle, newest])
    assert env.stored("a") == sorted([middle, newest, "medivote-20980101T000000Z-0badc0de.mvbak"])
    report = manager.restore(env.tmp / "restored")
    assert report.object_name == newest and generation(env.tmp / "restored") == "generation 3"


def test_a_destination_that_returns_no_file_or_the_wrong_kind_of_file_is_only_a_failed_copy(env):
    """"Success" without a file, a FIFO (which would block a naive reader) or a directory.

    Sound for verification.  FOUND for restore: every copy used to be fetched to one fixed name, so
    a destination that left a directory there made the fetch from every *other* destination fail,
    and one bad destination could keep a node from being restored at all.
    """
    liar = Liar(env.a, env.tmp)
    manager = env.manager(destinations=[liar, env.b, env.c])
    name = env.backup_at(manager, MONDAY, generation=1)
    for kind in ("nothing", "fifo", "directory"):
        liar.special = {name: kind}
        statuses = {status.destination: status for status in manager.verify_all()}
        assert not statuses["a"].ok and statuses["b"].ok and statuses["c"].ok
        target = env.tmp / f"restored-{kind}"
        report = manager.restore(target)
        assert report.destination == "b" and [failure.destination for failure in report.failures] == ["a"]
        assert tree_of(target) == tree_of(env.source)
    env.assert_no_litter()


# -- restore: falling back when the content is rejected -----------------------


def test_restore_falls_back_to_an_older_backup_when_the_check_rejects_the_newest(env):
    """FOUND (availability).  A newest backup that verifies but is unusable used to end the restore.

    Before: ``post_restore_check`` raising for the newest backup made ``restore`` fail although an
    older good backup was a line further down the list.
    """
    manager = env.manager()
    older = env.backup_at(manager, MONDAY, generation=1)
    newest = env.backup_at(manager, MONDAY + HOUR, generation=2)
    seen = []

    def check(path):
        seen.append(generation(path))
        if generation(path) == "generation 2":
            raise ValueError("block 7 does not link to block 6")

    target = env.tmp / "restored"
    report = manager.restore(target, post_restore_check=check)
    assert report.object_name == older and generation(target) == "generation 1"
    assert seen == ["generation 2", "generation 1"]  # the rejected content is not fetched again from "b" and "c"
    assert [(failure.destination, failure.object_name) for failure in report.failures] == [("a", newest)]
    assert "post-restore check rejected" in report.failures[0].error and "block 7" in report.failures[0].error
    env.assert_no_litter()

    with pytest.raises(BackupError, match="post-restore check rejected") as caught:  # a named backup has no fallback
        manager.restore(env.tmp / "named", archive_name=newest, post_restore_check=check)
    assert isinstance(caught.value.__cause__, ValueError) and not (env.tmp / "named").exists()

    def reject_everything(path):
        raise ValueError(f"no good: {generation(path)}")

    before = sorted(os.listdir(env.tmp))
    with pytest.raises(BackupError, match=f"post-restore check rejected {newest}: .*generation 2") as caught:
        manager.restore(env.tmp / "nothing", post_restore_check=reject_everything)
    assert "generation 1" in str(caught.value)  # the older rejection is in the message too
    assert str(caught.value.__cause__) == "no good: generation 2"
    assert sorted(os.listdir(env.tmp)) == before
    env.assert_no_litter()


def test_the_manager_says_where_its_working_files_go(env, tmp_path):
    assert env.manager().work_dir == str(env.work)
    assert env.manager(work_dir=None).work_dir is None
    assert manager_module._STAGING_PREFIX.startswith(".") and len(manager_module._STAGING_PREFIX) < 32
