"""Round 6 review of the backup code: what changed, each with a test that fails without the change.

In-process and fast.  The drills with real processes are in
``tests/integration/test_backup_drill.py`` (marked ``slow``).

* ``medivote backup allow-signing``: the one step that lets a restored
  validator sign again, and every way of doing it by accident.
* The height a restored validator may sign from is never lowered.
* Key recovery says *which* share is from another split, and which share is
  wrong when there is one share more than the threshold.
* ``backup verify`` fails when a destination holds no copy of a backup that
  another destination holds.
* ``backup restore`` is not stopped by one ``--from`` directory that is gone.
* A restore that cannot *write* (disk full) stops; it does not fall back to
  an older backup that happens to fit.
* A failed ``backup create`` or ``backup restore`` says what state it left.
"""
import errno
import json
import os
import time

import pytest

from medivote.backup import manager as manager_module
from medivote.backup import secretshare
from medivote.backup.chain import (
    allow_signing_after_restore,
    generate_backup_key,
    recover_backup_key,
    restore_marker,
    split_backup_key,
)
from medivote.chain.consensus.signguard import RESTORE_MARKER_FILE, RestoreMarker, SignGuard, write_restore_marker
from medivote.cli import build_parser
from medivote.errors import BackupError

from .test_cli_backup import Site, site  # noqa: F401  (fixture)
from .test_cli_genesis_store import field
from .test_cli_main import (  # noqa: F401  (fixtures)
    cli_environment,
    fails,
    no_secret_in,
    no_terminal,
    ok,
    ok_json,
    run,
)

D1, D2 = b"\x01" * 32, b"\x02" * 32
PREVOTE = "prevote"


def parser_of(name):
    group = next(a for a in build_parser()._actions if isinstance(a.choices, dict)).choices["backup"]
    return next(a for a in group._actions if isinstance(a.choices, dict)).choices[name]


def restored_site(site, tmp_path, name="restored"):
    """A backup of ``site`` (height 4) restored with the command; the directory and its marker file."""
    assert site.create()[0] == 0
    into = tmp_path / name
    code, out, err = site.restore(into, "--min-height", "4")
    assert code == 0 and field(out, "chain height") == "4"
    return into, into / RESTORE_MARKER_FILE


def allow(directory, *more):
    return ["backup", "allow-signing", directory, *more]


# -- backup allow-signing: the contract every command keeps ---------------------------------------------------


def test_allow_signing_help_says_what_it_does_writes_and_refuses_and_names_its_json_keys(capsys):
    with pytest.raises(SystemExit) as stop:
        build_parser().parse_args(["backup", "allow-signing", "--help"])
    assert stop.value.code == 0
    text = " ".join(capsys.readouterr().out.split())
    for needed in (
        "Writes: restore-marker.json in DATA_DIR",
        "Refuses: a directory without a restore marker",
        "no default for either height",
        "never lowered",
        "the OTHER validators",
        "Restart the node afterwards",
        "Exit status: 0 success, 1 a check failed or it could not be done, 2 usage error.",
    ):
        assert needed in text, needed
    documented = set(parser_of("allow-signing").get_default("json_keys"))
    assert documented == {"data_dir", "network_height", "restored_height", "signed_through", "signs_again_from"}
    for key in documented:
        assert f"{key}: " in text


def test_allow_signing_reads_no_key_and_takes_no_password_or_secret_option():
    options = [flag for action in parser_of("allow-signing")._actions for flag in action.option_strings]
    assert sorted(options) == sorted(
        ["-h", "--help", "--json", "--network-height", "--restored-height", "--network-stopped-at-restored-height"]
    )
    for action in parser_of("allow-signing")._actions:  # neither height has a default: both must be typed
        if action.dest in ("network_height", "restored_height"):
            assert action.required and action.default is None


def test_the_backup_group_lists_allow_signing_and_restore_points_to_it(site, capsys, tmp_path):
    assert site.create()[0] == 0
    code, out, err = site.restore(tmp_path / "r")
    assert code == 0 and "'medivote backup allow-signing' is the step that lets it sign again" in out
    with pytest.raises(SystemExit):
        build_parser().parse_args(["backup", "--help"])
    assert "allow-signing" in capsys.readouterr().out


# -- backup allow-signing: what it does, and that it cannot be done by accident ---------------------------------


def test_a_restored_directory_signs_nothing_until_allow_signing_and_then_only_above_the_height_given(site, capsys, tmp_path):
    into, marker = restored_site(site, tmp_path)
    guard_file = into / "guard" / "signguard-test.json"
    guard_file.parent.mkdir()
    assert json.loads(marker.read_text())["signed_through"] is None
    guard = SignGuard(guard_file)
    assert guard.blocked_by_restore and not guard.authorize(5, 0, PREVOTE, D1) and not guard.authorize(900, 0, PREVOTE, D1)
    guard.close()

    shown = ok_json(capsys, *allow(into, "--network-height", "40", "--restored-height", "4"))
    assert set(shown) == set(parser_of("allow-signing").get_default("json_keys"))
    assert shown == {
        "data_dir": str(into), "network_height": 40, "restored_height": 4, "signed_through": 41, "signs_again_from": 42,
    }
    assert restore_marker(into) == RestoreMarker(4, 41)
    guard = SignGuard(guard_file)
    assert not guard.blocked_by_restore and guard.restore_floor == 41
    for height in (5, 40, 41):  # everything it may have signed before it was lost
        assert not guard.authorize(height, 0, PREVOTE, D2)
    assert guard.authorize(42, 0, PREVOTE, D2)
    guard.close()

    # The text form says the same, and what to do next.
    out = ok(capsys, *allow(into, "--network-height", "40", "--restored-height", "4"))  # the same again changes nothing
    assert field(out, "signs nothing at or below height") == "41" and field(out, "signs again from height") == "42"
    assert "stop the node if it runs and start it again" in out
    assert restore_marker(into) == RestoreMarker(4, 41)


def test_every_way_of_allowing_signing_by_accident_is_refused_and_changes_nothing(site, capsys, tmp_path):
    into, marker = restored_site(site, tmp_path)
    before = marker.read_bytes()
    cases = [
        ((), 2, None),  # no height at all
        (("--network-height", "40"), 2, None),  # the confirmation is not optional
        (("--restored-height", "4"), 2, None),
        (("--network-height", "forty", "--restored-height", "4"), 2, None),
        (("--network-height", "40", "--restored-height", "5"), 1, "is not the height this directory was restored at"),
        (("--network-height", "40", "--restored-height", "3"), 1, "is not the height this directory was restored at"),
        (("--network-height", "3", "--restored-height", "4"), 1, "the network cannot be behind its own backup"),
        (("--network-height", "4", "--restored-height", "4"), 1, "is the height of the restored copy itself"),
        (("--network-height", "-1", "--restored-height", "4"), 2, "must not be negative"),
        (("--network-height", "40", "--restored-height", "-4"), 2, "must not be negative"),
        (("--network-height", str(2**53), "--restored-height", "4"), 1, "nothing was changed"),
    ]
    for argv, code, match in cases:
        got, out, err = run(capsys, *allow(into, *argv))
        assert got == code and out == "", (argv, got, out, err)
        if match is not None:
            assert match in err, (argv, err)
        if code == 1:
            assert "nothing was changed" in err
        assert marker.read_bytes() == before, argv
        no_secret_in(out + err, *site.secrets())
    # The flag alone does nothing, and does not excuse a wrong height.
    assert run(capsys, *allow(into, "--network-stopped-at-restored-height"))[0] == 2
    fails(capsys, *allow(into, "--network-height", "3", "--restored-height", "4", "--network-stopped-at-restored-height"),
          match="cannot be behind its own backup")
    assert marker.read_bytes() == before

    # A directory that was not restored (the node's own): nothing to allow, nothing written.
    fails(capsys, *allow(site.data, "--network-height", "40", "--restored-height", "4"), match="holds no restore marker")
    assert not (site.data / RESTORE_MARKER_FILE).exists()
    fails(capsys, *allow(tmp_path / "nowhere", "--network-height", "40", "--restored-height", "4"), match="holds no restore marker")
    assert not (tmp_path / "nowhere").exists()
    # A marker that cannot be read is not replaced by a fresh one.
    damaged = tmp_path / "damaged"
    damaged.mkdir()
    (damaged / RESTORE_MARKER_FILE).write_text("{}")
    fails(capsys, *allow(damaged, "--network-height", "40", "--restored-height", "4"), match="cannot be read")
    assert (damaged / RESTORE_MARKER_FILE).read_text() == "{}"


def test_the_whole_network_stopped_at_the_backup_height_has_to_be_said_in_so_many_words(site, capsys, tmp_path):
    into, marker = restored_site(site, tmp_path)
    fails(capsys, *allow(into, "--network-height", "4", "--restored-height", "4"), match="--network-stopped-at-restored-height")
    shown = ok_json(capsys, *allow(into, "--network-height", "4", "--restored-height", "4", "--network-stopped-at-restored-height"))
    assert (shown["signed_through"], shown["signs_again_from"]) == (5, 6)  # the least that can be right


def test_the_height_can_be_raised_and_is_never_lowered(site, capsys, tmp_path):
    into, marker = restored_site(site, tmp_path)
    ok(capsys, *allow(into, "--network-height", "40", "--restored-height", "4"))
    out, err = fails(capsys, *allow(into, "--network-height", "39", "--restored-height", "4"), match="never lowered")
    assert "nothing was changed" in err and restore_marker(into) == RestoreMarker(4, 41)
    fails(capsys, *allow(into, "--network-height", "4", "--restored-height", "4", "--network-stopped-at-restored-height"), match="never lowered")
    assert ok_json(capsys, *allow(into, "--network-height", "60", "--restored-height", "4"))["signed_through"] == 61
    assert restore_marker(into) == RestoreMarker(4, 61)
    # The library function, which the command calls, holds the rule itself.
    with pytest.raises(BackupError, match="never lowered"):
        allow_signing_after_restore(into, 60)
    assert allow_signing_after_restore(into, 61) == RestoreMarker(4, 61)
    assert allow_signing_after_restore(into, 62) == RestoreMarker(4, 62)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    write_restore_marker(fresh, RestoreMarker(7))
    assert allow_signing_after_restore(fresh, 8) == RestoreMarker(7, 8)  # the first word is free above the restored height


# -- key recovery says which share --------------------------------------------------------------------------------


def lying(share_text):
    """A share of the right split with the right checksum and a wrong value."""
    share = secretshare._decode(secretshare.share_from_text(share_text))
    payload = bytes([share.payload[0] ^ 0x80]) + share.payload[1:]
    forged = secretshare._Share(share.set_id, share.threshold, share.index, payload)
    return secretshare.share_to_text(secretshare._encode(forged))


def refusal(shares):
    with pytest.raises(BackupError) as caught:
        recover_backup_key(shares)
    text = str(caught.value)
    for share in shares:  # a position, never the content
        assert share not in text and share[len("mvshare1-") :][:12] not in text
    return text


def test_a_share_of_another_split_is_named_by_its_position():
    key = generate_backup_key()
    first, second = split_backup_key(key, 3, 5), split_backup_key(key, 3, 5)  # the same key, split twice
    assert recover_backup_key(first[:3]) == recover_backup_key(second[2:]) == key
    assert "share 3 of 3 is from a different split" in refusal([first[0], first[1], second[2]])
    assert "share 1 of 4 is from a different split" in refusal([second[4], first[1], first[2], first[3]])
    text = refusal([second[0], first[1], first[2], first[3], second[4]])
    assert "share 1 and share 5 of 5 are from a different split" in text and "leave them out" in text
    # One of each, or two of each: nothing says which split is the one meant, and the error says so.
    assert "no split has the most shares" in refusal([first[0], second[1]])
    assert "no split has the most shares" in refusal([first[0], first[1], second[2], second[3]])
    other = split_backup_key(generate_backup_key(), 2, 3)  # a share of another key altogether
    assert "share 2 of 4 is from a different split" in refusal([first[0], other[1], first[2], first[3]])


def test_a_wrong_share_is_named_when_there_is_one_share_more_than_the_threshold():
    key = generate_backup_key()
    shares = split_backup_key(key, 3, 5)
    for position in range(4):
        given = shares[:4]
        given[position] = lying(given[position])
        text = refusal(given)
        assert f"share {position + 1} of 4 is wrong" in text and "leave it out" in text
    given = [lying(shares[4]), *shares[:4]]
    assert "share 1 of 5 is wrong" in refusal(given)
    # Exactly the threshold: one of them is wrong, and nothing can say which.
    text = refusal([shares[0], lying(shares[1]), shares[2]])
    assert "at least one of them is wrong" in text and "share 2" not in text and "is wrong (" not in text
    # Two wrong shares among five: no single share explains it, so none is named.
    text = refusal([lying(shares[0]), lying(shares[1]), shares[2], shares[3], shares[4]])
    assert "is wrong (" not in text and "wrong" in text
    # The same share twice is not "a wrong share".
    assert "more than once" in refusal([shares[0], shares[0], shares[1], shares[2]])
    # And the right shares still give the key, with or without spare ones.
    assert recover_backup_key(shares[1:4]) == recover_backup_key(shares) == key


def test_the_set_id_of_a_share_is_the_same_within_a_split_and_says_nothing_else():
    key = generate_backup_key()
    first, second = split_backup_key(key, 2, 3), split_backup_key(key, 2, 3)
    ids = {secretshare.share_set_id(secretshare.share_from_text(text)) for text in first}
    assert len(ids) == 1 and len(next(iter(ids))) == secretshare.SET_ID_BYTES
    assert secretshare.share_set_id(secretshare.share_from_text(second[0])) not in ids
    raw = bytearray(secretshare.share_from_text(first[0]))
    raw[-1] ^= 1
    with pytest.raises(BackupError, match="checksum"):
        secretshare.share_set_id(bytes(raw))
    for junk in (b"", b"\x01" * 5, "text", None):
        with pytest.raises(BackupError):
            secretshare.share_set_id(junk)  # type: ignore[arg-type]


# -- verify: a destination that lost a copy --------------------------------------------------------------------


def test_verify_fails_when_a_destination_holds_no_copy_of_a_backup_another_one_holds(site, capsys):
    assert site.create()[0] == 0
    name = site.stored(site.dests[0])[0]
    code, out, err = site.read("verify")
    assert code == 0 and "copies: 2, verified: 2, failed: 0" in out
    (site.dests[0] / name).unlink()
    code, out, err = site.read("verify", "--json")
    shown = json.loads(out)
    assert code == 1 and shown["verified"] == 1 and shown["failed"] == 1
    missing = [copy for copy in shown["copies"] if not copy["ok"]]
    assert missing == [
        {
            "destination": "dest1",
            "directory": str(site.dests[0]),
            "error": "there is no copy of this backup here (another destination holds one)",
            "object_name": name,
            "ok": False,
        }
    ]
    assert "1 of 2 backup copies did not verify" in err
    # Asked about the one destination that has it, there is nothing to compare with: that passes.
    code, out, err = site.read("verify", dests=[site.dests[1]])
    assert code == 0 and "copies: 1, verified: 1, failed: 0" in out
    # A copy that is there and bad is reported once, as bad, not also as missing.
    (site.dests[0] / name).write_bytes(b"rubbish")
    code, out, err = site.read("verify", "--json")
    shown = json.loads(out)
    assert code == 1 and len(shown["copies"]) == 2 and shown["failed"] == 1
    assert "no copy of this backup" not in out


# -- restore: one source directory is gone --------------------------------------------------------------------


def test_restore_leaves_out_a_source_directory_that_is_gone_and_says_so(site, capsys, tmp_path):
    assert site.create()[0] == 0
    name = site.stored(site.dests[1])[0]
    gone = tmp_path / "unmounted"
    code, out, err = site.restore(tmp_path / "r1", "--min-height", "4", "--json", dests=[gone, site.dests[1]])
    shown = json.loads(out)
    assert code == 0 and shown["backup"] == name and shown["destination"] == "dest2"  # positions keep their names
    assert shown["passed_over"] == [
        {"destination": "dest1", "directory": str(gone), "error": "not an existing directory: left out", "object_name": "", "ok": False}
    ]
    assert f"backup source {str(gone)!r} is not an existing directory and is left out" in err
    assert not gone.exists()  # and it is still never created
    code, out, err = site.restore(tmp_path / "r2", dests=[gone, site.dests[1]])
    assert code == 0 and "LEFT OUT: not an existing directory" in out
    # None of them exists: an error, nothing restored.
    code, out, err = site.restore(tmp_path / "r3", dests=[gone, tmp_path / "also-gone"])
    assert code == 1 and "none of the directories given exists" in err and not (tmp_path / "r3").exists()
    # The commands that must see every destination still refuse.
    for command in ("verify", "list"):
        code, out, err = site.read(command, dests=[gone, site.dests[1]])
        assert code == 1 and "is not an existing directory" in err
    code, out, err = site.create(dests=[gone, site.dests[1]])
    assert code == 1 and "is not an existing directory" in err and site.stored(site.dests[1]) == [name]


# -- restore: this machine cannot write --------------------------------------------------------------------------


def two_backups(site, monkeypatch):
    assert site.create()[0] == 0
    older = site.stored(site.dests[0])[0]
    site.append(5, 6)
    later = time.time_ns() + 3600 * 10**9  # backup names carry the second they were made
    monkeypatch.setattr(time, "time_ns", lambda: later)
    assert site.create()[0] == 0
    newer = site.stored(site.dests[0])[-1]
    assert newer > older
    return older, newer


@pytest.mark.parametrize("number", [errno.ENOSPC, errno.EFBIG, errno.EROFS, errno.EDQUOT])
def test_a_restore_that_cannot_write_stops_instead_of_falling_back_to_an_older_backup(site, capsys, tmp_path, monkeypatch, number):
    older, newer = two_backups(site, monkeypatch)
    real = manager_module._write_tree
    calls = []

    def full_disk(handle, scan, key, tree, tree_fd):
        calls.append(tree)
        with open(os.path.join(tree, "half-a-file"), "wb") as partial:  # something is written, then the disk is full
            partial.write(b"x" * 100)
        raise OSError(number, os.strerror(number))

    monkeypatch.setattr(manager_module, "_write_tree", full_disk)
    target = tmp_path / "restored"
    before = sorted(os.listdir(tmp_path))
    out, err = fails(capsys, "backup", "restore", "--from", *site.dests, *site.key_args, "--trusted-signer", site.signer,
                     "--into", target, "--genesis", site.genesis_file, match="could not write while restoring")
    assert newer in err and older not in err and "No older backup was tried" in err and os.strerror(number) in err
    assert "from dest1, dest2" in err and "Nothing was restored" in err
    assert len(calls) == 2  # the newest at both destinations, and then not the older backup
    assert not target.exists() and sorted(os.listdir(tmp_path)) == before and os.listdir(site.work) == []

    # With room again, the same command restores the newest, whole.
    monkeypatch.setattr(manager_module, "_write_tree", real)
    code, out, err = site.restore(target, "--min-height", "6")
    assert code == 0 and field(out, "restored") == newer and field(out, "copies passed over") == "0"


def test_an_oversized_copy_at_one_destination_does_not_stop_a_restore_from_the_other(site, capsys, tmp_path, monkeypatch):
    """A destination that lies can serve an object too large to fetch.  The same backup at an honest
    destination is still restored; only when no copy of that backup can be had does the restore stop,
    and it then names the source to leave out."""
    from medivote.backup.destinations import LocalDirectoryDestination

    older, newer = two_backups(site, monkeypatch)
    real = LocalDirectoryDestination.get

    def get(self, object_name, dest_path):
        if os.path.samefile(self._directory, site.dests[0]):  # the lying destination, whatever it is called
            try:
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            except OSError as exc:
                raise BackupError(f"destination 'dest1': could not fetch {object_name!r}: {exc}") from exc
        return real(self, object_name, dest_path)

    monkeypatch.setattr(LocalDirectoryDestination, "get", get)
    code, out, err = site.restore(tmp_path / "r1", "--min-height", "6")
    assert code == 0 and field(out, "restored") == newer and field(out, "from").startswith("dest2 ")
    assert field(out, "copies passed over") == "1" and "No space left on device" in out

    # Rubbish that only the lying destination holds, under a name newer than every backup: the restore
    # stops (it cannot tell rubbish it could not fetch from a backup it could not fetch) and says which source.
    rubbish = "medivote-20991231T235959Z-ffffffff.mvbak"
    (site.dests[0] / rubbish).write_bytes(b"x" * 64)
    target = tmp_path / "r2"
    code, out, err = site.restore(target, "--min-height", "6")
    assert code == 1 and f"could not write while restoring {rubbish} from dest1" in err and "leave that source out" in err
    assert not target.exists()
    code, out, err = site.restore(target, "--min-height", "6", dests=[site.dests[1]])  # ... and without it, it works
    assert code == 0 and field(out, "restored") == newer


def test_a_copy_that_cannot_be_read_is_still_only_a_failed_copy(site, capsys, tmp_path, monkeypatch):
    """The other side of the rule above: an error that is not "cannot write here" falls back as before."""
    older, newer = two_backups(site, monkeypatch)
    real = manager_module._write_tree
    calls = []

    def bad_sector(handle, scan, key, tree, tree_fd):
        calls.append(tree)
        if len(calls) == 1:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real(handle, scan, key, tree, tree_fd)

    monkeypatch.setattr(manager_module, "_write_tree", bad_sector)
    code, out, err = site.restore(tmp_path / "restored", "--min-height", "6")
    assert code == 0 and field(out, "restored") == newer and field(out, "from").startswith("dest2 ")
    assert field(out, "copies passed over") == "1" and len(calls) == 2


def test_the_error_behind_an_error_is_found_and_only_write_errors_count():
    find = manager_module._local_write_error
    full = OSError(errno.ENOSPC, "No space left on device")
    try:
        try:
            raise full
        except OSError as exc:
            raise BackupError("could not fetch") from exc
    except BackupError as wrapped:
        assert find(wrapped) is full
    assert find(full) is full
    for other in (OSError(errno.EIO, "x"), OSError(errno.ENOENT, "x"), OSError(errno.EACCES, "x"), BackupError("x"), ValueError("x")):
        assert find(other) is None
    loop = BackupError("a")
    loop.__cause__ = loop
    assert find(loop) is None  # a chain that never ends is given up on


# -- a failure says what state it left ---------------------------------------------------------------------------


def test_a_failed_create_says_that_nothing_new_was_stored_or_where_the_one_good_copy_is(site, capsys, tmp_path, monkeypatch):
    assert site.create()[0] == 0
    name = site.stored(site.dests[0])[0]
    (site.data / "keys" / "raw.key").write_bytes(b"\x07" * 32)
    code, out, err = site.create()
    assert code == 1 and out == "" and "No new backup was stored: every destination holds exactly what it held before" in err
    assert site.stored(site.dests[0]) == site.stored(site.dests[1]) == [name]
    (site.data / "keys" / "raw.key").unlink()

    # One destination takes the copy, the other fails: two were required.
    from medivote.backup.destinations import LocalDirectoryDestination

    real = LocalDirectoryDestination.put

    def put(self, object_name, source_path):
        if self.name == "dest2":
            raise BackupError("destination 'dest2': could not store: No space left on device")
        return real(self, object_name, source_path)

    monkeypatch.setattr(LocalDirectoryDestination, "put", put)
    later = time.time_ns() + 3600 * 10**9
    monkeypatch.setattr(time, "time_ns", lambda: later)
    code, out, err = site.create()
    assert code == 1 and "only 1 of 2 required verified copies were written" in err
    assert f"A whole, verified copy of it is at dest1 ({site.dests[0]}) and stays there; the earlier backups were not touched" in err
    assert len(site.stored(site.dests[0])) == 2 and site.stored(site.dests[1]) == [name]


def test_a_failed_restore_says_that_nothing_was_restored(site, capsys, tmp_path):
    assert site.create()[0] == 0
    target = tmp_path / "restored"
    code, out, err = site.restore(target, "--min-height", "5")
    assert code == 1 and "rollback refused" in err
    assert f"Nothing was restored: {str(target)!r} is as it was before this command" in err and not target.exists()
    target.mkdir()
    (target / "mine.txt").write_text("keep")
    code, out, err = site.restore(target)
    assert code == 1 and "Nothing was restored" in err and os.listdir(target) == ["mine.txt"]
