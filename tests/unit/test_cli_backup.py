"""``medivote backup``: the key and its custodians, create, list, verify, restore.

In-process, everything under ``tmp_path``.  The round trip that matters:
backup create -> the node is lost -> backup restore -> store verify.
"""
import json
import os
import shutil
import time

import pytest

from medivote.backup.chain import BLOCK_STORE_DIR, GENESIS_FILE, recover_backup_key
from medivote.backup.destinations import LocalDirectoryDestination
from medivote.chain.store import BlockStore
from medivote.cli import common
from medivote.crypto import keystore
from medivote.crypto.sigs import SigningKey
from medivote.errors import BackupError

from .test_cli_genesis_store import cli_net, field
from .test_cli_main import (  # noqa: F401  (fixtures)
    OTHER_PASSWORD,
    PASSWORD,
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
from .test_store import fill

KEY_PASSWORD = "the backup key file's own password"


def new_backup_key(capsys, tmp_path, name="backup-key.json"):
    path = tmp_path / name
    out = ok(capsys, "backup", "key-new", "--out", path, "--password-file", password_file(tmp_path, KEY_PASSWORD, "key-pw.txt"))
    return path, field(out, "backup key id")


def split(capsys, tmp_path, keyfile, threshold=2, shares=3, directory="shares"):
    code, out, err = run(
        capsys, "backup", "key-split", "--threshold", str(threshold), "--shares", str(shares),
        "--out-dir", tmp_path / directory, "--key-file", keyfile, "--key-password-file", tmp_path / "key-pw.txt",
    )
    files = [tmp_path / directory / f"backup-key-share-{i}-of-{shares}.txt" for i in range(1, shares + 1)]
    return code, out, err, files


class Site:
    """A node's data directory, its keys, two backup destinations, all made through the command line."""

    def __init__(self, capsys, tmp_path, blocks=4):
        self.capsys = capsys
        self.tmp = tmp_path
        self.net, genesis_file = cli_net(capsys, tmp_path)
        self.chain = self.net.chain(6)
        self.data = tmp_path / "node"
        self.data.mkdir()
        self.store = self.data / BLOCK_STORE_DIR
        fill(self.store, self.net, self.chain[:blocks])
        shutil.copy(genesis_file, self.data / GENESIS_FILE)
        self.genesis_file = tmp_path / "trusted-genesis.json"
        shutil.copy(genesis_file, self.genesis_file)
        self.pw = password_file(tmp_path)
        (self.data / "keys").mkdir()
        ok(capsys, "keys", "new", "--kind", "validator", "--out", self.data / "keys" / "validator.json", "--password-file", self.pw)
        self.signer_file = tmp_path / "node-key.json"
        self.signer = field(ok(capsys, "keys", "new", "--kind", "node", "--out", self.signer_file, "--password-file", self.pw), "public key")
        self.keyfile, self.key_id = new_backup_key(capsys, tmp_path)
        self.key_pw = tmp_path / "key-pw.txt"
        self.dests = [tmp_path / "dest-a", tmp_path / "dest-b"]
        for dest in self.dests:
            dest.mkdir()
        self.work = tmp_path / "work"
        self.work.mkdir()

    @property
    def key_args(self):
        return ["--key-file", self.keyfile, "--key-password-file", self.key_pw, "--work-dir", self.work]

    @property
    def signer_args(self):
        return ["--signer", self.signer_file, "--signer-password-file", self.pw]

    def create(self, *extra, dests=None):
        return run(self.capsys, "backup", "create", self.data, "--to", *(dests or self.dests), *self.key_args, *self.signer_args, *extra)

    def read(self, command, *extra, dests=None, trusted=True):
        signer = ["--trusted-signer", self.signer] if trusted else []
        return run(self.capsys, "backup", command, "--from", *(dests or self.dests), *self.key_args, *signer, *extra)

    def restore(self, into, *extra, **kwargs):
        return self.read("restore", "--into", into, "--genesis", self.genesis_file, *extra, **kwargs)

    def secrets(self):
        return [
            secret_in_keyfile(self.keyfile, KEY_PASSWORD),
            secret_in_keyfile(self.signer_file),
            secret_in_keyfile(self.data / "keys" / "validator.json"),
            PASSWORD,
            KEY_PASSWORD,
        ]

    def stored(self, dest):
        return sorted(os.listdir(dest))

    def append(self, *heights):
        with BlockStore(self.store, self.net.genesis) as store:
            for height in heights:
                store.append(*self.chain[height - 1])


@pytest.fixture
def site(capsys, tmp_path):
    return Site(capsys, tmp_path)


# -- the backup key ----------------------------------------------------------


def test_key_new_writes_an_encrypted_key_file_and_prints_only_its_id(capsys, tmp_path):
    path = tmp_path / "backup-key.json"
    code, out, err = run(capsys, "backup", "key-new", "--out", path, "--password-file", password_file(tmp_path, KEY_PASSWORD))
    assert code == 0 and err == "" and mode_of(path) == 0o600
    obj = keystore.load_keyfile(path)
    kind, key = keystore.decrypt_key(obj, KEY_PASSWORD)
    assert kind == "backup" and len(key) == 32
    assert field(out, "backup key id") == obj["public"] == common.backup_key_id(key) and len(obj["public"]) == 16
    no_secret_in(out + err + path.read_text(), key, KEY_PASSWORD)
    fails(capsys, "backup", "key-new", "--out", path, "--password-file", tmp_path / "password.txt", match="refusing to overwrite")
    other = ok_json(capsys, "backup", "key-new", "--out", tmp_path / "second.json", "--password-file", tmp_path / "password.txt")
    assert other["kind"] == "backup" and other["key_id"] != obj["public"]


def test_key_split_writes_one_private_file_per_custodian_and_prints_no_share(capsys, tmp_path):
    keyfile, key_id = new_backup_key(capsys, tmp_path)
    key = secret_in_keyfile(keyfile, KEY_PASSWORD)
    code, out, err, files = split(capsys, tmp_path, keyfile, threshold=3, shares=5)
    assert code == 0 and err == ""
    assert sorted(os.listdir(tmp_path / "shares")) == sorted(path.name for path in files)
    shares = []
    for path in files:
        assert mode_of(path) == 0o600 and f"share file: {path}" in out
        text = path.read_text()
        assert text.startswith("mvshare1-") and text.endswith("\n") and text.count("\n") == 1
        shares.append(text.strip())
    assert len(set(shares)) == 5 and field(out, "backup key id") == key_id
    no_secret_in(out + err, key, KEY_PASSWORD, *shares, *(share[len("mvshare1-") :][:19] for share in shares))
    assert recover_backup_key(shares[1:4]) == key and recover_backup_key([shares[4], shares[0], shares[2]]) == key
    with pytest.raises(Exception, match="too few shares"):
        recover_backup_key(shares[:2])


def test_key_split_refuses_to_overwrite_and_bad_thresholds(capsys, tmp_path):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    code, out, err, files = split(capsys, tmp_path, keyfile)
    assert code == 0
    before = [path.read_bytes() for path in files]
    code, out, err, _ = split(capsys, tmp_path, keyfile)
    assert code == 1 and "refusing to overwrite" in err and [path.read_bytes() for path in files] == before
    for threshold, shares in ((1, 3), (0, 3), (4, 3), (2, 256), (-1, 2)):
        code, out, err, _ = split(capsys, tmp_path, keyfile, threshold, shares, directory="other")
        assert code == 2 and "--threshold" in err and not (tmp_path / "other").exists()


def test_key_split_writes_all_shares_or_none(capsys, tmp_path, monkeypatch):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    in_the_way = tmp_path / "a-file"
    in_the_way.write_text("not a directory")
    code, out, err, _ = split(capsys, tmp_path, keyfile, directory="a-file")
    assert code == 1 and "could not write the share files" in err and in_the_way.read_text() == "not a directory"
    # The disk fails after the first share is written: a partial set must not be left lying around.
    from medivote.cli import cmd_backup

    real_fsync, calls = os.fsync, []

    def failing_fsync(fd):
        calls.append(fd)
        if len(calls) == 2:
            raise OSError(28, "No space left on device")
        real_fsync(fd)

    monkeypatch.setattr(cmd_backup.os, "fsync", failing_fsync)
    code, out, err, files = split(capsys, tmp_path, keyfile, threshold=2, shares=3, directory="partial")
    assert code == 1 and "No space left on device" in err and out == ""
    assert os.listdir(tmp_path / "partial") == [] and mode_of(tmp_path / "partial") == 0o700
    no_secret_in(err, secret_in_keyfile(keyfile, KEY_PASSWORD))


def test_a_backup_key_file_must_hold_32_bytes(capsys, tmp_path):
    path = tmp_path / "half.json"
    keystore.save_keyfile(path, keystore.encrypt_key(bytes(range(16)), KEY_PASSWORD, kind="backup", scrypt_n=2**10))
    pw = password_file(tmp_path, KEY_PASSWORD, "key-pw.txt")
    out, err = fails(capsys, "backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s", "--key-file", path, "--key-password-file", pw, match="does not hold a valid backup key")
    no_secret_in(out + err, bytes(range(16)))
    assert not (tmp_path / "s").exists()


def test_key_split_with_a_wrong_password_or_wrong_kind_of_key_writes_nothing(capsys, tmp_path):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    wrong = password_file(tmp_path, OTHER_PASSWORD, "wrong.txt")
    fails(capsys, "backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s", "--key-file", keyfile, "--key-password-file", wrong, match="wrong password")
    node = tmp_path / "node.json"
    ok(capsys, "keys", "new", "--kind", "node", "--out", node, "--password-file", wrong)
    out, err = fails(capsys, "backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s", "--key-file", node, "--key-password-file", wrong, match="expected backup")
    no_secret_in(out + err, secret_in_keyfile(node, OTHER_PASSWORD))
    assert not (tmp_path / "s").exists()


def test_key_recover_from_share_files_gives_the_same_key_and_id(capsys, tmp_path):
    keyfile, key_id = new_backup_key(capsys, tmp_path)
    key = secret_in_keyfile(keyfile, KEY_PASSWORD)
    _, _, _, files = split(capsys, tmp_path, keyfile, threshold=2, shares=3)
    recovered = tmp_path / "recovered.json"
    new_pw = password_file(tmp_path, OTHER_PASSWORD, "new-pw.txt")
    code, out, err = run(capsys, "backup", "key-recover", files[2], files[0], "--out", recovered, "--password-file", new_pw)
    assert code == 0 and err == "" and field(out, "backup key id") == key_id and mode_of(recovered) == 0o600
    assert keystore.decrypt_key(keystore.load_keyfile(recovered), OTHER_PASSWORD) == ("backup", key)
    no_secret_in(out + err, key, OTHER_PASSWORD, *(path.read_text().strip() for path in files))
    # all three: the extra share is checked against the others
    assert run(capsys, "backup", "key-recover", *files, "--out", tmp_path / "again.json", "--password-file", new_pw)[0] == 0
    fails(capsys, "backup", "key-recover", *files, "--out", recovered, "--password-file", new_pw, match="refusing to overwrite")


def test_key_recover_failures_name_a_share_by_position_never_by_content(capsys, tmp_path):
    keyfile, _ = new_backup_key(capsys, tmp_path)
    _, _, _, files = split(capsys, tmp_path, keyfile, threshold=3, shares=4)
    shares = [path.read_text().strip() for path in files]
    pw = tmp_path / "key-pw.txt"
    out_file = tmp_path / "recovered.json"

    def recover(*paths, match):
        out, err = fails(capsys, "backup", "key-recover", *paths, "--out", out_file, "--password-file", pw, match=match)
        no_secret_in(out + err, *shares)
        assert not out_file.exists()
        return err

    recover(files[0], files[1], match="too few shares: need 3, got 2")
    recover(files[0], files[0], files[1], match="given more than once")
    damaged = tmp_path / "damaged.txt"
    text = shares[1]
    damaged.write_text(text[:-1] + ("a" if text[-1] != "a" else "b") + "\n")
    damaged.chmod(0o600)
    err = recover(files[0], damaged, files[2], match="share 2 of 3")
    assert text[:-1] not in err and damaged.read_text().strip() not in err
    # shares of another split of the same key do not mix
    _, _, _, other = split(capsys, tmp_path, keyfile, threshold=3, shares=4, directory="second")
    # (round 6: the error now says WHICH share is the odd one; with one share of each split it cannot)
    recover(files[0], files[1], other[2], match="share 3 of 3 is from a different split")
    recover(other[0], files[1], files[2], match="share 1 of 3 is from a different split")
    recover(files[0], other[1], match="different splits and no split has the most shares")
    recover(tmp_path / "missing.txt", files[1], files[2], match="could not read share file")
    empty = tmp_path / "empty.txt"
    empty.write_text("\n")
    empty.chmod(0o600)
    recover(empty, files[1], files[2], match="is empty")
    two = tmp_path / "two.txt"
    two.write_text(shares[0] + "\n" + shares[1] + "\n")
    two.chmod(0o600)
    recover(two, files[2], match="exactly one line")


def test_shares_and_the_key_can_be_typed_at_a_prompt_that_does_not_echo(capsys, tmp_path, prompts):
    keyfile, key_id = new_backup_key(capsys, tmp_path)
    key = secret_in_keyfile(keyfile, KEY_PASSWORD)
    _, _, _, files = split(capsys, tmp_path, keyfile, threshold=2, shares=3)
    shares = [path.read_text().strip() for path in files]
    pw = tmp_path / "key-pw.txt"
    # custodians type their shares (spaces and line wrapping are tolerated)
    prompts.will_answer(shares[0], "  " + shares[2].replace("-", "- ") + " ", "")
    code, out, err = run(capsys, "backup", "key-recover", "--out", tmp_path / "typed.json", "--password-file", pw)
    assert code == 0 and field(out, "backup key id") == key_id and len(prompts.asked) == 3
    assert "Key share 1" in prompts.asked[0] and "Key share 2" in prompts.asked[1]
    no_secret_in(out + err + "".join(prompts.asked), key, *shares)
    # the key itself as hex, where a command needs it and no --key-file is given
    prompts.will_answer(key.hex())
    code, out, err = run(capsys, "backup", "key-split", "--threshold", "2", "--shares", "2", "--out-dir", tmp_path / "from-hex")
    assert code == 0 and field(out, "backup key id") == key_id
    no_secret_in(out + err, key)
    # nothing typed, and something that is neither a key nor a share
    prompts.will_answer("")
    fails(capsys, "backup", "key-recover", "--out", tmp_path / "x.json", "--password-file", pw, match="no backup key was given")
    bad_hex = "zz" * 32
    prompts.will_answer(bad_hex)
    out, err = fails(capsys, "backup", "key-recover", "--out", tmp_path / "x.json", "--password-file", pw, match="neither a backup key")
    assert bad_hex not in out + err
    typo = "mvshare1-not-a-real-share-zzzz"
    prompts.will_answer(typo, shares[1], "")
    out, err = fails(capsys, "backup", "key-recover", "--out", tmp_path / "x.json", "--password-file", pw, match="share 1 of 2")
    assert typo not in out + err and "real" not in err
    assert not (tmp_path / "x.json").exists()


# -- create, list, verify, restore -------------------------------------------


def test_round_trip_create_lose_the_node_restore_and_verify(site, capsys, tmp_path):
    code, out, err = site.create("--label", "nightly")
    assert code == 0 and err == ""
    name = field(out, "backup")
    assert name.startswith("medivote-") and name.endswith(".mvbak")
    assert field(out, "chain height") == "4" and field(out, "tip hash") == site.chain[3][0].hash().hex()
    assert field(out, "signer") == site.signer and field(out, "verified copies") == "2 (required: 2)"
    assert "encrypted key file included: keys/validator.json" in out
    assert site.stored(site.dests[0]) == site.stored(site.dests[1]) == [name]
    assert os.listdir(site.work) == [] and os.listdir(tmp_path / "system-temp") == []
    printed = out + err

    code, out, err = site.read("list")
    assert code == 0 and out.startswith(name) and "label 'nightly'" in out and out.rstrip().endswith("backups: 1")
    assert out.count(": ok") == 2
    printed += out + err
    code, out, err = site.read("verify")
    assert code == 0 and field(out, "copies") == "2, verified: 2, failed: 0"
    printed += out + err

    shutil.rmtree(site.data)  # the node is gone; so is its signing key file
    os.unlink(site.signer_file)
    restored = tmp_path / "restored"
    code, out, err = site.restore(restored, "--min-height", "4")
    assert code == 0 and err == ""
    assert field(out, "restored") == name and field(out, "chain height") == "4"
    assert field(out, "tip hash") == site.chain[3][0].hash().hex() and field(out, "signed by") == site.signer
    assert field(out, "copies passed over") == "0" and field(out, "into") == str(restored)
    printed += out + err

    code, out, err = run(capsys, "store", "verify", restored / BLOCK_STORE_DIR, "--genesis", site.genesis_file)
    assert code == 0 and field(out, "height") == "4" and field(out, "tip hash") == site.chain[3][0].hash().hex()
    assert (restored / GENESIS_FILE).read_bytes() == site.genesis_file.read_bytes()
    assert keystore.load_keyfile(restored / "keys" / "validator.json")["kind"] == "validator"
    assert os.listdir(site.work) == [] and os.listdir(tmp_path / "system-temp") == []

    # Nothing secret was printed anywhere along the way, and the archive does not hold the key in the clear.
    key = secret_in_keyfile(site.keyfile, KEY_PASSWORD)
    no_secret_in(printed, key, PASSWORD, KEY_PASSWORD)
    assert key not in (site.dests[0] / name).read_bytes()


def test_secrets_never_reach_the_output_of_any_backup_command(site, capsys, tmp_path):
    secrets = site.secrets()
    printed = ""
    for result in (
        site.create(),
        site.create("--json"),
        site.read("list"),
        site.read("list", "--json"),
        site.read("verify", "--json"),
        site.restore(tmp_path / "r1", "--json"),
        site.restore(tmp_path / "r2", "--min-height", "99"),  # a failure
        site.read("verify", trusted=False),  # a usage error
    ):
        printed += result[1] + result[2]
    no_secret_in(printed, *secrets)


def test_json_reports(site, tmp_path):
    code, out, err = site.create("--json", "--exclude", "keys")
    created = json.loads(out)
    assert created["height"] == 4 and created["verified_copies"] == 2 and created["excluded"] == ["keys"]
    assert created["key_files"] == [] and created["signer"] == site.signer
    assert [copy["directory"] for copy in created["copies"]] == [str(dest) for dest in site.dests]
    listed = json.loads(site.read("list", "--json")[1])["backups"]
    assert [entry["backup"] for entry in listed] == [created["backup"]] and listed[0]["verified"] is True
    assert listed[0]["signer"] == site.signer and len(listed[0]["copies"]) == 2
    verified = json.loads(site.read("verify", "--json")[1])
    assert verified["verified"] == 2 and verified["failed"] == 0
    restored = json.loads(site.restore(tmp_path / "r", "--json")[1])
    assert restored["backup"] == created["backup"] and restored["height"] == 4 and restored["passed_over"] == []
    assert not (tmp_path / "r" / "keys").exists()


def test_the_backup_key_can_come_from_custodians_typing_their_shares(site, capsys, tmp_path, prompts):
    assert site.create()[0] == 0
    _, _, _, files = split(capsys, tmp_path, site.keyfile, threshold=2, shares=3)
    shares = [path.read_text().strip() for path in files]
    os.unlink(site.keyfile)  # only the custodians have the key now
    prompts.will_answer(shares[2], shares[1], "")
    code, out, err = run(
        capsys, "backup", "restore", "--from", *site.dests, "--into", tmp_path / "restored",
        "--genesis", site.genesis_file, "--trusted-signer", site.signer, "--min-height", "4", "--work-dir", site.work,
    )
    assert code == 0 and field(out, "chain height") == "4"
    no_secret_in(out + err, *shares)
    prompts.will_answer(shares[2], shares[2].replace("mvshare1", "mvshare2"), "")
    out, err = fails(
        capsys, "backup", "list", "--from", *site.dests, "--trusted-signer", site.signer, match="share 2 of 2"
    )
    no_secret_in(out + err, *shares)


def test_create_failures_store_nothing(site, capsys, tmp_path):
    missing = tmp_path / "not-mounted"
    code, out, err = site.create(dests=[site.dests[0], missing])
    assert code == 1 and "is not an existing directory" in err and not missing.exists()
    code, out, err = site.create(dests=[site.dests[0], site.dests[0]])
    assert code == 2 and "same directory" in err
    link = tmp_path / "alias"
    link.symlink_to(site.dests[0])
    code, out, err = site.create(dests=[site.dests[0], link])  # the same place under another name
    assert code == 2 and "same directory" in err
    # no signer, a signer of the wrong kind, a wrong password
    code, out, err = run(capsys, "backup", "create", site.data, "--to", *site.dests, *site.key_args)
    assert code == 2 and "--signer" in err
    voter = tmp_path / "voter.json"
    ok(capsys, "keys", "new", "--kind", "voter", "--out", voter, "--password-file", site.pw)
    code, out, err = run(capsys, "backup", "create", site.data, "--to", *site.dests, *site.key_args, "--signer", voter, "--signer-password-file", site.pw)
    assert code == 1 and "holds a key of kind 'voter'" in err
    code, out, err = run(capsys, "backup", "create", site.data, "--to", *site.dests, *site.key_args, "--signer", site.signer_file, "--signer-password-file", site.key_pw)
    assert code == 1 and "wrong password" in err
    # a signer key file where the backup key belongs
    code, out, err = run(capsys, "backup", "create", site.data, "--to", *site.dests, "--key-file", site.signer_file, "--key-password-file", site.pw, *site.signer_args)
    assert code == 1 and "expected backup" in err
    code, out, err = run(capsys, "backup", "create", tmp_path / "no-node", "--to", *site.dests, *site.key_args, *site.signer_args)
    assert code == 1 and "does not exist" in err
    assert site.stored(site.dests[0]) == site.stored(site.dests[1]) == []


def test_create_refuses_a_data_directory_with_a_raw_private_key_or_a_damaged_chain(site, capsys):
    raw = site.data / "keys" / "leftover.key"
    raw.write_bytes(bytes(range(7, 39)))
    code, out, err = site.create()
    assert code == 1 and "leftover.key" in err and bytes(range(7, 39)).hex() not in out + err
    raw.unlink()
    segment = site.store / "blocks-000001.seg"
    data = bytearray(segment.read_bytes())
    data[len(data) // 3] ^= 0x40
    segment.write_bytes(bytes(data))
    code, out, err = site.create()
    assert code == 1 and err.count("\n") == 1
    assert site.stored(site.dests[0]) == site.stored(site.dests[1]) == []


def test_create_needs_enough_verified_copies(site, capsys, tmp_path, monkeypatch):
    code, out, err = site.create(dests=[site.dests[0]])  # one destination: one copy is all there can be
    assert code == 0 and field(out, "verified copies") == "1 (required: 1)"
    third = tmp_path / "dest-c"
    third.mkdir()
    real_put = LocalDirectoryDestination.put

    def put(self, object_name, source_path):
        if self.directory == str(third):
            raise BackupError("the disk is full")
        real_put(self, object_name, source_path)

    monkeypatch.setattr(LocalDirectoryDestination, "put", put)
    code, out, err = site.create("--min-copies", "3", dests=[*site.dests, third])
    assert code == 1 and "only 2 of 3 required verified copies" in err and "the disk is full" in err
    code, out, err = site.create("--min-copies", "2", dests=[*site.dests, third])  # two good copies are enough
    assert code == 0 and field(out, "verified copies") == "2 (required: 2)"
    assert f"dest3 ({third}): " in out and "FAILED: write failed: the disk is full" in out
    assert "warning: no verified copy at dest3" in err and err.count("\n") == 1
    code, out, err = site.create("--min-copies", "0")
    assert code == 1 and "min_copies" in err


def test_verify_and_list_trust_nothing_the_storage_says(site, capsys, tmp_path):
    assert site.create()[0] == 0
    name = site.stored(site.dests[0])[0]
    # one copy with a flipped byte
    data = bytearray((site.dests[1] / name).read_bytes())
    data[len(data) // 2] ^= 0x01
    (site.dests[1] / name).write_bytes(bytes(data))
    code, out, err = site.read("verify")
    assert code == 1 and "1 of 2 backup copies did not verify" in err
    assert f"dest1 ({site.dests[0]}): {name}: ok" in out and f"dest2 ({site.dests[1]}): {name}: FAILED" in out
    code, out, err = site.read("list")
    assert code == 0 and "verified copies 1" in out
    # a file planted under a backup's name
    (site.dests[0] / "medivote-20990101T000000Z-00000000.mvbak").write_bytes(b"\x1b[2Jnot an archive")
    code, out, err = site.read("list")
    assert code == 0 and "NO COPY VERIFIES" in out and "\x1b" not in out + err
    # a signer nobody trusts, and the wrong key: nothing verifies
    stranger = SigningKey.generate().public_key.hex()
    code, out, err = run(capsys, "backup", "verify", "--from", *site.dests, *site.key_args, "--trusted-signer", stranger)
    assert code == 1 and ": ok" not in out
    other_key, _ = new_backup_key(capsys, tmp_path, "other-key.json")
    code, out, err = run(capsys, "backup", "verify", "--from", *site.dests, "--key-file", other_key, "--key-password-file", site.key_pw, "--trusted-signer", site.signer)
    assert code == 1 and ": ok" not in out


def test_verify_with_no_backups_is_a_failure_and_list_says_zero(site, capsys):
    code, out, err = site.read("verify")
    assert code == 1 and "nothing was verified" in err
    code, out, err = site.read("list")
    assert code == 0 and out == "backups: 0\n"
    code, out, err = site.read("list", trusted=False)
    assert code == 2 and "--trusted-signer" in err
    code, out, err = run(capsys, "backup", "list", "--from", *site.dests, *site.key_args, "--trusted-signer", "nonsense")
    assert code == 2 and "64 lower-case hex digits" in err
    # the signer's own key file works in place of --trusted-signer
    code, out, err = run(capsys, "backup", "list", "--from", *site.dests, *site.key_args, *site.signer_args)
    assert code == 0 and out == "backups: 0\n"


def test_restore_refuses_a_rollback_and_leaves_nothing_behind(site, capsys, tmp_path):
    assert site.create()[0] == 0
    target = tmp_path / "restored"
    code, out, err = site.restore(target, "--min-height", "5")
    assert code == 1 and "rollback refused" in err and "height 4" in err and not target.exists()
    code, out, err = site.restore(target, "--min-height", "-1")
    assert code == 2
    # without --min-height the restore works, and says what that leaves open
    code, out, err = site.restore(target)
    assert code == 0 and "warning: no --min-height given" in err and err.count("\n") == 1


def test_restore_takes_the_newest_backup_that_verifies_and_says_what_it_passed_over(site, capsys, tmp_path, monkeypatch):
    assert site.create()[0] == 0
    older = site.stored(site.dests[0])[0]
    site.append(5, 6)
    later = time.time_ns() + 3600 * 10**9  # backup names carry the second they were made
    monkeypatch.setattr(time, "time_ns", lambda: later)
    code, out, err = site.create()
    assert code == 0 and field(out, "chain height") == "6"
    newer = field(out, "backup")
    assert newer > older
    # the newer backup is damaged at one destination: the other copy is used
    data = bytearray((site.dests[0] / newer).read_bytes())
    data[-10] ^= 0xFF
    (site.dests[0] / newer).write_bytes(bytes(data))
    code, out, err = site.restore(tmp_path / "r1", "--min-height", "6")
    assert code == 0 and field(out, "restored") == newer and field(out, "from").startswith("dest2 ")
    assert field(out, "copies passed over") == "1" and f"warning: passed over dest1/{newer}" in err
    # damaged everywhere: the older one is restored, unless the caller knows better
    data = bytearray((site.dests[1] / newer).read_bytes())
    data[-10] ^= 0xFF
    (site.dests[1] / newer).write_bytes(bytes(data))
    code, out, err = site.restore(tmp_path / "r2", "--min-height", "4")
    assert code == 0 and field(out, "restored") == older and field(out, "chain height") == "4"
    assert field(out, "copies passed over") == "2"
    code, out, err = site.restore(tmp_path / "r3", "--min-height", "6")
    assert code == 1 and not (tmp_path / "r3").exists()
    # a named backup
    code, out, err = site.restore(tmp_path / "r4", "--archive", older, "--min-height", "4")
    assert code == 0 and field(out, "restored") == older
    code, out, err = site.restore(tmp_path / "r5", "--archive", "medivote-19990101T000000Z-00000000.mvbak")
    assert code == 1 and not (tmp_path / "r5").exists()


def test_restore_refuses_the_wrong_genesis_an_untrusted_signer_and_a_directory_in_use(site, capsys, tmp_path):
    assert site.create()[0] == 0
    from .test_cli_genesis_store import init

    other = tmp_path / "other-genesis.json"
    assert init(capsys, other, chain_id="another-chain")[0] == 0
    code, out, err = site.read("restore", "--into", tmp_path / "r1", "--genesis", other)
    assert code == 1 and not (tmp_path / "r1").exists()
    stranger = SigningKey.generate().public_key.hex()
    code, out, err = run(
        capsys, "backup", "restore", "--from", *site.dests, *site.key_args, "--trusted-signer", stranger,
        "--into", tmp_path / "r2", "--genesis", site.genesis_file,
    )
    assert code == 1 and not (tmp_path / "r2").exists()
    code, out, err = site.restore(site.data, "--min-height", "4")  # the node's own directory: not empty
    assert code == 1 and (site.data / GENESIS_FILE).exists()
    code, out, err = site.read("restore", "--into", tmp_path / "r3", "--genesis", tmp_path / "missing.json")
    assert code == 1 and "is not a genesis document" in err
