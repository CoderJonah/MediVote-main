"""``medivote keys``: new, show, passwd.  In-process, under ``tmp_path``, and no secret in any output."""
import json
import os

import pytest

from medivote.cli import common
from medivote.crypto import keystore
from medivote.crypto.group import Point, base_mul, scalar_from_bytes
from medivote.crypto.sigs import SigningKey
from medivote.protocol.voter import VoterKey

from .test_cli_main import (  # noqa: F401  (fixtures)
    NEW_PASSWORD_VAR,
    OTHER_PASSWORD,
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

ED25519 = ["validator", "admin", "registrar", "trustee-sign", "node"]
SECP256K1 = ["trustee-transport", "voter"]


def new_key(capsys, tmp_path, kind="validator", name="key.json", password=PASSWORD):
    path = tmp_path / name
    out = ok(capsys, "keys", "new", "--kind", kind, "--out", path, "--password-file", password_file(tmp_path, password))
    return path, out


def field(out, name):
    lines = [line for line in out.splitlines() if line.startswith(name + ": ")]
    assert len(lines) == 1, out
    return lines[0][len(name) + 2 :]


# -- keys new ----------------------------------------------------------------


@pytest.mark.parametrize("kind", ED25519 + SECP256K1)
def test_new_writes_an_encrypted_key_file_and_prints_only_the_public_key(capsys, tmp_path, kind):
    path = tmp_path / "key.json"
    code, out, err = run(
        capsys, "keys", "new", "--kind", kind, "--out", path, "--password-file", password_file(tmp_path)
    )
    assert code == 0 and err == ""
    assert mode_of(path) == 0o600
    obj = keystore.load_keyfile(path)
    stored_kind, secret = keystore.decrypt_key(obj, PASSWORD)
    assert stored_kind == kind == obj["kind"] == field(out, "kind") and len(secret) == 32
    public = field(out, "public key")
    assert public == obj["public"] and field(out, "key file") == str(path)
    if kind in ED25519:
        assert public == SigningKey(secret).public_key.hex() and len(public) == 64
    else:
        assert public == base_mul(scalar_from_bytes(secret)).to_hex() and Point.from_hex(public)
    # The secret is in the file only encrypted, and nowhere in what was printed.
    no_secret_in(out + err, secret, PASSWORD)
    no_secret_in(path.read_text(), secret, PASSWORD)
    assert out.count("\n") == 3


def test_a_voter_key_file_is_what_the_protocol_layer_reads(capsys, tmp_path):
    path, out = new_key(capsys, tmp_path, "voter")
    assert VoterKey.load(path, PASSWORD).public.to_hex() == field(out, "public key")


def test_two_new_keys_differ(capsys, tmp_path):
    first = field(new_key(capsys, tmp_path, name="a.json")[1], "public key")
    second = field(new_key(capsys, tmp_path, name="b.json")[1], "public key")
    assert first != second
    assert secret_in_keyfile(tmp_path / "a.json") != secret_in_keyfile(tmp_path / "b.json")


def test_new_refuses_to_overwrite_anything(capsys, tmp_path):
    path, _ = new_key(capsys, tmp_path)
    before = path.read_bytes()
    pw = password_file(tmp_path)
    fails(capsys, "keys", "new", "--kind", "admin", "--out", path, "--password-file", pw, match="refusing to overwrite")
    assert path.read_bytes() == before
    # Not a dangling link either, and not a directory: the name is taken.
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "nowhere.json")
    fails(capsys, "keys", "new", "--kind", "admin", "--out", link, "--password-file", pw, match="refusing to overwrite")
    assert not (tmp_path / "nowhere.json").exists()
    fails(capsys, "keys", "new", "--kind", "admin", "--out", tmp_path, "--password-file", pw, match="refusing to overwrite")


def test_new_asks_for_no_password_when_the_file_exists(capsys, tmp_path, prompts):
    path, _ = new_key(capsys, tmp_path)
    fails(capsys, "keys", "new", "--kind", "admin", "--out", path, match="refusing to overwrite")
    assert prompts.asked == []


def test_new_fails_cleanly_when_the_directory_is_missing_or_the_password_is_bad(capsys, tmp_path):
    pw = password_file(tmp_path)
    fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "no" / "k.json", "--password-file", pw, match="could not write key file")
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    empty.chmod(0o600)
    fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k.json", "--password-file", empty, match="is empty")
    fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k.json", "--password-file", tmp_path / "nope", match="could not read password file")
    assert not (tmp_path / "k.json").exists()
    assert sorted(os.listdir(tmp_path)) == ["empty.txt", "password.txt", "system-temp"]  # no temporary litter


def test_new_from_a_prompt_asks_twice_and_never_echoes(capsys, tmp_path, prompts):
    path = tmp_path / "k.json"
    prompts.will_answer(PASSWORD, PASSWORD)
    code, out, err = run(capsys, "keys", "new", "--kind", "node", "--out", path)
    assert code == 0 and len(prompts.asked) == 2 and "again" in prompts.asked[1]
    no_secret_in(out + err, PASSWORD, secret_in_keyfile(path))
    prompts.will_answer(PASSWORD, OTHER_PASSWORD)
    out, err = fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k2.json", match="not the same")
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)
    assert not (tmp_path / "k2.json").exists()


def test_new_with_the_password_in_an_environment_variable_named_by_an_option(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv(PASSWORD_VAR, PASSWORD)
    path = tmp_path / "k.json"
    code, out, err = run(capsys, "keys", "new", "--kind", "node", "--out", path, "--password-env", PASSWORD_VAR)
    assert code == 0 and "tests and automation only" in err
    no_secret_in(out + err, PASSWORD, secret_in_keyfile(path))


def test_new_json(capsys, tmp_path):
    path = tmp_path / "k.json"
    obj = ok_json(capsys, "keys", "new", "--kind", "registrar", "--out", path, "--password-file", password_file(tmp_path))
    assert obj == {"file": str(path), "kind": "registrar", "public_key": keystore.load_keyfile(path)["public"]}


# -- keys show ---------------------------------------------------------------


def test_show_needs_no_password_and_says_the_claim_is_unverified(capsys, tmp_path):
    path, made = new_key(capsys, tmp_path, "admin")
    code, out, err = run(capsys, "keys", "show", path)  # no prompt fixture: a prompt would fail the test
    assert code == 0 and err == ""
    assert field(out, "kind") == "admin" and field(out, "public key") == field(made, "public key")
    assert field(out, "verified").startswith("no")
    obj = ok_json(capsys, "keys", "show", path)
    assert obj["verified"] is False and obj["decrypted"] is False
    assert obj["public_key"] == field(made, "public key") and obj["scrypt_n"] == 2**10
    no_secret_in(out + json.dumps(obj), secret_in_keyfile(path))


def test_show_verify_checks_the_label_against_the_secret(capsys, tmp_path):
    path, made = new_key(capsys, tmp_path, "voter")
    pw = password_file(tmp_path)
    out = ok(capsys, "keys", "show", path, "--verify", "--password-file", pw)
    assert field(out, "verified").startswith("yes") and field(out, "public key") == field(made, "public key")
    no_secret_in(out, secret_in_keyfile(path), PASSWORD)
    out, err = fails(capsys, "keys", "show", path, "--verify", "--password-file", password_file(tmp_path, OTHER_PASSWORD, "other.txt"), match="wrong password or corrupted key file")
    no_secret_in(out + err, OTHER_PASSWORD)


def test_show_does_not_believe_an_edited_label(capsys, tmp_path):
    """kind and public are in the clear: without --verify they are a claim, with it a lie is caught."""
    path, made = new_key(capsys, tmp_path, "validator")
    obj = keystore.load_keyfile(path)
    forged = dict(obj, public="ee" * 32)
    keystore.save_keyfile(path, forged, overwrite=True)
    assert field(ok(capsys, "keys", "show", path), "verified").startswith("no")
    fails(capsys, "keys", "show", path, "--verify", "--password-file", password_file(tmp_path), match="wrong password or corrupted")
    # Authentic under the password but naming another key: also refused.
    lying = keystore.encrypt_key(secret_in_keyfile_obj(obj), PASSWORD, kind="validator", public="ee" * 32, scrypt_n=2**10)
    keystore.save_keyfile(path, lying, overwrite=True)
    fails(capsys, "keys", "show", path, "--verify", "--password-file", password_file(tmp_path), match="does not belong to the secret key")


def secret_in_keyfile_obj(obj):
    return keystore.decrypt_key(obj, PASSWORD)[1]


def test_show_asks_for_the_password_only_when_the_file_records_no_public_key(capsys, tmp_path, prompts):
    seed = bytes(range(50, 82))
    path = tmp_path / "old.json"
    keystore.save_keyfile(path, keystore.encrypt_key(seed, PASSWORD, kind="validator", scrypt_n=2**10))
    prompts.will_answer(PASSWORD)
    out = ok(capsys, "keys", "show", path)
    assert len(prompts.asked) == 1
    assert field(out, "public key") == SigningKey(seed).public_key.hex() and field(out, "verified").startswith("yes")
    no_secret_in(out, seed, PASSWORD)


def test_show_escapes_a_hostile_label(capsys, tmp_path):
    """The public label is free text nobody has authenticated: it must not reach the terminal raw."""
    path = tmp_path / "evil.json"
    hostile = "\x1b[2J\x1b[H\nkind: admin\npublic key: " + "aa" * 32
    keystore.save_keyfile(path, keystore.encrypt_key(b"x" * 32, PASSWORD, kind="who knows", public=hostile, scrypt_n=2**10))
    out = ok(capsys, "keys", "show", path)
    assert "\x1b" not in out and out.count("\n") == 4 and out.count("kind: ") == 2
    assert out.splitlines()[0] == "kind: who knows" and "\\x1b[2J" in out
    assert json.loads(ok(capsys, "keys", "show", path, "--json"))["public_key"] == hostile


@pytest.mark.parametrize("content", [b"", b"{}", b"not json", b'{"kind":"validator"}', b"\x00" * 100])
def test_show_refuses_what_is_not_a_key_file(capsys, tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_bytes(content)
    fails(capsys, "keys", "show", path, match="key file is")
    fails(capsys, "keys", "show", tmp_path, match="key file")


# -- keys passwd -------------------------------------------------------------


def change(capsys, tmp_path, path, old=PASSWORD, new=OTHER_PASSWORD):
    return run(
        capsys, "keys", "passwd", path,
        "--password-file", password_file(tmp_path, old, "old.txt"),
        "--new-password-file", password_file(tmp_path, new, "new.txt"),
    )


@pytest.mark.parametrize("kind", ["validator", "voter"])
def test_passwd_re_encrypts_the_same_key(capsys, tmp_path, kind):
    path, made = new_key(capsys, tmp_path, kind)
    secret = secret_in_keyfile(path)
    before = keystore.load_keyfile(path)
    code, out, err = change(capsys, tmp_path, path)
    assert code == 0 and err == ""
    after = keystore.load_keyfile(path)
    assert keystore.decrypt_key(after, OTHER_PASSWORD) == (kind, secret)
    with pytest.raises(Exception, match="wrong password"):
        keystore.decrypt_key(after, PASSWORD)
    assert after["public"] == before["public"] == field(out, "public key") and after["kind"] == kind
    assert after["salt"] != before["salt"] and after["nonce"] != before["nonce"] and after["ct"] != before["ct"]
    assert mode_of(path) == 0o600
    no_secret_in(out + err, secret, PASSWORD, OTHER_PASSWORD)
    assert sorted(os.listdir(tmp_path)) == ["key.json", "new.txt", "old.txt", "password.txt", "system-temp"]


def test_passwd_with_a_wrong_password_changes_nothing(capsys, tmp_path):
    path, _ = new_key(capsys, tmp_path)
    before = path.read_bytes()
    code, out, err = change(capsys, tmp_path, path, old="not the password")
    assert code == 1 and "wrong password or corrupted key file" in err and path.read_bytes() == before
    no_secret_in(out + err, "not the password", OTHER_PASSWORD)


def test_passwd_refuses_an_empty_new_password_and_changes_nothing(capsys, tmp_path, prompts):
    path, _ = new_key(capsys, tmp_path)
    before = path.read_bytes()
    prompts.will_answer("")
    fails(capsys, "keys", "passwd", path, "--password-file", password_file(tmp_path), match="must not be empty")
    prompts.will_answer(OTHER_PASSWORD, "typo")
    fails(capsys, "keys", "passwd", path, "--password-file", password_file(tmp_path), match="not the same")
    assert path.read_bytes() == before


def test_passwd_from_prompts_and_from_the_test_environment(capsys, tmp_path, prompts, monkeypatch):
    path, _ = new_key(capsys, tmp_path)
    prompts.will_answer(PASSWORD, OTHER_PASSWORD, OTHER_PASSWORD)
    code, out, err = run(capsys, "keys", "passwd", path)
    assert code == 0 and [p.split(" for ")[0] for p in prompts.asked] == ["Current password", "New password", "New password"]
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)
    monkeypatch.setenv(PASSWORD_VAR, OTHER_PASSWORD)
    monkeypatch.setenv(NEW_PASSWORD_VAR, PASSWORD)
    code, out, err = run(capsys, "keys", "passwd", path, "--password-env", PASSWORD_VAR, "--new-password-env", NEW_PASSWORD_VAR)
    assert code == 0 and secret_in_keyfile(path, PASSWORD)
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)


def test_passwd_refuses_a_file_whose_label_names_another_key(capsys, tmp_path):
    path = tmp_path / "lying.json"
    keystore.save_keyfile(path, keystore.encrypt_key(bytes(range(32)), PASSWORD, kind="node", public="ee" * 32, scrypt_n=2**10))
    before = path.read_bytes()
    code, out, err = change(capsys, tmp_path, path)
    assert code == 1 and "does not belong to the secret key" in err and path.read_bytes() == before


def test_passwd_keeps_a_key_of_a_kind_it_does_not_know_and_fills_in_a_missing_label(capsys, tmp_path):
    unknown = tmp_path / "unknown.json"
    keystore.save_keyfile(unknown, keystore.encrypt_key(b"some future secret", PASSWORD, kind="future-kind", public="label", scrypt_n=2**11))
    assert change(capsys, tmp_path, unknown)[0] == 0
    after = keystore.load_keyfile(unknown)
    assert keystore.decrypt_key(after, OTHER_PASSWORD) == ("future-kind", b"some future secret")
    assert after["public"] == "label" and after["n"] == 2**11
    old = tmp_path / "old.json"
    seed = bytes(range(60, 92))
    keystore.save_keyfile(old, keystore.encrypt_key(seed, PASSWORD, kind="validator", scrypt_n=2**10))
    code, out, err = change(capsys, tmp_path, old)
    assert code == 0 and keystore.load_keyfile(old)["public"] == SigningKey(seed).public_key.hex()
    no_secret_in(out + err, seed, b"some future secret")


def test_passwd_refuses_a_symbolic_link_and_never_writes_through_it(capsys, tmp_path):
    """Round 4 review: this used to succeed by replacing the link with a new key file, which left
    the real key file under its old password while the output said "password changed".  It still
    never writes through the link; now it changes nothing and says why."""
    real, _ = new_key(capsys, tmp_path, name="real.json")
    before = real.read_bytes()
    link = tmp_path / "link.json"
    link.symlink_to(real)
    code, out, err = change(capsys, tmp_path, link)
    assert code == 1 and out == "" and "symbolic link" in err
    assert real.read_bytes() == before and link.is_symlink() and secret_in_keyfile(real, PASSWORD)


def test_show_verify_does_not_claim_more_than_it_checked_for_an_unknown_kind(capsys, tmp_path):
    path = tmp_path / "future.json"
    keystore.save_keyfile(path, keystore.encrypt_key(b"a future secret!", PASSWORD, kind="future-kind", public="label", scrypt_n=2**10))
    # Round 4 review: the output is as before, but the exit status is now 1.  --verify asked for a
    # check that could not be made, and a script that goes by the exit status must not take the
    # unchecked label for a verified one.
    code, out, err = run(capsys, "keys", "show", path, "--verify", "--password-file", password_file(tmp_path))
    assert code == 1 and "was not verified" in err and err.count("\n") == 1
    assert field(out, "verified").startswith("partly") and field(out, "public key") == "label"
    code, out, err = run(capsys, "keys", "show", path, "--verify", "--password-file", password_file(tmp_path), "--json")
    obj = json.loads(out)
    assert code == 1 and obj["decrypted"] is True and obj["verified"] is False
    no_secret_in(out + json.dumps(obj), b"a future secret!")
    obj = ok_json(capsys, "keys", "show", tmp_path / "future.json")
    assert obj["decrypted"] is False and obj["verified"] is False
