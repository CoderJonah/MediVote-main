import errno
import hashlib
import json
import os
import pathlib
import random
import stat
import time
import unicodedata

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import keystore
from medivote.crypto.keystore import (
    DECRYPT_FAILED,
    KDF_FAILED,
    MAX_KEYFILE_BYTES,
    MAX_SECRET_BYTES,
    decrypt_key,
    encrypt_key,
    load_keyfile,
    save_keyfile,
)
from medivote.errors import CryptoError, StorageError

FAST = 2**10  # scrypt cost for tests; real keys use the default 2**15
SECRET = bytes(range(32))
PASSWORD = "correct horse battery staple"
FIELDS = {"cipher", "ct", "kdf", "kind", "n", "nonce", "p", "public", "r", "salt", "version"}


@pytest.fixture(scope="module")
def sealed():
    return encrypt_key(SECRET, PASSWORD, kind="validator", public="ab" * 32, scrypt_n=FAST)


def _fresh(obj):
    return dict(obj)


def _flip_hex(text: str, index: int = 0) -> str:
    """Flip the lowest bit of the byte at ``index`` of a hex string."""
    raw = bytearray(bytes.fromhex(text))
    raw[index] ^= 1
    return raw.hex()


def _assert_decrypt_fails(obj, password=PASSWORD):
    with pytest.raises(CryptoError) as info:
        decrypt_key(obj, password)
    assert str(info.value) == DECRYPT_FAILED
    assert type(info.value) is CryptoError


# -- encrypt / decrypt -------------------------------------------------------------


def test_round_trip(sealed):
    assert decrypt_key(sealed, PASSWORD) == ("validator", SECRET)
    assert decrypt_key(_fresh(sealed), PASSWORD) == ("validator", SECRET)


@pytest.mark.parametrize("size", [1, 31, 32, 33, 64, 1000, MAX_SECRET_BYTES])
def test_round_trip_sizes(size):
    secret = os.urandom(size)
    obj = encrypt_key(secret, "pw", kind="k", scrypt_n=FAST)
    assert obj["public"] == ""
    assert len(obj["ct"]) == 2 * (size + 16)
    assert decrypt_key(obj, "pw") == ("k", secret)
    assert decrypt_key(encrypt_key(bytearray(secret), "pw", kind="k", scrypt_n=FAST), "pw") == ("k", secret)


def test_format_is_flat_canonical_json_of_strings_and_ints(sealed):
    assert set(sealed) == FIELDS
    assert all(type(value) in (str, int) for value in sealed.values())
    assert canonical_loads(canonical_bytes(sealed)) == sealed
    assert sealed["version"] == 1 and sealed["kdf"] == "scrypt" and sealed["cipher"] == "aes-256-gcm"
    assert (sealed["n"], sealed["r"], sealed["p"]) == (FAST, 8, 1)
    assert sealed["kind"] == "validator" and sealed["public"] == "ab" * 32
    assert len(bytes.fromhex(sealed["salt"])) == 16 and len(bytes.fromhex(sealed["nonce"])) == 12
    assert len(bytes.fromhex(sealed["ct"])) == len(SECRET) + 16
    assert SECRET.hex() not in json.dumps(sealed) and PASSWORD not in json.dumps(sealed)


def test_encryption_is_randomised():
    a = encrypt_key(SECRET, PASSWORD, kind="k", scrypt_n=FAST)
    b = encrypt_key(SECRET, PASSWORD, kind="k", scrypt_n=FAST)
    assert a["salt"] != b["salt"] and a["nonce"] != b["nonce"] and a["ct"] != b["ct"]


def test_construction_matches_the_specification(sealed):
    """Decrypt with hashlib.scrypt and AES-GCM directly: pins the KDF parameters and what the aad binds."""
    key = hashlib.scrypt(PASSWORD.encode(), salt=bytes.fromhex(sealed["salt"]), n=FAST, r=8, p=1, dklen=32)
    header = {name: sealed[name] for name in FIELDS - {"ct", "nonce"}}
    aad = tagged_hash("medivote/keystore/aad", canonical_bytes(header))
    plain = AESGCM(key).decrypt(bytes.fromhex(sealed["nonce"]), bytes.fromhex(sealed["ct"]), aad)
    assert plain == SECRET


def test_default_cost_is_2_to_the_15_and_works():
    obj = encrypt_key(SECRET, PASSWORD, kind="trustee")
    assert obj["n"] == 2**15 == keystore.DEFAULT_SCRYPT_N
    assert decrypt_key(obj, PASSWORD) == ("trustee", SECRET)


@pytest.mark.slow
def test_largest_accepted_cost_works():
    """n = 2**20 needs 1 GiB of memory; checks the maxmem computation at the top of the range.

    Costs above DEFAULT_MAX_DECRYPT_SCRYPT_N are only decrypted when the caller allows them
    (security review: the cost field is not authenticated before the KDF runs).
    """
    obj = encrypt_key(SECRET, PASSWORD, kind="k", scrypt_n=2**20)
    assert decrypt_key(obj, PASSWORD, max_scrypt_n=2**20) == ("k", SECRET)


def test_wrong_password(sealed):
    for password in ("wrong", PASSWORD + " ", PASSWORD.upper(), PASSWORD[:-1], " " + PASSWORD, "x"):
        _assert_decrypt_fails(sealed, password)


# -- tampering -----------------------------------------------------------------

TAMPERINGS = [
    ("version", 2),
    ("version", 0),
    ("kdf", "pbkdf2"),
    ("cipher", "aes-128-gcm"),
    ("kind", "trustee"),
    ("kind", "validator "),
    ("kind", "Validator"),
    ("public", ""),
    ("public", "ab" * 31 + "ac"),
    ("public", "ab" * 32 + " "),
    ("n", FAST * 2),
    ("n", FAST * 4),
    ("r", 4),
    ("r", 16),
    ("p", 2),
]


@pytest.mark.parametrize("field,value", TAMPERINGS)
def test_tampering_with_a_field_fails_like_a_wrong_password(sealed, field, value):
    obj = _fresh(sealed)
    assert obj[field] != value
    obj[field] = value
    _assert_decrypt_fails(obj)


def test_tampering_with_salt_nonce_and_ciphertext_fails(sealed):
    for field in ("salt", "nonce", "ct"):
        length = len(sealed[field]) // 2
        for index in sorted({0, length // 2, length - 1, length - 16 if field == "ct" else 0}):
            obj = _fresh(sealed)
            obj[field] = _flip_hex(sealed[field], index)
            _assert_decrypt_fails(obj)
    ct = sealed["ct"]
    other = encrypt_key(SECRET, PASSWORD, kind="validator", public="ab" * 32, scrypt_n=FAST)
    for value in (ct[:-2], ct[2:], ct + "00", "00" * (len(ct) // 2), other["ct"]):
        _assert_decrypt_fails({**sealed, "ct": value})
    _assert_decrypt_fails({**sealed, "salt": other["salt"]})
    _assert_decrypt_fails({**sealed, "nonce": other["nonce"]})
    _assert_decrypt_fails({**sealed, "nonce": other["nonce"], "ct": other["ct"]})
    assert decrypt_key(sealed, PASSWORD) == ("validator", SECRET)  # the original is untouched and still opens


def test_malformed_objects_fail_like_a_wrong_password_and_before_any_kdf_work(sealed, monkeypatch):
    def no_kdf(*args, **kwargs):
        raise AssertionError("a malformed key file must be rejected before scrypt runs")

    monkeypatch.setattr(keystore.hashlib, "scrypt", no_kdf)
    malformed = [
        None, [], "keystore", 5, {}, list(sealed.items()),
        {k: v for k, v in sealed.items() if k != "public"},
        {**sealed, "extra": 1},
        {**sealed, "version": True},
        {**sealed, "version": "1"},
        {**sealed, "version": 1.0},
        {**sealed, "kdf": None},
        {**sealed, "cipher": 256},
        {**sealed, "kind": ""},
        {**sealed, "kind": "k" * 65},
        {**sealed, "kind": "clé"},
        {**sealed, "kind": "two\nlines"},
        {**sealed, "kind": 5},
        {**sealed, "public": "p" * 1025},
        {**sealed, "public": None},
        {**sealed, "public": b"ab"},
        {**sealed, "public": "\ud800"},
        {**sealed, "n": str(FAST)},
        {**sealed, "n": float(FAST)},
        {**sealed, "n": True},
        {**sealed, "r": 8.0},
        {**sealed, "r": True},
        {**sealed, "p": True},
        {**sealed, "p": 1.0},
        {**sealed, "salt": sealed["salt"].upper()},
        {**sealed, "salt": sealed["salt"][:-2]},
        {**sealed, "salt": sealed["salt"] + "00"},
        {**sealed, "salt": bytes.fromhex(sealed["salt"])},
        {**sealed, "nonce": sealed["nonce"][:-2]},
        {**sealed, "nonce": sealed["nonce"] + "00"},
        {**sealed, "nonce": sealed["nonce"][:-1] + "g"},
        {**sealed, "nonce": 12},
        {**sealed, "nonce": "00" * 8},  # a nonce length AES-GCM itself would accept
        {**sealed, "nonce": "00" * 16},
        {**sealed, "ct": sealed["ct"].upper()},
        {**sealed, "ct": sealed["ct"][:-1]},
        {**sealed, "ct": ""},
        {**sealed, "ct": "00" * 16},  # a tag with no data
        {**sealed, "ct": "00" * (MAX_SECRET_BYTES + 17)},
        {**sealed, "ct": bytes.fromhex(sealed["ct"])},
        {**sealed, "ct": None},
    ]
    for obj in malformed:
        _assert_decrypt_fails(obj)
    with pytest.raises(AssertionError):  # the guard above is live: a well-formed file does reach the KDF
        decrypt_key(sealed, PASSWORD)


def test_the_reason_a_file_is_malformed_is_kept_for_debugging(sealed):
    with pytest.raises(CryptoError) as info:
        decrypt_key({**sealed, "n": 1000}, PASSWORD)
    assert str(info.value) == DECRYPT_FAILED and "power of two" in str(info.value.__cause__)
    with pytest.raises(CryptoError) as info:
        decrypt_key(sealed, "wrong")
    assert info.value.__cause__ is None


def test_fuzzed_objects_only_ever_fail_with_the_one_message(tmp_path, sealed):
    other = encrypt_key(b"another", "pw", kind="registrar", public="x", scrypt_n=FAST)
    rng = random.Random(20240607)  # test-only randomness: reproducible junk
    junk = [None, True, False, 0, 1, 2, 8, -1, 2**10, 2**11, 2**20, 2**21, 2**64, 1.0, 1024.0, "", "0", "00", "zz",
            "scrypt", "aes-256-gcm", "validator", "00" * 12, "00" * 16, "00" * 17, "FF" * 16, b"", b"00", [], {}, [1]]
    junk += list(sealed.values()) + list(other.values())
    path = tmp_path / "fuzz.key"
    reached_kdf = 0
    for _ in range(300):
        obj = dict(sealed)
        for key in rng.sample(sorted(obj), rng.randint(1, 3)):
            obj[key] = rng.choice(junk)
        if rng.random() < 0.1:
            obj[rng.choice(["x", "CT", "n ", ""])] = rng.choice(junk)
        if rng.random() < 0.1:
            del obj[rng.choice(sorted(obj))]
        if obj == sealed:
            continue
        _assert_decrypt_fails(obj)
        try:
            save_keyfile(path, obj, overwrite=True)  # only well-formed objects can be written ...
        except StorageError:
            continue
        reached_kdf += 1
        assert load_keyfile(path) == obj  # ... and they come back unchanged, still undecryptable
    assert reached_kdf > 10


def test_kind_and_public_are_bound_even_when_everything_else_is_reused(sealed):
    """Relabelling a key file (same salt, nonce, ciphertext) must not decrypt under the new label."""
    relabelled = {**sealed, "kind": "administrator"}
    _assert_decrypt_fails(relabelled)
    repointed = {**sealed, "public": "cd" * 32}
    _assert_decrypt_fails(repointed)


# -- parameter bounds ------------------------------------------------------------


@pytest.mark.parametrize("n", [2**9, 2**21, 0, 1, -FAST, FAST + 1, 1000, 3 * FAST, 2**40, True, None, float(FAST), str(FAST)])
def test_scrypt_n_bounds(sealed, n, monkeypatch):
    def no_kdf(*args, **kwargs):
        raise AssertionError("scrypt must not run for an out-of-range cost")

    monkeypatch.setattr(keystore.hashlib, "scrypt", no_kdf)
    with pytest.raises(CryptoError):
        encrypt_key(SECRET, PASSWORD, kind="k", scrypt_n=n)
    _assert_decrypt_fails({**sealed, "n": n})


@pytest.mark.parametrize("n", [2**10, 2**11, 2**15, 2**20])
def test_scrypt_n_accepted_values_reach_the_kdf(sealed, n, monkeypatch):
    seen = []

    def fake(password, *, salt, n, r, p, maxmem, dklen):
        seen.append((n, r, p, dklen, len(salt)))
        assert maxmem >= 128 * r * (n + p + 2) and maxmem < 2**31
        return bytes(32)

    monkeypatch.setattr(keystore.hashlib, "scrypt", fake)
    obj = encrypt_key(SECRET, PASSWORD, kind="k", scrypt_n=n)
    assert obj["n"] == n
    # costs above the default decryption limit need the caller's explicit permission (security review)
    allowed = max(n, keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N)
    assert decrypt_key(obj, PASSWORD, max_scrypt_n=allowed) == ("k", SECRET)
    assert seen == [(n, 8, 1, 32, 16)] * 2


@pytest.mark.parametrize("error", [ValueError("memory limit exceeded"), MemoryError()])
def test_kdf_failure_is_reported_as_such_and_not_as_a_wrong_password(sealed, monkeypatch, error):
    def failing(*args, **kwargs):
        raise error

    monkeypatch.setattr(keystore.hashlib, "scrypt", failing)
    for call in (lambda: decrypt_key(sealed, PASSWORD), lambda: encrypt_key(SECRET, PASSWORD, kind="k", scrypt_n=FAST)):
        with pytest.raises(CryptoError) as info:
            call()
        assert str(info.value) == KDF_FAILED != DECRYPT_FAILED
        assert info.value.__cause__ is None


def test_secret_bounds():
    for secret in (b"", bytes(MAX_SECRET_BYTES + 1), None, "secret", 5, [1, 2]):
        with pytest.raises(CryptoError):
            encrypt_key(secret, PASSWORD, kind="k", scrypt_n=FAST)  # type: ignore[arg-type]


def test_kind_and_public_bounds():
    for kind in ("", "k" * 65, "clé", "tab\there", "nul\x00", None, 5, b"validator"):
        with pytest.raises(CryptoError):
            encrypt_key(SECRET, PASSWORD, kind=kind, scrypt_n=FAST)  # type: ignore[arg-type]
    for public in ("p" * 1025, None, 5, b"ab", "\ud800"):
        with pytest.raises(CryptoError):
            encrypt_key(SECRET, PASSWORD, kind="k", public=public, scrypt_n=FAST)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        encrypt_key(SECRET, PASSWORD, "validator")  # type: ignore[misc]  # kind is keyword-only
    obj = encrypt_key(SECRET, PASSWORD, kind="k" * 64, public="é" * 1024, scrypt_n=FAST)
    assert decrypt_key(obj, PASSWORD) == ("k" * 64, SECRET)


def test_the_largest_possible_key_file_fits_the_file_limit(tmp_path):
    obj = encrypt_key(bytes(MAX_SECRET_BYTES), PASSWORD, kind='"' * 64, public="\x01" * 1024, scrypt_n=FAST)
    assert len(canonical_bytes(obj)) <= MAX_KEYFILE_BYTES
    save_keyfile(tmp_path / "big.key", obj)
    assert decrypt_key(load_keyfile(tmp_path / "big.key"), PASSWORD) == ('"' * 64, bytes(MAX_SECRET_BYTES))


# -- passwords -----------------------------------------------------------------


def test_empty_and_non_string_passwords_are_rejected(sealed):
    for password in ("", None, b"bytes password", 5, ["pw"]):
        with pytest.raises(CryptoError) as info:
            encrypt_key(SECRET, password, kind="k", scrypt_n=FAST)  # type: ignore[arg-type]
        assert str(info.value) != DECRYPT_FAILED
        with pytest.raises(CryptoError):
            decrypt_key(sealed, password)  # type: ignore[arg-type]


def test_password_with_a_lone_surrogate_is_rejected_without_leaking_it(sealed):
    password = "hunter2\ud800"
    for call in (lambda: encrypt_key(SECRET, password, kind="k", scrypt_n=FAST), lambda: decrypt_key(sealed, password)):
        with pytest.raises(CryptoError) as info:
            call()
        assert info.value.__cause__ is None and info.value.__context__ is None
        assert "hunter2" not in str(info.value)


@pytest.mark.parametrize(
    "typed,stored",
    [
        ("café", "café"),  # composed and decomposed e-acute
        ("ﬁsh", "fish"),  # fi ligature
        ("ｐａｓｓ", "pass"),  # full-width letters
        ("①", "1"),  # circled digit one
        ("Å", "Å"),  # angstrom sign and A-ring
        ("a b", "a b"),  # no-break space
    ],
)
def test_unicode_passwords_are_nfkc_normalised(typed, stored):
    assert typed != stored and unicodedata.normalize("NFKC", typed) == unicodedata.normalize("NFKC", stored)
    obj = encrypt_key(SECRET, stored, kind="k", scrypt_n=FAST)
    assert decrypt_key(obj, typed) == ("k", SECRET)
    assert decrypt_key(encrypt_key(SECRET, typed, kind="k", scrypt_n=FAST), stored) == ("k", SECRET)


def test_normalisation_does_not_merge_distinct_passwords():
    obj = encrypt_key(SECRET, "Pässwörd", kind="k", scrypt_n=FAST)
    assert decrypt_key(obj, "Pässwörd") == ("k", SECRET)
    for other in ("Passwörd", "pässwörd", "Pässwörd ", "Passwoerd", "Pässwör"):
        _assert_decrypt_fails(obj, other)
    # the key really is derived from the UTF-8 bytes of the NFKC form
    key = hashlib.scrypt(
        unicodedata.normalize("NFKC", "Pässwörd").encode("utf-8"),
        salt=bytes.fromhex(obj["salt"]), n=FAST, r=8, p=1, dklen=32,
    )
    aad = tagged_hash("medivote/keystore/aad", canonical_bytes({k: obj[k] for k in FIELDS - {"ct", "nonce"}}))
    assert AESGCM(key).decrypt(bytes.fromhex(obj["nonce"]), bytes.fromhex(obj["ct"]), aad) == SECRET


# -- key files -----------------------------------------------------------------


def _mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_save_and_load_round_trip(tmp_path, sealed):
    path = tmp_path / "validator.key"
    assert save_keyfile(path, sealed) is None
    assert path.read_bytes() == canonical_bytes(sealed)
    loaded = load_keyfile(path)
    assert loaded == sealed and decrypt_key(loaded, PASSWORD) == ("validator", SECRET)
    assert load_keyfile(str(path)) == sealed
    save_keyfile(str(tmp_path / "second.key"), sealed)
    assert load_keyfile(tmp_path / "second.key") == sealed
    assert sorted(p.name for p in tmp_path.iterdir()) == ["second.key", "validator.key"]  # no temp files left


def test_relative_path_in_the_current_directory(tmp_path, sealed, monkeypatch):
    monkeypatch.chdir(tmp_path)
    save_keyfile("plain.key", sealed)
    assert load_keyfile("plain.key") == sealed and _mode(tmp_path / "plain.key") == 0o600


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
def test_file_mode_is_0600_whatever_the_umask(tmp_path, sealed, umask):
    old = os.umask(umask)
    try:
        save_keyfile(tmp_path / "a.key", sealed)
        save_keyfile(tmp_path / "b.key", sealed, overwrite=True)
    finally:
        os.umask(old)
    assert _mode(tmp_path / "a.key") == 0o600 and _mode(tmp_path / "b.key") == 0o600


def test_refuses_to_overwrite_unless_asked(tmp_path, sealed):
    path = tmp_path / "key.key"
    other = encrypt_key(b"other secret", "pw2", kind="registrar", scrypt_n=FAST)
    save_keyfile(path, sealed)
    with pytest.raises(StorageError):
        save_keyfile(path, other)
    with pytest.raises(StorageError):
        save_keyfile(path, other, overwrite=False)
    assert load_keyfile(path) == sealed  # untouched
    assert [p.name for p in tmp_path.iterdir()] == ["key.key"]
    save_keyfile(path, other, overwrite=True)
    assert load_keyfile(path) == other and decrypt_key(load_keyfile(path), "pw2") == ("registrar", b"other secret")
    assert [p.name for p in tmp_path.iterdir()] == ["key.key"]


def test_overwrite_replaces_a_world_readable_file_with_a_private_one(tmp_path, sealed):
    path = tmp_path / "key.key"
    path.write_text("old")
    os.chmod(path, 0o644)
    save_keyfile(path, sealed, overwrite=True)
    assert _mode(path) == 0o600 and load_keyfile(path) == sealed


def test_overwrite_replaces_a_symlink_instead_of_writing_through_it(tmp_path, sealed):
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch")
    path = tmp_path / "key.key"
    os.symlink(victim, path)
    save_keyfile(path, sealed, overwrite=True)
    assert victim.read_text() == "do not touch"
    assert not os.path.islink(path) and load_keyfile(path) == sealed and _mode(path) == 0o600


def test_refuses_to_overwrite_symlinks_and_directories(tmp_path, sealed):
    dangling = tmp_path / "dangling.key"
    os.symlink(tmp_path / "nowhere", dangling)
    with pytest.raises(StorageError):
        save_keyfile(dangling, sealed)
    assert os.path.islink(dangling) and not (tmp_path / "nowhere").exists()
    directory = tmp_path / "dir"
    directory.mkdir()
    for overwrite in (False, True):
        with pytest.raises(StorageError):
            save_keyfile(directory, sealed, overwrite=overwrite)
        with pytest.raises(StorageError):
            save_keyfile(str(directory) + os.sep, sealed, overwrite=overwrite)
    assert list(directory.iterdir()) == []


def test_no_clobber_holds_even_if_the_file_appears_after_the_check(tmp_path, sealed, monkeypatch):
    """Race: another process creates the file between the existence check and the final move."""
    path = tmp_path / "key.key"
    path.write_bytes(b"someone else's key")
    monkeypatch.setattr(os.path, "lexists", lambda p: False)  # the early check saw nothing
    with pytest.raises(StorageError):
        save_keyfile(path, sealed)
    monkeypatch.undo()
    assert path.read_bytes() == b"someone else's key"
    assert [p.name for p in tmp_path.iterdir()] == ["key.key"]


def test_file_systems_without_hard_links_still_work_and_still_refuse_to_overwrite(tmp_path, sealed, monkeypatch):
    def no_links(src, dst, **kwargs):
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_links)
    path = tmp_path / "key.key"
    save_keyfile(path, sealed)
    assert load_keyfile(path) == sealed and _mode(path) == 0o600
    with pytest.raises(StorageError):
        save_keyfile(path, sealed)
    assert [p.name for p in tmp_path.iterdir()] == ["key.key"]


def test_without_hard_links_the_file_is_checked_again_just_before_the_move(tmp_path, sealed, monkeypatch):
    def no_links(src, dst, **kwargs):
        raise OSError(errno.ENOTSUP, "Operation not supported")

    path = tmp_path / "key.key"
    path.write_bytes(b"someone else's key")
    calls = []
    real_lexists = os.path.lexists

    def lexists(p):  # the early check sees nothing; the file "appears" before the second check
        calls.append(p)
        return False if len(calls) == 1 else real_lexists(p)

    monkeypatch.setattr(os, "link", no_links)
    monkeypatch.setattr(os.path, "lexists", lexists)
    with pytest.raises(StorageError):
        save_keyfile(path, sealed)
    monkeypatch.undo()
    assert len(calls) == 2
    assert path.read_bytes() == b"someone else's key"
    assert [p.name for p in tmp_path.iterdir()] == ["key.key"]


def test_unexpected_link_errors_are_reported_not_worked_around(tmp_path, sealed, monkeypatch):
    def broken(src, dst, **kwargs):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(os, "link", broken)
    with pytest.raises(StorageError):
        save_keyfile(tmp_path / "key.key", sealed)
    assert list(tmp_path.iterdir()) == []


def test_save_syncs_the_file_and_then_the_directory(tmp_path, sealed, monkeypatch):
    events = []
    real_fsync, real_replace, real_link = os.fsync, os.replace, os.link

    def fsync(fd):
        info = os.fstat(fd)
        kind = "dir" if stat.S_ISDIR(info.st_mode) else "file"
        events.append(("fsync", kind, info.st_size if kind == "file" else None))
        return real_fsync(fd)

    def replace(src, dst, **kwargs):
        events.append(("move", os.path.dirname(src) == os.path.dirname(dst), None))
        return real_replace(src, dst, **kwargs)

    def link(src, dst, **kwargs):
        events.append(("move", os.path.dirname(src) == os.path.dirname(dst), None))
        return real_link(src, dst, **kwargs)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(os, "link", link)
    size = len(canonical_bytes(sealed))
    expected = [("fsync", "file", size), ("move", True, None), ("fsync", "dir", None)]
    save_keyfile(tmp_path / "new.key", sealed)
    assert events == expected
    events.clear()
    save_keyfile(tmp_path / "new.key", sealed, overwrite=True)
    assert events == expected


@pytest.mark.parametrize("failing", ["write", "fsync", "replace", "fchmod"])
def test_a_failed_write_leaves_the_old_file_and_no_temp_file(tmp_path, sealed, monkeypatch, failing):
    path = tmp_path / "key.key"
    save_keyfile(path, sealed)
    other = encrypt_key(b"new", "pw", kind="k", scrypt_n=FAST)

    def boom(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, failing, boom)
    with pytest.raises(StorageError):
        save_keyfile(path, other, overwrite=True)
    monkeypatch.undo()
    assert load_keyfile(path) == sealed
    assert [p.name for p in tmp_path.iterdir()] == ["key.key"]


def test_partial_writes_are_completed(tmp_path, sealed, monkeypatch):
    real_write = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real_write(fd, bytes(data[:7])))
    save_keyfile(tmp_path / "key.key", sealed)
    monkeypatch.undo()
    assert load_keyfile(tmp_path / "key.key") == sealed


def test_directory_sync_failure_is_reported(tmp_path, sealed, monkeypatch):
    real_fsync = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(StorageError, match="directory could not be synced"):
        save_keyfile(tmp_path / "key.key", sealed)


def test_save_refuses_anything_that_is_not_an_encrypted_key(tmp_path, sealed):
    path = tmp_path / "key.key"
    not_keys = [
        {"kind": "validator", "secret": SECRET.hex()},  # a plaintext key must never reach the disk
        {**sealed, "secret": SECRET.hex()},
        {k: v for k, v in sealed.items() if k != "ct"},
        {**sealed, "n": 12345},
        {**sealed, "version": 2},
        {**sealed, "salt": 1.5},
        None, [], "text", canonical_bytes(sealed),
    ]
    for obj in not_keys:
        with pytest.raises(StorageError):
            save_keyfile(path, obj)  # type: ignore[arg-type]
        with pytest.raises(StorageError):
            save_keyfile(path, obj, overwrite=True)  # type: ignore[arg-type]
    assert list(tmp_path.iterdir()) == []


def test_save_and_load_report_unusable_paths(tmp_path, sealed):
    with pytest.raises(StorageError):
        save_keyfile(tmp_path / "missing-dir" / "key.key", sealed)
    with pytest.raises(StorageError):
        load_keyfile(tmp_path / "does-not-exist.key")
    with pytest.raises(StorageError):
        load_keyfile(tmp_path)  # a directory
    for bad in ("", None, 5, b"bytes/path.key", "nul\x00byte.key"):
        with pytest.raises(StorageError):
            save_keyfile(bad, sealed)  # type: ignore[arg-type]
        with pytest.raises(StorageError):
            load_keyfile(bad)  # type: ignore[arg-type]
    assert list(tmp_path.iterdir()) == []


def test_load_refuses_files_over_64_kib_without_reading_them(tmp_path, sealed, monkeypatch):
    assert MAX_KEYFILE_BYTES == 64 * 1024
    read = []
    real_read = os.read

    def counting_read(fd, n):
        data = real_read(fd, n)
        read.append(len(data))
        return data

    big = tmp_path / "big.key"
    big.write_bytes(b" " * (MAX_KEYFILE_BYTES + 1))
    huge = tmp_path / "huge.key"
    huge.write_bytes(canonical_bytes(sealed) + b" " * (4 * 1024 * 1024))
    monkeypatch.setattr(os, "read", counting_read)
    for path in (big, huge):
        with pytest.raises(StorageError, match="too large"):
            load_keyfile(path)
    assert read == []  # refused from the reported size alone
    at_limit = tmp_path / "limit.key"
    at_limit.write_bytes(b" " * MAX_KEYFILE_BYTES)
    with pytest.raises(StorageError, match="canonical"):  # size accepted, content refused
        load_keyfile(at_limit)
    assert sum(read) == MAX_KEYFILE_BYTES


def test_load_never_reads_more_than_the_limit_even_if_the_file_grows(tmp_path, monkeypatch):
    """The size is checked on what was read, not only on what stat reported."""
    path = tmp_path / "growing.key"
    path.write_bytes(b"x" * (MAX_KEYFILE_BYTES * 3))
    real_fstat = os.fstat

    class Shrunk:
        def __init__(self, info):
            self.st_mode, self.st_size = info.st_mode, 10

    monkeypatch.setattr(os, "fstat", lambda fd: Shrunk(real_fstat(fd)))
    read = []
    real_read = os.read

    def counting_read(fd, n):
        data = real_read(fd, n)
        read.append(len(data))
        return data

    monkeypatch.setattr(os, "read", counting_read)
    with pytest.raises(StorageError, match="too large"):
        load_keyfile(path)
    monkeypatch.undo()
    assert sum(read) == MAX_KEYFILE_BYTES + 1


def test_load_refuses_non_canonical_json(tmp_path, sealed):
    canonical = canonical_bytes(sealed)
    reordered = json.dumps(dict(reversed(list(sealed.items()))), separators=(",", ":")).encode()
    assert json.loads(reordered) == sealed and reordered != canonical
    variants = {
        "newline": canonical + b"\n",
        "leading-space": b" " + canonical,
        "pretty": json.dumps(sealed, indent=2, sort_keys=True).encode(),
        "spaces": json.dumps(sealed, sort_keys=True).encode(),
        "reordered": reordered,
        "duplicate": canonical[:-1] + b',"version":1}',
        "bom": b"\xef\xbb\xbf" + canonical,
        "truncated": canonical[:-1],
        "empty": b"",
        "not-utf8": b"\xff\xfe" + canonical,
        "float": canonical.replace(b'"version":1', b'"version":1.0'),
        "escaped": canonical.replace(b'"kind":"validator"', b'"kind":"\\u0076alidator"'),
    }
    for name, data in variants.items():
        path = tmp_path / f"{name}.key"
        path.write_bytes(data)
        with pytest.raises(StorageError):
            load_keyfile(path)
    good = tmp_path / "good.key"
    good.write_bytes(canonical)
    assert load_keyfile(good) == sealed


def test_load_refuses_canonical_json_that_is_not_a_key_file(tmp_path, sealed):
    not_key_files = [
        [], "text", 5, None, {}, {"kind": "validator"}, {**sealed, "extra": 1}, [sealed],
        {**sealed, "n": 1000}, {**sealed, "version": 2}, {**sealed, "salt": "00"},
        {**sealed, "kind": ""}, {**sealed, "kind": "k" * 65}, {**sealed, "kind": "clé"}, {**sealed, "kind": 5},
        {**sealed, "public": "p" * 1025}, {**sealed, "public": None},
        {**sealed, "nonce": "00" * 13}, {**sealed, "ct": "00" * 16}, {**sealed, "ct": "00" * (MAX_SECRET_BYTES + 17)},
        {**sealed, "r": 16}, {**sealed, "p": 2}, {**sealed, "kdf": "argon2"}, {**sealed, "cipher": "chacha20"},
    ]
    for index, obj in enumerate(not_key_files):
        path = tmp_path / f"{index}.key"
        path.write_bytes(canonical_bytes(obj))
        with pytest.raises(StorageError):
            load_keyfile(path)


def test_load_refuses_special_files_without_blocking(tmp_path):
    fifo = tmp_path / "pipe.key"
    os.mkfifo(fifo)
    started = time.monotonic()
    with pytest.raises(StorageError, match="regular file"):
        load_keyfile(fifo)
    assert time.monotonic() - started < 2


def test_tampered_file_on_disk_fails(tmp_path, sealed):
    path = tmp_path / "key.key"
    save_keyfile(path, sealed)
    data = path.read_bytes()
    start = data.index(sealed["ct"].encode())
    # one bit of one byte on disk, chosen so the character stays a hex digit ('2' <-> '3', 'b' <-> 'c', ...)
    position = next(i for i in range(start, start + len(sealed["ct"])) if chr(data[i]) not in "af")
    still_hex = data[:position] + bytes([data[position] ^ 1]) + data[position + 1 :]
    assert len(still_hex) == len(data) and still_hex != data
    path.write_bytes(still_hex)
    loaded = load_keyfile(path)  # well formed, so it loads ...
    assert loaded != sealed
    _assert_decrypt_fails(loaded)  # ... and fails exactly like a wrong password
    # a change that breaks the encoding is refused when loading
    path.write_bytes(data[:position] + b"g" + data[position + 1 :])
    with pytest.raises(StorageError):
        load_keyfile(path)
    path.write_bytes(data)
    assert decrypt_key(load_keyfile(path), PASSWORD) == ("validator", SECRET)


def test_load_follows_the_documented_pathlike_protocol(tmp_path, sealed):
    class Custom:
        def __fspath__(self) -> str:
            return str(tmp_path / "custom.key")

    save_keyfile(Custom(), sealed)
    assert load_keyfile(Custom()) == sealed
    assert load_keyfile(pathlib.PurePath(tmp_path / "custom.key")) == sealed
