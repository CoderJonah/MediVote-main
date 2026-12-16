"""Tests for the archive format.

The helpers below write and take apart archives *independently* of
``medivote.backup.archive`` (literal constants, their own HKDF / AES-GCM /
hash calls), so they double as a check that the format is what the module
docstring says, and they let the tests build hostile archives that are
correctly encrypted and signed by a trusted operator.
"""

import hashlib
import hmac
import json
import os
import random
import shutil
import stat
import time
import tracemalloc

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from medivote.backup import archive
from medivote.backup.archive import (
    ArchiveInfo,
    create_archive,
    extract_archive,
    read_archive_info,
    read_unverified_archive_info,
    verify_archive,
)
from medivote.crypto.sigs import SigningKey
from medivote.errors import BackupError

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
SIGNER = SigningKey(b"\x07" * 32)
OTHER_SIGNER = SigningKey(b"\x08" * 32)
TRUSTED = [SIGNER.public_key]
WHEN = 1_700_000_000_123
MAGIC = b"MEDIVOTE-BACKUP 1\n"
ARCHIVE_ID = bytes(range(100, 132))


# -- an independent implementation of the format -----------------------------


def hkdf(key, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(key)


def tagged(tag, *parts):
    tag_digest = hashlib.sha256(tag.encode()).digest()
    h = hashlib.sha256(tag_digest + tag_digest)
    for part in parts:
        h.update(len(part).to_bytes(8, "big") + part)
    return h.digest()


def compact(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def split_archive(data):
    """-> (header json bytes, [(flag, ciphertext), ...], signature)."""
    assert data.startswith(MAGIC)
    end = data.index(b"\n", len(MAGIC))
    header_json, position, frames = data[len(MAGIC) : end], end + 1, []
    while True:
        flag, length = data[position], int.from_bytes(data[position + 1 : position + 5], "big")
        frames.append((flag, data[position + 5 : position + 5 + length]))
        position += 5 + length
        if flag == 1:
            break
    assert len(data) == position + 64
    return header_json, frames, data[position:]


def join_archive(header_json, frames, *, signer=SIGNER, signature=None):
    """Reassemble an archive; unless a signature is given, sign it again with ``signer``."""
    body = MAGIC + header_json + b"\n"
    body += b"".join(bytes([flag]) + len(ct).to_bytes(4, "big") + ct for flag, ct in frames)
    if signature is None:
        signature = signer.sign("backup/archive", header_json + hashlib.sha256(body).digest())
    return body + signature


def seal_chunks(key, header_json, archive_id, plaintext, chunk_size):
    aead = AESGCM(hkdf(key, archive_id, b"medivote/backup/archive/chunk-key", 32))
    aad_prefix = tagged("medivote/backup/archive/header", MAGIC, header_json) + archive_id
    pieces = [plaintext[i : i + chunk_size] for i in range(0, len(plaintext), chunk_size)]
    frames = []
    for counter, piece in enumerate(pieces):
        flag = 1 if counter == len(pieces) - 1 else 0
        nonce = bytes([flag, 0, 0, 0]) + counter.to_bytes(8, "big")
        aad = aad_prefix + counter.to_bytes(8, "big") + bytes([flag])
        frames.append((flag, aead.encrypt(nonce, piece, aad)))
    return frames


def file_entry(path, data):
    return {"mode": "file", "path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def dir_entry(path):
    return {"mode": "dir", "path": path}


def craft(
    path,
    entries=(),
    payload=b"",
    *,
    key=KEY,
    signer=SIGNER,
    manifest=None,
    plaintext=None,
    chunk_size=64,
    header_changes=None,
    header_json=None,
):
    """Write an archive by hand: properly encrypted and signed, with whatever content the test wants."""
    entries = list(entries)
    if manifest is None:
        manifest = compact({"entries": entries})
    if plaintext is None:
        plaintext = len(manifest).to_bytes(8, "big") + manifest + payload
    files = [e for e in entries if isinstance(e, dict) and e.get("mode") == "file"]
    header = {
        "archive_id": ARCHIVE_ID.hex(),
        "chunk_size": chunk_size,
        "created_ms": WHEN,
        "file_count": len(files),
        "key_check": hkdf(key, ARCHIVE_ID, b"medivote/backup/archive/key-check", 16).hex(),
        "label": "crafted",
        "manifest_hash": hmac.new(
            hkdf(key, None, b"medivote/backup/archive/manifest-key", 32), manifest, hashlib.sha256
        ).hexdigest(),
        "signer": signer.public_key.hex(),
        "total_bytes": sum(e["size"] for e in files if type(e.get("size")) is int and e["size"] >= 0),
    }
    header.update(header_changes or {})
    if header_json is None:
        header_json = compact(header)
    path.write_bytes(join_archive(header_json, seal_chunks(key, header_json, ARCHIVE_ID, plaintext, chunk_size), signer=signer))
    return path


# -- trees -------------------------------------------------------------------

ODD_NAMES = [
    "space in name.txt",
    "ünï-cødé ☃.dat",
    "-leading-dash",
    ".hidden",
    "trailing.dot.",
    "a..b",
    "...",
    "quote'\"x",
    "new\nline",
    "tab\there",
    "colon:name",
    "semi;colon&amp=1",
    "percent%2e%2e",
    "x" * 255,
]


def make_tree(root):
    """A tree with nested directories, empty files and directories, a multi-chunk file and odd names."""
    rng = random.Random(7)
    content = {
        "top.txt": b"hello",
        "empty-file": b"",
        "big.bin": rng.randbytes(5000),
        "a/b/c/deep.bin": rng.randbytes(1500),
        "a/b/empty-too": b"",
        "a/sibling": b"x",
        "名前/ファイル.txt": "内容".encode("utf-8"),
        "odd/exactly-one-chunk": rng.randbytes(1024),
    }
    for name in ODD_NAMES:
        content["odd/" + name] = name.encode("utf-8")
    directories = {"empty-dir", "a/b/empty-dir", "odd/dir with space"}
    for path, data in content.items():
        target = root.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    for path in directories:
        root.joinpath(*path.split("/")).mkdir(parents=True, exist_ok=True)
    return content


def read_tree(root):
    """{relative path: bytes for a file, None for a directory}."""
    found = {}
    for current, directories, files in os.walk(root):
        relative = os.path.relpath(current, root).replace(os.sep, "/")
        prefix = "" if relative == "." else relative + "/"
        for name in directories:
            assert not os.path.islink(os.path.join(current, name))
            found[prefix + name] = None
        for name in files:
            full = os.path.join(current, name)
            assert not os.path.islink(full)
            with open(full, "rb") as handle:
                found[prefix + name] = handle.read()
    return found


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    make_tree(root)
    return root


@pytest.fixture
def small(tmp_path):
    """A tiny archive (and its bytes) for exhaustive tampering."""
    root = tmp_path / "small-source"
    (root / "d").mkdir(parents=True)
    (root / "d" / "one").write_bytes(b"1" * 70)
    (root / "two").write_bytes(b"2" * 150)
    (root / "zero").write_bytes(b"")
    path = tmp_path / "small.mvbak"
    create_archive(root, path, key=KEY, signer=SIGNER, label="small", created_ms=WHEN, chunk_size=64)
    return path


@pytest.fixture
def aligned(tmp_path):
    """A hand-made archive whose payload is exactly five full chunks."""
    for size in range(1, 320):
        data = bytes([7]) * size
        entries = [file_entry("f", data)]
        if 8 + len(compact({"entries": entries})) + size == 5 * 64:
            return craft(tmp_path / "aligned.mvbak", entries, data)
    raise AssertionError("no size fits")


def names_in(directory):
    return sorted(os.listdir(directory))


def assert_rejected(tmp_path, path, match=None):
    """The archive fails verification, and a restore of it leaves nothing behind anywhere."""
    with pytest.raises(BackupError, match=match):
        verify_archive(path, key=KEY, trusted_signers=TRUSTED)
    before = names_in(tmp_path)
    target = tmp_path / "restore-target"
    with pytest.raises(BackupError, match=match):
        extract_archive(path, target, key=KEY, trusted_signers=TRUSTED)
    assert not os.path.lexists(target)
    assert names_in(tmp_path) == before


# -- the honest path ---------------------------------------------------------


def test_round_trip_of_a_tree(tmp_path, tree):
    out = tmp_path / "backup.mvbak"
    info = create_archive(tree, out, key=KEY, signer=SIGNER, label="nightly ☃", created_ms=WHEN, chunk_size=1024)
    original = read_tree(tree)
    files = {p: d for p, d in original.items() if d is not None}
    assert isinstance(info, ArchiveInfo)
    assert info.label == "nightly ☃" and info.created_ms == WHEN and info.signer == SIGNER.public_key
    assert info.file_count == len(files) and info.total_bytes == sum(len(d) for d in files.values())
    assert len(info.archive_id) == 32 and len(info.manifest_hash) == 32
    assert names_in(tmp_path) == ["backup.mvbak", "source"]  # no temporary file left
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600

    assert read_unverified_archive_info(out) == info
    assert read_archive_info(out, trusted_signers=TRUSTED) == info
    assert verify_archive(out, key=KEY, trusted_signers=TRUSTED) == info
    assert verify_archive(out, key=KEY, trusted_signers=[OTHER_SIGNER.public_key, SIGNER.public_key]) == info

    dest = tmp_path / "restored"
    assert extract_archive(out, dest, key=KEY, trusted_signers=TRUSTED) == info
    assert read_tree(dest) == original
    assert names_in(tmp_path) == ["backup.mvbak", "restored", "source"]
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(dest / "a" / "b").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(dest / "big.bin").st_mode) == 0o600


def test_the_file_is_what_the_docstring_says(tmp_path, tree):
    """Decode an archive with the independent helpers: header, chunk sizes, manifest, contents, signature."""
    out = tmp_path / "backup.mvbak"
    info = create_archive(tree, out, key=KEY, signer=SIGNER, label="doc", created_ms=WHEN, chunk_size=1024)
    data = out.read_bytes()
    header_json, frames, signature = split_archive(data)
    header = json.loads(header_json)
    assert header_json == compact(header)  # canonical
    assert set(header) == {
        "archive_id", "chunk_size", "created_ms", "file_count", "key_check", "label",
        "manifest_hash", "signer", "total_bytes",
    }
    assert header["archive_id"] == info.archive_id.hex() and header["chunk_size"] == 1024
    assert header["key_check"] == hkdf(KEY, info.archive_id, b"medivote/backup/archive/key-check", 16).hex()
    assert [flag for flag, _ in frames] == [0] * (len(frames) - 1) + [1]
    assert all(len(ct) == 1024 + 16 for _, ct in frames[:-1]) and 16 < len(frames[-1][1]) <= 1024 + 16
    assert data == join_archive(header_json, frames, signature=signature)
    assert data == join_archive(header_json, frames, signer=SIGNER)  # Ed25519 is deterministic

    aead = AESGCM(hkdf(KEY, info.archive_id, b"medivote/backup/archive/chunk-key", 32))
    aad_prefix = tagged("medivote/backup/archive/header", MAGIC, header_json) + info.archive_id
    plain = b""
    for counter, (flag, ct) in enumerate(frames):
        nonce = bytes([flag, 0, 0, 0]) + counter.to_bytes(8, "big")
        plain += aead.decrypt(nonce, ct, aad_prefix + counter.to_bytes(8, "big") + bytes([flag]))
    size = int.from_bytes(plain[:8], "big")
    manifest_bytes = plain[8 : 8 + size]
    manifest = json.loads(manifest_bytes)
    assert manifest_bytes == compact(manifest) and set(manifest) == {"entries"}
    manifest_key = hkdf(KEY, None, b"medivote/backup/archive/manifest-key", 32)
    assert hmac.new(manifest_key, manifest_bytes, hashlib.sha256).digest() == info.manifest_hash
    original = read_tree(tree)
    paths = [entry["path"] for entry in manifest["entries"]]
    assert paths == sorted(original)
    expected = [dir_entry(p) if original[p] is None else file_entry(p, original[p]) for p in paths]
    assert manifest["entries"] == expected
    assert plain[8 + size :] == b"".join(original[p] for p in paths if original[p] is not None)


def test_nothing_readable_leaks_into_the_archive(tmp_path):
    root = tmp_path / "source"
    (root / "secret-directory-name").mkdir(parents=True)
    (root / "secret-directory-name" / "secret-file-name").write_bytes(b"secret-file-content " * 20)
    out = tmp_path / "backup.mvbak"
    create_archive(root, out, key=KEY, signer=SIGNER, label="public label", created_ms=WHEN, chunk_size=64)
    data = out.read_bytes()
    assert b"public label" in data
    for needle in (b"secret-directory-name", b"secret-file-name", b"secret-file-content", KEY, SIGNER.seed):
        assert needle not in data
    assert hashlib.sha256(b"secret-file-content " * 20).hexdigest().encode() not in data


def test_every_payload_length_around_the_chunk_boundaries(tmp_path):
    """Sizes that end exactly on a chunk boundary, one short and one over all round-trip."""
    root = tmp_path / "source"
    root.mkdir()
    last_lengths = set()
    for size in range(0, 140):
        (root / "f").write_bytes(bytes([size % 251]) * size)
        out = tmp_path / f"b{size}.mvbak"
        info = create_archive(root, out, key=KEY, signer=SIGNER, created_ms=WHEN, chunk_size=64)
        assert verify_archive(out, key=KEY, trusted_signers=TRUSTED) == info
        _, frames, _ = split_archive(out.read_bytes())
        assert all(len(ct) == 64 + 16 for _, ct in frames[:-1])
        last_lengths.add(len(frames[-1][1]) - 16)
        if size % 20 == 0:
            dest = tmp_path / f"r{size}"
            extract_archive(out, dest, key=KEY, trusted_signers=TRUSTED)
            assert read_tree(dest) == {"f": bytes([size % 251]) * size}
    assert last_lengths == set(range(1, 65))  # includes a full last chunk and a one-byte last chunk


def test_empty_tree_and_default_chunk_size(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "empty.mvbak"
    info = create_archive(empty, out, key=KEY, signer=SIGNER)
    assert info.file_count == 0 and info.total_bytes == 0 and info.label == ""
    assert abs(info.created_ms - time.time_ns() // 1_000_000) < 60_000  # the real clock
    extract_archive(out, tmp_path / "empty-restored", key=KEY, trusted_signers=TRUSTED)
    assert read_tree(tmp_path / "empty-restored") == {}

    root = tmp_path / "large"
    root.mkdir()
    blob = random.Random(3).randbytes(2_500_000)
    (root / "blob").write_bytes(blob)
    out = tmp_path / "large.mvbak"
    create_archive(root, out, key=KEY, signer=SIGNER, created_ms=WHEN)
    _, frames, _ = split_archive(out.read_bytes())
    assert len(frames) == 3 and len(frames[0][1]) == (1 << 20) + 16
    extract_archive(out, tmp_path / "large-restored", key=KEY, trusted_signers=TRUSTED)
    assert (tmp_path / "large-restored" / "blob").read_bytes() == blob


def test_manifest_hash_identifies_content_to_key_holders_only(tmp_path, tree):
    first = create_archive(tree, tmp_path / "1.mvbak", key=KEY, signer=SIGNER, created_ms=WHEN, chunk_size=1024)
    second = create_archive(tree, tmp_path / "2.mvbak", key=KEY, signer=OTHER_SIGNER, created_ms=WHEN + 5, chunk_size=64)
    other_key = create_archive(tree, tmp_path / "3.mvbak", key=OTHER_KEY, signer=SIGNER, created_ms=WHEN)
    assert first.archive_id != second.archive_id
    assert first.manifest_hash == second.manifest_hash  # same tree, same key
    assert first.manifest_hash != other_key.manifest_hash  # keyed: no dictionary of known trees
    (tree / "top.txt").write_bytes(b"hellO")
    changed = create_archive(tree, tmp_path / "4.mvbak", key=KEY, signer=SIGNER, created_ms=WHEN)
    assert changed.manifest_hash != first.manifest_hash
    (tree / "top.txt").write_bytes(b"hello")
    (tree / "new-empty-dir").mkdir()
    assert create_archive(tree, tmp_path / "5.mvbak", key=KEY, signer=SIGNER).manifest_hash != first.manifest_hash


def test_memory_stays_at_a_few_chunks(tmp_path):
    """An 8 MiB file with 64 KiB chunks never needs more than a small multiple of the chunk size."""
    root = tmp_path / "source"
    root.mkdir()
    with open(root / "blob", "wb") as handle:
        for seed in range(8):
            handle.write(random.Random(seed).randbytes(1 << 20))
    out = tmp_path / "blob.mvbak"
    chunk = 64 * 1024
    peaks = {}
    tracemalloc.start()
    try:
        create_archive(root, out, key=KEY, signer=SIGNER, created_ms=WHEN, chunk_size=chunk)
        peaks["create"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.reset_peak()
        verify_archive(out, key=KEY, trusted_signers=TRUSTED)
        peaks["verify"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.reset_peak()
        extract_archive(out, tmp_path / "restored", key=KEY, trusted_signers=TRUSTED)
        peaks["extract"] = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert os.path.getsize(out) > 8 * (1 << 20)
    for phase, peak in peaks.items():
        assert peak < 8 * chunk, (phase, peak)  # under 512 KiB for 8 MiB of data


# -- keys and signers --------------------------------------------------------


def test_wrong_key(tmp_path, small):
    with pytest.raises(BackupError, match="wrong backup key"):
        verify_archive(small, key=OTHER_KEY, trusted_signers=TRUSTED)
    with pytest.raises(BackupError, match="wrong backup key"):
        extract_archive(small, tmp_path / "out", key=OTHER_KEY, trusted_signers=TRUSTED)
    assert not (tmp_path / "out").exists()
    assert read_archive_info(small, trusted_signers=TRUSTED).label == "small"  # no key needed for this


def test_wrong_key_fails_even_if_the_key_check_is_forged(tmp_path, small):
    """Someone who knows another key cannot make an archive pass as encrypted under it."""
    header_json, frames, _ = split_archive(small.read_bytes())
    header = json.loads(header_json)
    header["key_check"] = hkdf(OTHER_KEY, bytes.fromhex(header["archive_id"]), b"medivote/backup/archive/key-check", 16).hex()
    small.write_bytes(join_archive(compact(header), frames, signer=SIGNER))
    with pytest.raises(BackupError, match="chunk 0 failed authentication"):
        verify_archive(small, key=OTHER_KEY, trusted_signers=TRUSTED)


@pytest.mark.parametrize("bad_key", [b"", b"short", bytes(31), bytes(33), "k" * 32, None, 5])
def test_key_must_be_32_bytes(tmp_path, small, bad_key):
    with pytest.raises(BackupError, match="32 bytes"):
        verify_archive(small, key=bad_key, trusted_signers=TRUSTED)
    with pytest.raises(BackupError, match="32 bytes"):
        extract_archive(small, tmp_path / "out", key=bad_key, trusted_signers=TRUSTED)
    with pytest.raises(BackupError, match="32 bytes"):
        create_archive(tmp_path / "small-source", tmp_path / "new.mvbak", key=bad_key, signer=SIGNER)
    assert not (tmp_path / "new.mvbak").exists()


def test_untrusted_signer(tmp_path, small):
    for trusted in ([OTHER_SIGNER.public_key], []):
        with pytest.raises(BackupError, match="not trusted"):
            verify_archive(small, key=KEY, trusted_signers=trusted)
        with pytest.raises(BackupError, match="not trusted"):
            extract_archive(small, tmp_path / "out", key=KEY, trusted_signers=trusted)
        with pytest.raises(BackupError, match="not trusted"):
            read_archive_info(small, trusted_signers=trusted)
    assert not (tmp_path / "out").exists()
    assert read_unverified_archive_info(small).signer == SIGNER.public_key  # an unauthenticated claim is still readable


@pytest.mark.parametrize("bad", [SIGNER.public_key, "abc", None, [b"short"], [SIGNER.public_key, "x"], [SIGNER.public_key.hex()], 5])
def test_trusted_signers_must_be_a_sequence_of_keys(tmp_path, small, bad):
    """Passing one key instead of a list is an easy mistake; it must not silently trust nothing or everything."""
    with pytest.raises(BackupError, match="trusted_signers"):
        verify_archive(small, key=KEY, trusted_signers=bad)
    with pytest.raises(BackupError, match="trusted_signers"):
        extract_archive(small, tmp_path / "out", key=KEY, trusted_signers=bad)
    if bad is not None:
        with pytest.raises(BackupError, match="trusted_signers"):
            read_archive_info(small, trusted_signers=bad)


def test_a_stranger_cannot_take_over_an_archive_by_signing_it(tmp_path, small):
    header_json, frames, _ = split_archive(small.read_bytes())
    header = json.loads(header_json)
    header["signer"] = OTHER_SIGNER.public_key.hex()
    small.write_bytes(join_archive(compact(header), frames, signer=OTHER_SIGNER))
    with pytest.raises(BackupError, match="not trusted"):
        verify_archive(small, key=KEY, trusted_signers=TRUSTED)
    # and a signature by a stranger over an unchanged header is simply invalid
    small.write_bytes(join_archive(header_json, frames, signer=OTHER_SIGNER))
    with pytest.raises(BackupError, match="signature is not valid"):
        verify_archive(small, key=KEY, trusted_signers=TRUSTED)


def test_a_second_trusted_signer_without_the_key_cannot_alter_or_relabel(tmp_path, small):
    """Trusted to sign, but not holding the backup key: the header is bound into every chunk."""
    header_json, frames, _ = split_archive(small.read_bytes())
    both = [SIGNER.public_key, OTHER_SIGNER.public_key]
    for field, value in (("label", "relabelled"), ("created_ms", WHEN + 1), ("signer", OTHER_SIGNER.public_key.hex())):
        header = json.loads(header_json)
        header[field] = value
        header["signer"] = OTHER_SIGNER.public_key.hex()
        small.write_bytes(join_archive(compact(header), frames, signer=OTHER_SIGNER))
        assert read_archive_info(small, trusted_signers=both).signer == OTHER_SIGNER.public_key  # signature is fine
        with pytest.raises(BackupError, match="chunk 0 failed authentication"):
            verify_archive(small, key=KEY, trusted_signers=both)
        with pytest.raises(BackupError, match="chunk 0 failed authentication"):
            extract_archive(small, tmp_path / "out", key=KEY, trusted_signers=both)
        assert not (tmp_path / "out").exists()


# -- tampering by someone who cannot sign ------------------------------------


def test_flipping_any_single_byte_is_detected(tmp_path, small):
    data = small.read_bytes()
    header_json, frames, _ = split_archive(data)
    assert len(frames) >= 4
    victim = tmp_path / "victim.mvbak"
    for position in range(len(data)):
        changed = bytearray(data)
        changed[position] ^= 0x01
        victim.write_bytes(changed)
        with pytest.raises(BackupError):
            verify_archive(victim, key=KEY, trusted_signers=TRUSTED)
        with pytest.raises(BackupError):
            read_archive_info(victim, trusted_signers=TRUSTED)
    # one flip in each region, with the specific reason and a restore that leaves nothing
    regions = {
        "magic": 3,
        "header": len(MAGIC) + 20,
        "frame flag": len(MAGIC) + len(header_json) + 1,
        "frame length": len(MAGIC) + len(header_json) + 1 + 4,
        "ciphertext": len(MAGIC) + len(header_json) + 1 + 5 + 10,
        "last ciphertext": len(data) - 64 - 20,
        "tag": len(data) - 64 - 1,
        "signature": len(data) - 1,
    }
    for region, position in regions.items():
        changed = bytearray(data)
        changed[position] ^= 0x80
        victim.write_bytes(changed)
        assert_rejected(tmp_path, victim)
    changed = bytearray(data)
    changed[-1] ^= 0x80
    victim.write_bytes(changed)
    assert_rejected(tmp_path, victim, match="signature is not valid")


def test_truncation_at_every_length_is_detected(tmp_path, small):
    data = small.read_bytes()
    victim = tmp_path / "victim.mvbak"
    for length in range(len(data)):
        victim.write_bytes(data[:length])
        with pytest.raises(BackupError):
            verify_archive(victim, key=KEY, trusted_signers=TRUSTED)
        with pytest.raises(BackupError):
            read_archive_info(victim, trusted_signers=TRUSTED)
    victim.write_bytes(data[:-1])
    assert_rejected(tmp_path, victim, match="truncated")


def test_appended_data_is_detected(tmp_path, small):
    data = small.read_bytes()
    victim = tmp_path / "victim.mvbak"
    for extra in (b"\x00", b"\n", bytes(64), data[-64:], data):
        victim.write_bytes(data + extra)
        assert_rejected(tmp_path, victim, match="after the archive signature")
        with pytest.raises(BackupError):
            read_archive_info(victim, trusted_signers=TRUSTED)


def reflag(frames):
    """Mark the final frame as the last one and all others as not, whatever they were."""
    return [(0, ct) for _, ct in frames[:-1]] + [(1, frames[-1][1])]


def rearrangements(frames):
    """Ways to drop, swap, duplicate and cut chunks, with the flags made consistent again."""
    last = len(frames) - 1
    assert last >= 3
    changed = {
        "drop first": frames[1:],
        "drop middle": frames[:1] + frames[2:],
        "drop last (cut short)": frames[:-1],
        "cut after the first": frames[:1],
        "swap first two": [frames[1], frames[0]] + frames[2:],
        "swap last two": frames[: last - 1] + [frames[last], frames[last - 1]],
        "reversed": frames[::-1],
        "duplicate first": [frames[0]] + frames,
        "duplicate middle": frames[:2] + [frames[1]] + frames[2:],
        "duplicate last": frames + [frames[last]],
        "last chunk only": [frames[last]],
    }
    return {name: reflag(new) for name, new in changed.items()}


def test_rearranged_chunks_without_resigning(tmp_path, small, aligned):
    victim = tmp_path / "victim.mvbak"
    for source in (small, aligned):
        header_json, frames, signature = split_archive(source.read_bytes())
        for name, changed in rearrangements(frames).items():
            victim.write_bytes(join_archive(header_json, changed, signature=signature))
            assert_rejected(tmp_path, victim)
        victim.write_bytes(join_archive(header_json, frames[:-1], signature=signature))  # flags left as they were
        assert_rejected(tmp_path, victim)


# -- tampering by someone who CAN sign but lacks the key ---------------------


def test_rearranged_chunks_are_rejected_even_when_resigned(tmp_path, small, aligned):
    """The counter and the last-chunk flag are authenticated by the cipher, not only by the signature.

    In ``aligned`` every chunk is full, so each rearrangement is perfectly well-framed and correctly
    signed: only the chunk's nonce and associated data can give it away.
    """
    victim = tmp_path / "victim.mvbak"
    header_json, frames, _ = split_archive(aligned.read_bytes())
    assert len({len(ct) for _, ct in frames}) == 1
    expected_first_failure = {
        "drop first": 0, "drop middle": 1, "drop last (cut short)": 3, "cut after the first": 0,
        "swap first two": 0, "swap last two": 3, "reversed": 0, "duplicate first": 1,
        "duplicate middle": 2, "duplicate last": 4, "last chunk only": 0,
    }
    for name, changed in rearrangements(frames).items():
        victim.write_bytes(join_archive(header_json, changed, signer=SIGNER))
        assert read_archive_info(victim, trusted_signers=TRUSTED).file_count == 1  # framing and signature are fine
        assert_rejected(tmp_path, victim, match=f"chunk {expected_first_failure[name]} failed authentication")
    header_json, frames, _ = split_archive(small.read_bytes())  # here the last chunk is shorter than the others
    for name, changed in rearrangements(frames).items():
        victim.write_bytes(join_archive(header_json, changed, signer=SIGNER))
        assert_rejected(tmp_path, victim, match="failed authentication|malformed archive")


def test_resigned_ciphertext_change_is_rejected(tmp_path, small):
    header_json, frames, _ = split_archive(small.read_bytes())
    victim = tmp_path / "victim.mvbak"
    for index in range(len(frames)):
        for offset in (0, len(frames[index][1]) - 1):
            ct = bytearray(frames[index][1])
            ct[offset] ^= 0x01
            changed = frames[:index] + [(frames[index][0], bytes(ct))] + frames[index + 1 :]
            victim.write_bytes(join_archive(header_json, changed, signer=SIGNER))
            assert_rejected(tmp_path, victim, match=f"chunk {index} failed authentication")


def test_chunks_cannot_be_moved_between_archives(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "f").write_bytes(b"A" * 300)
    create_archive(root, tmp_path / "1.mvbak", key=KEY, signer=SIGNER, created_ms=WHEN, chunk_size=64)
    create_archive(root, tmp_path / "2.mvbak", key=KEY, signer=SIGNER, created_ms=WHEN, chunk_size=64)
    header1, frames1, _ = split_archive((tmp_path / "1.mvbak").read_bytes())
    header2, frames2, _ = split_archive((tmp_path / "2.mvbak").read_bytes())
    assert len(frames1) == len(frames2) and frames1[1] != frames2[1]  # same plaintext, different ciphertext
    victim = tmp_path / "victim.mvbak"
    victim.write_bytes(join_archive(header1, frames1[:1] + [frames2[1]] + frames1[2:], signer=SIGNER))
    assert_rejected(tmp_path, victim, match="chunk 1 failed authentication")
    victim.write_bytes(join_archive(header1, frames2, signer=SIGNER))  # the whole payload of another archive
    assert_rejected(tmp_path, victim, match="chunk 0 failed authentication")


@pytest.mark.parametrize(
    "field,value,match",
    [
        ("label", "another label", "failed authentication"),
        ("created_ms", WHEN + 86_400_000, "failed authentication"),
        ("file_count", 2, "failed authentication"),
        ("total_bytes", 1, "failed authentication"),
        ("manifest_hash", "00" * 32, "failed authentication"),
        ("archive_id", "11" * 32, "wrong backup key"),
        ("key_check", "00" * 16, "wrong backup key"),
        ("chunk_size", 65, "wrong length"),
        ("chunk_size", 128, "wrong length"),
    ],
)
def test_resigned_header_change_is_rejected(tmp_path, small, field, value, match):
    header_json, frames, _ = split_archive(small.read_bytes())
    header = json.loads(header_json)
    assert header[field] != value
    header[field] = value
    small.write_bytes(join_archive(compact(header), frames, signer=SIGNER))
    assert_rejected(tmp_path, small, match=match)


@pytest.mark.parametrize(
    "change",
    [
        lambda h: h.pop("label"),
        lambda h: h.update(extra=1),
        lambda h: h.update(version=1),
        lambda h: h.update(chunk_size=True),
        lambda h: h.update(chunk_size="64"),
        lambda h: h.update(chunk_size=63),
        lambda h: h.update(chunk_size=16 * 1024 * 1024 + 1),
        lambda h: h.update(chunk_size=0),
        lambda h: h.update(created_ms=-1),
        lambda h: h.update(created_ms=253_402_300_800_000),
        lambda h: h.update(created_ms=None),
        lambda h: h.update(file_count=-1),
        lambda h: h.update(file_count=False),
        lambda h: h.update(total_bytes=2**53),
        lambda h: h.update(label=5),
        lambda h: h.update(label="x" * 201),
        lambda h: h.update(label="line\nbreak"),
        lambda h: h.update(label="bell\x07"),
        lambda h: h.update(archive_id="AB" * 32),
        lambda h: h.update(archive_id=h["archive_id"][:-2]),
        lambda h: h.update(archive_id=None),
        lambda h: h.update(signer=h["signer"] + "00"),
        lambda h: h.update(key_check="zz" * 16),
        lambda h: h.update(manifest_hash=[1, 2]),
    ],
)
def test_malformed_headers_are_rejected(tmp_path, small, change):
    header_json, frames, _ = split_archive(small.read_bytes())
    header = json.loads(header_json)
    change(header)
    small.write_bytes(join_archive(compact(header), frames, signer=SIGNER))
    for check in (
        lambda: read_unverified_archive_info(small),
        lambda: read_archive_info(small, trusted_signers=TRUSTED),
        lambda: verify_archive(small, key=KEY, trusted_signers=TRUSTED),
        lambda: extract_archive(small, tmp_path / "out", key=KEY, trusted_signers=TRUSTED),
    ):
        with pytest.raises(BackupError, match="header|label|chunk size|creation time|file count|total size"):
            check()
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "raw_header",
    [
        b"",
        b"{}",
        b"[]",
        b"null",
        b"not json",
        b'{"a":1,"a":1}',
        b"\xff\xfe",
        b"{" + b'"a":' * 5000 + b"1}",
    ],
)
def test_headers_that_are_not_canonical_json(tmp_path, small, raw_header):
    _, frames, _ = split_archive(small.read_bytes())
    small.write_bytes(join_archive(raw_header, frames, signer=SIGNER))
    with pytest.raises(BackupError, match="header"):
        read_unverified_archive_info(small)
    with pytest.raises(BackupError, match="header"):
        verify_archive(small, key=KEY, trusted_signers=TRUSTED)


def test_header_must_be_canonical_and_bounded(tmp_path, small):
    header_json, frames, _ = split_archive(small.read_bytes())
    spaced = json.dumps(json.loads(header_json), sort_keys=True).encode()  # same value, extra spaces
    small.write_bytes(join_archive(spaced, frames, signer=SIGNER))
    with pytest.raises(BackupError, match="not canonical"):
        read_unverified_archive_info(small)
    unsorted = json.dumps(json.loads(header_json), sort_keys=False, separators=(",", ":")).encode()[::-1]
    small.write_bytes(join_archive(unsorted, frames, signer=SIGNER))
    with pytest.raises(BackupError):
        read_unverified_archive_info(small)
    small.write_bytes(MAGIC + b"{" + b" " * 10_000_000)  # never read past the header limit
    with pytest.raises(BackupError, match="truncated or too long"):
        read_unverified_archive_info(small)
    small.write_bytes(MAGIC + header_json)  # no newline, no payload
    with pytest.raises(BackupError, match="truncated or too long"):
        read_unverified_archive_info(small)


def test_things_that_are_not_archives(tmp_path, small):
    data = small.read_bytes()
    victim = tmp_path / "victim"
    for content, match in (
        (b"", "not a MediVote backup"),
        (b"PK\x03\x04 a zip file", "not a MediVote backup"),
        (b"MEDIVOTE-BACKUP 2\n" + data[len(MAGIC) :], "unsupported backup archive version"),
        (b"MEDIVOTE-BACKUP 10" + data[len(MAGIC) :], "unsupported backup archive version"),
        (b"medivote-backup 1\n" + data[len(MAGIC) :], "not a MediVote backup"),
    ):
        victim.write_bytes(content)
        for check in (
            lambda: read_unverified_archive_info(victim),
            lambda: verify_archive(victim, key=KEY, trusted_signers=TRUSTED),
            lambda: extract_archive(victim, tmp_path / "out", key=KEY, trusted_signers=TRUSTED),
        ):
            with pytest.raises(BackupError, match=match):
                check()
    for missing in (tmp_path / "no-such-file", tmp_path):  # absent, and a directory
        with pytest.raises(BackupError):
            read_unverified_archive_info(missing)
        with pytest.raises(BackupError):
            verify_archive(missing, key=KEY, trusted_signers=TRUSTED)
        with pytest.raises(BackupError):
            extract_archive(missing, tmp_path / "out", key=KEY, trusted_signers=TRUSTED)
    os.mkfifo(tmp_path / "pipe")  # opening a pipe must not hang
    with pytest.raises(BackupError, match="not a regular file"):
        read_unverified_archive_info(tmp_path / "pipe")
    assert not (tmp_path / "out").exists()


def test_unauthenticated_info_is_only_a_claim(tmp_path, small):
    data = bytearray(small.read_bytes())
    data[-1] ^= 1
    small.write_bytes(data)
    assert read_unverified_archive_info(small).label == "small"  # reads the header and nothing else
    with pytest.raises(BackupError, match="signature is not valid"):
        read_archive_info(small, trusted_signers=TRUSTED)


def test_malformed_framing_is_rejected_even_when_signed(tmp_path, small):
    header_json, frames, _ = split_archive(small.read_bytes())
    prologue = MAGIC + header_json + b"\n"

    def signed(body):
        return body + SIGNER.sign("backup/archive", header_json + hashlib.sha256(body).digest())

    def frame(flag, ct):
        return bytes([flag]) + len(ct).to_bytes(4, "big") + ct

    cases = {
        "unknown flag": prologue + frame(2, frames[0][1]) + frame(1, frames[-1][1]),
        "short non-last chunk": prologue + frame(0, frames[0][1][:-1]) + frame(1, frames[-1][1]),
        "oversized last chunk": prologue + frame(1, frames[0][1] + b"x"),
        "empty last chunk": prologue + b"".join(frame(f, c) for f, c in frames[:-1]) + frame(1, bytes(16)),
        "no chunks": prologue,
        "length beyond the file": prologue + b"\x01\x00\x00\x00\x50" + b"short",
    }
    for name, body in cases.items():
        small.write_bytes(signed(body))
        assert_rejected(tmp_path, small, match="malformed archive|truncated")
        with pytest.raises(BackupError, match="malformed archive|truncated"):
            read_archive_info(small, trusted_signers=TRUSTED)


# -- hostile content from someone who has both the key and a trusted signature --


def test_the_crafting_helper_makes_valid_archives(tmp_path):
    """Control: a hand-made archive with honest content is accepted, so the refusals below mean something."""
    one, two = b"first file", b"2" * 200
    entries = [dir_entry("d"), file_entry("d/one", one), dir_entry("empty"), file_entry("two", two), file_entry("zero", b"")]
    path = craft(tmp_path / "ok.mvbak", entries, one + two)
    info = verify_archive(path, key=KEY, trusted_signers=TRUSTED)
    assert info.archive_id == ARCHIVE_ID and info.file_count == 3 and info.total_bytes == 210
    extract_archive(path, tmp_path / "ok", key=KEY, trusted_signers=TRUSTED)
    assert read_tree(tmp_path / "ok") == {"d": None, "d/one": one, "empty": None, "two": two, "zero": b""}


DATA = b"evil content"
HOSTILE_PATHS = [
    "../evil",
    "..",
    ".",
    "./evil",
    "a/../../evil",
    "a/./evil",
    "/evil",
    "/",
    "//evil",
    "a//evil",
    "a/",
    "",
    "..\\evil",
    "a\\evil",
    "\\evil",
    "nul\x00byte",
    "C:/evil",
    "c:evil",
    "C:\\evil",
    "x" * 256,
    "a/" * 2100 + "evil",
    "bad\ud800surrogate",
]


def manifest_with(entries):
    try:
        return compact({"entries": entries})
    except UnicodeEncodeError:  # a lone surrogate cannot be written as UTF-8: use the JSON escape instead
        return json.dumps({"entries": entries}, sort_keys=True, separators=(",", ":")).encode("ascii")


@pytest.mark.parametrize("hostile", HOSTILE_PATHS + ["<absolute path under tmp_path>"])
@pytest.mark.parametrize("kind", ["file", "dir"])
def test_path_traversal_in_a_hostile_archive_is_refused(tmp_path, hostile, kind):
    if hostile.startswith("<"):
        hostile = str(tmp_path / "planted-by-absolute-path")
    if kind == "file":
        entries, payload = [dir_entry("a"), file_entry(hostile, DATA)], DATA
    else:
        entries, payload = [dir_entry("a"), dir_entry(hostile)], b""
    entries.sort(key=lambda entry: entry["path"])  # the path itself is the only thing wrong
    path = craft(tmp_path / "hostile.mvbak", entries, payload, manifest=manifest_with(entries))
    assert read_archive_info(path, trusted_signers=TRUSTED).label == "crafted"  # signature and framing are fine
    assert_rejected(tmp_path, path)
    for planted in ("evil", "planted-by-absolute-path"):
        assert not os.path.lexists(tmp_path / planted) and not os.path.lexists(tmp_path.parent / planted)


def sorted_entries(*entries):
    return sorted(entries, key=lambda entry: entry["path"])


HOSTILE_MANIFESTS = {
    "duplicate file": ([file_entry("same", b"1"), file_entry("same", b"1")], b"11", "duplicate path"),
    "duplicate directory": ([dir_entry("same"), dir_entry("same")], b"", "duplicate path"),
    "file and directory with one name": ([dir_entry("same"), file_entry("same", b"1")], b"1", "duplicate path"),
    "differ only by case": (sorted_entries(file_entry("README", b"1"), file_entry("Readme", b"2")), b"12", "differ only by"),
    "directories differ only by case": (
        sorted_entries(dir_entry("Data"), dir_entry("data"), file_entry("Data/x", b"1"), file_entry("data/y", b"2")),
        b"12",
        "differ only by",
    ),
    "nested case collision": (
        sorted_entries(dir_entry("d"), file_entry("d/File", b"1"), file_entry("d/file", b"2")),
        b"12",
        "differ only by",
    ),
    "sharp s folds to ss": (sorted_entries(file_entry("strasse", b"1"), file_entry("straße", b"2")), b"12", "differ only by"),
    "unicode normal forms": (
        sorted_entries(file_entry("caf\u00e9", b"1"), file_entry("cafe\u0301", b"2")),
        b"21",
        "differ only by",
    ),
    "file used as a directory": ([file_entry("a", b"1"), file_entry("a/b", b"2")], b"12", "parent of"),
    "missing parent": ([file_entry("a/b", b"1")], b"1", "parent of"),
    "missing grandparent": ([dir_entry("a/b"), file_entry("a/b/c", b"1")], b"1", "parent of"),
    "not sorted": ([file_entry("b", b"1"), file_entry("a", b"2")], b"12", "not sorted"),
    "child before parent": ([file_entry("a/b", b"1"), dir_entry("a")], b"1", "parent of|not sorted"),
    "symlink entry": ([{"mode": "symlink", "path": "link", "target": "/etc/passwd"}], b"", "malformed manifest entry"),
    "symlink mode with file keys": ([dict(file_entry("link", b"1"), mode="symlink")], b"1", "malformed manifest entry"),
    "device entry": ([{"mode": "char", "path": "null"}], b"", "malformed manifest entry"),
    "numeric mode": ([{"mode": 0o120777, "path": "link"}], b"", "malformed manifest entry"),
    "extra key": ([dict(file_entry("f", b"1"), uid=0)], b"1", "malformed manifest entry"),
    "directory with a size": ([dict(dir_entry("d"), size=0)], b"", "malformed manifest entry"),
    "missing hash": ([{"mode": "file", "path": "f", "size": 1}], b"1", "malformed manifest entry"),
    "entry is a list": ([["file", "f"]], b"", "malformed manifest entry"),
    "entry is a string": (["f"], b"", "malformed manifest entry"),
    "size is a bool": ([dict(file_entry("f", b"1"), size=True)], b"1", "file size"),
    "size is a string": ([dict(file_entry("f", b"1"), size="1")], b"1", "file size"),
    "negative size": ([dict(file_entry("f", b"1"), size=-1)], b"1", "file size"),
    "size far beyond the content": ([dict(file_entry("f", b"1"), size=2**53 - 1)], b"1", "ends before"),
    "hash is upper case": ([dict(file_entry("f", b"1"), sha256=hashlib.sha256(b"1").hexdigest().upper())], b"1", "file hash"),
    "hash is short": ([dict(file_entry("f", b"1"), sha256="abcd")], b"1", "file hash"),
    "hash is a number": ([dict(file_entry("f", b"1"), sha256=7)], b"1", "file hash"),
    "path is a number": ([{"mode": "dir", "path": 7}], b"", "not a string"),
    "path is a list": ([{"mode": "dir", "path": ["a", "b"]}], b"", "not a string"),
    "content does not match hash": ([dict(file_entry("f", b"1"), sha256=hashlib.sha256(b"2").hexdigest())], b"1", "does not match its hash"),
    "empty file with a wrong hash": ([dict(file_entry("f", b""), sha256="00" * 32)], b"", "does not match its hash"),
    "content shorter than declared": ([file_entry("f", b"12345")], b"123", "ends before"),
    "content missing": ([file_entry("f", b"12345")], b"", "ends before"),
    "second file missing": ([file_entry("f", b"1"), file_entry("g", b"2")], b"1", "ends before"),
    "data after the last file": ([file_entry("f", b"1")], b"1extra", "after the last file"),
    "data with no files": ([dir_entry("d")], b"extra", "after the last file"),
}


@pytest.mark.parametrize("name", sorted(HOSTILE_MANIFESTS))
def test_hostile_manifests_are_refused(tmp_path, name):
    entries, payload, match = HOSTILE_MANIFESTS[name]
    path = craft(tmp_path / "hostile.mvbak", entries, payload)
    read_archive_info(path, trusted_signers=TRUSTED)  # correctly signed by a trusted operator
    assert_rejected(tmp_path, path, match=match)


@pytest.mark.parametrize(
    "manifest,match",
    [
        (b"not json at all", "not canonical JSON"),
        (b'{"entries": []}', "not canonical JSON"),
        (b'{"entries":[],"entries":[]}', "not canonical JSON"),
        (b"[]", "malformed manifest"),
        (b"null", "malformed manifest"),
        (b'{"entries":{}}', "malformed manifest"),
        (b'{"entries":null}', "malformed manifest"),
        (b"{}", "malformed manifest"),
        (b'{"entries":[],"extra":1}', "malformed manifest"),
        (b'{"entries":[1.5]}', "not canonical JSON"),
        (b"\xff\xfe\xfd", "not canonical JSON"),
        (b"[" * 5000 + b"]" * 5000, "not canonical JSON"),
    ],
)
def test_manifests_that_are_not_strict_json(tmp_path, manifest, match):
    assert_rejected(tmp_path, craft(tmp_path / "hostile.mvbak", manifest=manifest), match=match)


@pytest.mark.parametrize(
    "changes,match",
    [
        ({"file_count": 2}, "file count"),
        ({"file_count": 0}, "file count"),
        ({"total_bytes": 4}, "total size"),
        ({"total_bytes": 0}, "total size"),
        ({"manifest_hash": "ab" * 32}, "manifest does not match"),
    ],
)
def test_header_summary_must_match_the_manifest(tmp_path, changes, match):
    """What a listing shows without the key is checked against the truth once the key is used."""
    entries = [file_entry("f", b"12345")]
    assert_rejected(tmp_path, craft(tmp_path / "hostile.mvbak", entries, b"12345", header_changes=changes), match=match)


def test_sizes_beyond_the_safe_integer_range(tmp_path):
    entries = [dict(file_entry("f", b"1"), size=2**53)]
    path = craft(tmp_path / "hostile.mvbak", entries, b"1", header_changes={"total_bytes": 1})
    assert_rejected(tmp_path, path, match="not canonical JSON")
    entries = [dict(file_entry("f", b"1"), size=2**53 - 1), dict(file_entry("g", b"1"), size=2**53 - 1)]
    path = craft(tmp_path / "hostile.mvbak", entries, b"1", header_changes={"total_bytes": 2**53 - 1})
    assert_rejected(tmp_path, path, match="total size")


def test_manifest_hash_must_be_the_keyed_one(tmp_path):
    entries = [file_entry("f", b"12345")]
    plain = hashlib.sha256(compact({"entries": entries})).hexdigest()
    path = craft(tmp_path / "hostile.mvbak", entries, b"12345", header_changes={"manifest_hash": plain})
    assert_rejected(tmp_path, path, match="manifest does not match")


@pytest.mark.parametrize(
    "plaintext,match",
    [
        (b"\x00" * 8, "manifest length"),
        ((2**63).to_bytes(8, "big") + b"{}", "manifest length"),
        ((32 * 1024 * 1024 + 1).to_bytes(8, "big") + b"{}", "manifest length"),
        ((500).to_bytes(8, "big") + b'{"entries":[]}', "ends before"),
        (b"\x00\x00\x00", "ends before"),
        (b"\x00" * 7, "ends before"),
    ],
)
def test_hostile_payload_framing(tmp_path, plaintext, match):
    path = craft(tmp_path / "hostile.mvbak", plaintext=plaintext, manifest=b'{"entries":[]}')
    assert_rejected(tmp_path, path, match=match)


def test_too_many_entries_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "MAX_ENTRIES", 3)
    entries = [dir_entry(name) for name in "abcd"]
    assert_rejected(tmp_path, craft(tmp_path / "hostile.mvbak", entries), match="too many entries")
    root = tmp_path / "source"
    for name in "abcd":
        (root / name).mkdir(parents=True)
    with pytest.raises(BackupError, match="too many entries"):
        create_archive(root, tmp_path / "new.mvbak", key=KEY, signer=SIGNER)
    assert not (tmp_path / "new.mvbak").exists()


HOSTILE_VALUES = [
    None, True, False, 0, 1, -1, 2**53 - 1, "", ".", "..", "/", "../x", "a/../b", "a\\b", "a\x00b", "A", "a",
    "a/b", "file", "dir", "symlink", [], {}, ["a"], {"mode": "dir"}, "00" * 32, "zz" * 32, "é", "x" * 300,
    [[[[[]]]]], {"path": {"path": "a"}},
]


def mutate(rng, obj):
    """One random structural change to a manifest or header object."""
    target = obj
    if isinstance(obj.get("entries"), list) and obj["entries"] and rng.random() < 0.85:
        entries = obj["entries"]
        action = rng.randrange(6)
        index = rng.randrange(len(entries))
        if action == 0:
            entries[index] = rng.choice(HOSTILE_VALUES)
            return
        if action == 1:
            entries.insert(index, entries[rng.randrange(len(entries))])
            return
        if action == 2:
            rng.shuffle(entries)
            return
        if action == 3:
            del entries[index]
            return
        if not isinstance(entries[index], dict):
            return
        target = entries[index]
    keys = sorted(target)
    action = rng.randrange(3)
    if action == 0 and keys:
        target[rng.choice(keys)] = rng.choice(HOSTILE_VALUES)
    elif action == 1 and keys:
        del target[rng.choice(keys)]
    else:
        target[rng.choice(["mode", "path", "size", "sha256", "target", "uid", "entries", "x"])] = rng.choice(HOSTILE_VALUES)


def test_fuzzed_manifests_only_ever_fail_cleanly(tmp_path):
    """Hundreds of structurally mangled manifests, all correctly encrypted and signed.

    Each is either refused with BackupError or is a valid archive that restores inside its target:
    no other exception type, and never a file anywhere else.
    """
    rng = random.Random(1789)
    files = {"d/one": b"1" * 70, "d/sub/two": b"22", "three": b"", "z": b"zzz"}
    base = [dir_entry("d"), file_entry("d/one", files["d/one"]), dir_entry("d/sub"),
            file_entry("d/sub/two", files["d/sub/two"]), dir_entry("e"), file_entry("three", b""), file_entry("z", b"zzz")]
    payload = b"".join(files[e["path"]] for e in base if e["mode"] == "file")
    path = tmp_path / "fuzz.mvbak"
    target = tmp_path / "target"
    outcomes = {"refused": 0, "restored": 0}
    for _ in range(400):
        manifest = json.loads(compact({"entries": base}))
        for _ in range(rng.randrange(1, 4)):
            mutate(rng, manifest)
        entries = manifest.get("entries")
        craft(path, entries if isinstance(entries, list) else [], payload, manifest=compact(manifest))
        try:
            verify_archive(path, key=KEY, trusted_signers=TRUSTED)
        except BackupError:
            outcomes["refused"] += 1
            with pytest.raises(BackupError):
                extract_archive(path, target, key=KEY, trusted_signers=TRUSTED)
        else:
            outcomes["restored"] += 1
            extract_archive(path, target, key=KEY, trusted_signers=TRUSTED)
            restored = read_tree(target)
            assert set(restored) <= {e["path"] for e in base} and all(
                data == files[name] for name, data in restored.items() if data is not None
            )
            shutil.rmtree(target)
        assert names_in(tmp_path) == ["fuzz.mvbak"]
    assert outcomes["refused"] > 300 and outcomes["restored"] >= 1, outcomes


def test_fuzzed_headers_only_ever_fail_cleanly(tmp_path, small):
    """Mangled headers, each re-signed by the trusted signer so the signature is not what stops them.

    A changed header never passes full verification, because every chunk is bound to the header
    bytes.  The keyless ``read_archive_info`` can only see the signed header, so it accepts a
    mangled header exactly when that header is still well formed, and then reports what was signed.
    Nothing ever fails with anything but BackupError.
    """
    rng = random.Random(1848)
    header_json, frames, _ = split_archive(small.read_bytes())
    original = json.loads(header_json)
    outcomes = {"unchanged": 0, "refused": 0, "well formed": 0}
    for _ in range(400):
        header = json.loads(header_json)
        for _ in range(rng.randrange(1, 3)):
            mutate(rng, header)
        small.write_bytes(join_archive(compact(header), frames, signer=SIGNER))
        infos = []
        for read in (
            lambda: read_unverified_archive_info(small),
            lambda: read_archive_info(small, trusted_signers=TRUSTED),
        ):
            try:
                infos.append(read())
            except BackupError:
                infos.append(None)
        assert infos[0] == infos[1]
        if header == original:  # two changes that cancelled out
            outcomes["unchanged"] += 1
            assert infos[0] == verify_archive(small, key=KEY, trusted_signers=TRUSTED)
            continue
        with pytest.raises(BackupError):
            verify_archive(small, key=KEY, trusted_signers=TRUSTED)
        if infos[0] is None:
            outcomes["refused"] += 1
            continue
        outcomes["well formed"] += 1
        assert set(header) == set(original)
        assert (infos[0].label, infos[0].created_ms, infos[0].file_count, infos[0].total_bytes) == (
            header["label"], header["created_ms"], header["file_count"], header["total_bytes"]
        )
        assert infos[0].manifest_hash.hex() == header["manifest_hash"]
    assert outcomes["refused"] > 350 and outcomes["well formed"] >= 1, outcomes


def test_path_rules_directly():
    for good in ("a", "a/b", "...", "a..b", ".hidden", "-x", "ab:c", "a/c:", "é/☃", "x" * 255, "new\nline", "a b"):
        assert archive._check_relpath(good) == good
    for bad in HOSTILE_PATHS + [None, 5, b"bytes", ["a"], "a/b/", "/a", "a/../b", "C:", "c:", "z:/x"]:
        with pytest.raises(BackupError):
            archive._check_relpath(bad)
    for bad, reason in (
        ("/a", "absolute"), ("//a", "absolute"), ("a//b", "empty component"), ("a/", "empty component"),
        ("a/../b", r"'\.' or '\.\.'"), (".", r"'\.' or '\.\.'"), ("a\\b", "backslash"), ("a\x00", "NUL"),
        ("c:/x", "drive letter"), ("x" * 256, "component is too long"), ("ab/" * 1400 + "x", "path is too long"),
        ("\ud800", "not valid UTF-8"), ("", "empty or not a string"), (7, "empty or not a string"),
    ):
        with pytest.raises(BackupError, match=reason):
            archive._check_relpath(bad)
    assert archive._fold("Straße/ÉCOLE") == archive._fold("STRASSE/e\u0301cole")
    assert archive._fold("a") != archive._fold("b")


def test_join_never_leaves_the_root(tmp_path):
    """The second line of defence behind the path rules."""
    root = str(tmp_path / "root")
    assert archive._safe_join(root, "a/b") == os.path.join(root, "a", "b")
    for escape in ("..", "../x", "a/../../x", ".", "a/../..", "a/.."):
        with pytest.raises(BackupError, match="escapes"):
            archive._safe_join(root, escape)
    assert archive._safe_join(root, "/etc/passwd") == os.path.join(root, "etc", "passwd")  # confined, not absolute


# -- safety when creating ----------------------------------------------------


def test_symlinks_in_the_source_are_refused(tmp_path, tree):
    out = tmp_path / "backup.mvbak"
    cases = {
        "link-to-file": tree / "top.txt",
        "a/b/link-to-dir": tree / "a",
        "dangling": tmp_path / "nowhere",
        "a/outside": tmp_path,
    }
    for relative, target in cases.items():
        link = tree.joinpath(*relative.split("/"))
        os.symlink(target, link)
        with pytest.raises(BackupError, match="symbolic link") as caught:
            create_archive(tree, out, key=KEY, signer=SIGNER)
        assert repr(relative) in str(caught.value)  # says which one
        assert names_in(tmp_path) == ["source"]  # no archive, no temporary file
        link.unlink()
    create_archive(tree, out, key=KEY, signer=SIGNER)  # fine once they are gone


def test_special_files_in_the_source_are_refused(tmp_path, tree):
    os.mkfifo(tree / "a" / "pipe")
    with pytest.raises(BackupError, match="named pipe") as caught:
        create_archive(tree, tmp_path / "backup.mvbak", key=KEY, signer=SIGNER)
    assert repr("a/pipe") in str(caught.value)
    assert names_in(tmp_path) == ["source"]


def test_a_symlinked_source_root_is_followed_but_nothing_inside(tmp_path, tree):
    os.symlink(tree, tmp_path / "link-to-source")
    info = create_archive(tmp_path / "link-to-source", tmp_path / "backup.mvbak", key=KEY, signer=SIGNER)
    assert info.file_count == len([d for d in read_tree(tree).values() if d is not None])


def test_names_that_could_not_be_restored_are_refused_at_backup_time(tmp_path):
    out = tmp_path / "backup.mvbak"
    cases = {"back\\slash": "backslash", "c:drive": "drive letter"}
    probe = tmp_path / "probe"
    probe.mkdir()
    (probe / "x").write_bytes(b"")
    if not (probe / "X").exists():  # only on a case-sensitive file system
        cases["README"] = "differ only by"
    for name, match in cases.items():
        root = tmp_path / "source"
        root.mkdir()
        (root / "readme").write_bytes(b"1")
        (root / name).write_bytes(b"2")
        with pytest.raises(BackupError, match=match):
            create_archive(root, out, key=KEY, signer=SIGNER)
        assert not out.exists()
        shutil.rmtree(root)
    root = tmp_path / "source"
    root.mkdir()
    with open(os.path.join(os.fsencode(root), b"latin1-\xe9"), "wb"):
        pass
    with pytest.raises(BackupError, match="not valid UTF-8"):
        create_archive(root, out, key=KEY, signer=SIGNER)
    assert not out.exists()


@pytest.mark.parametrize("mutation", ["same size", "grew", "shrank", "vanished"])
def test_a_file_that_changes_during_the_backup_is_detected(tmp_path, tree, monkeypatch, mutation):
    original = archive._encode_manifest

    def change_after_the_scan(entries):
        target = tree / "big.bin"
        if mutation == "same size":
            data = bytearray(target.read_bytes())
            data[100] ^= 1
            target.write_bytes(data)
        elif mutation == "grew":
            with open(target, "ab") as handle:
                handle.write(b"more")
        elif mutation == "shrank":
            os.truncate(target, 100)
        else:
            target.unlink()
        return original(entries)

    monkeypatch.setattr(archive, "_encode_manifest", change_after_the_scan)
    with pytest.raises(BackupError, match="changed while|could not create"):
        create_archive(tree, tmp_path / "backup.mvbak", key=KEY, signer=SIGNER, chunk_size=1024)
    assert names_in(tmp_path) == ["source"]


def test_a_file_swapped_for_a_link_during_the_backup_is_not_followed(tmp_path, tree, monkeypatch):
    original = archive._encode_manifest
    secret = tmp_path / "outside-secret"
    secret.write_bytes(b"hello")  # same size and content as top.txt: only the link itself gives it away

    def swap(entries):
        (tree / "top.txt").unlink()
        os.symlink(secret, tree / "top.txt")
        return original(entries)

    monkeypatch.setattr(archive, "_encode_manifest", swap)
    with pytest.raises(BackupError):
        create_archive(tree, tmp_path / "backup.mvbak", key=KEY, signer=SIGNER)
    assert names_in(tmp_path) == ["outside-secret", "source"]


def test_create_refuses_bad_arguments_and_places(tmp_path, tree):
    out = tmp_path / "backup.mvbak"
    bad_calls = [
        dict(label="x" * 201),
        dict(label="new\nline"),
        dict(label=5),
        dict(created_ms=-1),
        dict(created_ms=True),
        dict(created_ms=1.5),
        dict(created_ms=253_402_300_800_000),
        dict(chunk_size=63),
        dict(chunk_size=16 * 1024 * 1024 + 1),
        dict(chunk_size=True),
        dict(chunk_size=1024.0),
        dict(signer=SIGNER.public_key),
        dict(signer=None),
    ]
    for arguments in bad_calls:
        call = dict(key=KEY, signer=SIGNER)
        call.update(arguments)
        with pytest.raises(BackupError):
            create_archive(tree, out, **call)
        assert not out.exists()
    with pytest.raises(BackupError, match="not a directory"):
        create_archive(tree / "top.txt", out, key=KEY, signer=SIGNER)
    with pytest.raises(BackupError, match="not a directory"):
        create_archive(tmp_path / "missing", out, key=KEY, signer=SIGNER)
    with pytest.raises(BackupError, match="does not exist"):
        create_archive(tree, tmp_path / "missing" / "backup.mvbak", key=KEY, signer=SIGNER)
    for inside in (tree / "backup.mvbak", tree / "a" / "b" / "backup.mvbak"):
        with pytest.raises(BackupError, match="inside the directory being backed up"):
            create_archive(tree, inside, key=KEY, signer=SIGNER)
        assert not inside.exists()
    os.symlink(tree / "a", tmp_path / "way-in")  # ... also through a link
    with pytest.raises(BackupError, match="inside the directory being backed up"):
        create_archive(tree, tmp_path / "way-in" / "backup.mvbak", key=KEY, signer=SIGNER)
    assert sorted(os.listdir(tree / "a")) == ["b", "sibling"]


def test_create_never_overwrites(tmp_path, tree):
    out = tmp_path / "backup.mvbak"
    out.write_bytes(b"precious")
    with pytest.raises(BackupError, match="refusing to overwrite"):
        create_archive(tree, out, key=KEY, signer=SIGNER)
    assert out.read_bytes() == b"precious"
    os.symlink(tmp_path / "elsewhere", tmp_path / "link.mvbak")  # a dangling link is still "something there"
    with pytest.raises(BackupError, match="refusing to overwrite"):
        create_archive(tree, tmp_path / "link.mvbak", key=KEY, signer=SIGNER)
    assert not (tmp_path / "elsewhere").exists()


def test_a_failed_create_leaves_no_partial_archive(tmp_path, tree, monkeypatch):
    def explode(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(archive.os, "fsync", explode)
    with pytest.raises(BackupError, match="No space left"):
        create_archive(tree, tmp_path / "backup.mvbak", key=KEY, signer=SIGNER)
    assert names_in(tmp_path) == ["source"]


# -- safety when extracting --------------------------------------------------


def test_destination_must_be_empty_or_absent(tmp_path, small):
    target = tmp_path / "target"
    target.mkdir()
    assert extract_archive(small, target, key=KEY, trusted_signers=TRUSTED).label == "small"  # empty: fine
    assert set(read_tree(target)) == {"d", "d/one", "two", "zero"}

    with pytest.raises(BackupError, match="not empty"):  # now it is not empty
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    occupied = tmp_path / "occupied"
    occupied.mkdir()
    (occupied / "precious").write_bytes(b"keep me")
    with pytest.raises(BackupError, match="not empty"):
        extract_archive(small, occupied, key=KEY, trusted_signers=TRUSTED)
    assert read_tree(occupied) == {"precious": b"keep me"}
    (occupied / "precious").unlink()
    (occupied / ".hidden-dir").mkdir()
    with pytest.raises(BackupError, match="not empty"):
        extract_archive(small, occupied, key=KEY, trusted_signers=TRUSTED)

    a_file = tmp_path / "a-file"
    a_file.write_bytes(b"keep me")
    with pytest.raises(BackupError, match="not a directory"):
        extract_archive(small, a_file, key=KEY, trusted_signers=TRUSTED)
    assert a_file.read_bytes() == b"keep me"

    empty = tmp_path / "empty"
    empty.mkdir()
    for link_target in (empty, tmp_path / "dangling-target"):
        link = tmp_path / "link"
        os.symlink(link_target, link)
        with pytest.raises(BackupError, match="symbolic link"):
            extract_archive(small, link, key=KEY, trusted_signers=TRUSTED)
        link.unlink()
    assert read_tree(empty) == {} and not (tmp_path / "dangling-target").exists()

    with pytest.raises(BackupError, match="parent directory"):
        extract_archive(small, tmp_path / "no" / "such" / "parent", key=KEY, trusted_signers=TRUSTED)
    assert not (tmp_path / "no").exists()


def test_nothing_is_written_before_the_whole_archive_is_verified(tmp_path, monkeypatch):
    """A bad hash in the very last file: no temporary directory is ever created."""
    created = []
    real_mkdtemp = archive.tempfile.mkdtemp
    monkeypatch.setattr(archive.tempfile, "mkdtemp", lambda *a, **k: created.append(1) or real_mkdtemp(*a, **k))
    good = [file_entry("a", b"1" * 500), file_entry("z", b"last")]
    bad = [good[0], dict(good[1], sha256="00" * 32)]
    path = craft(tmp_path / "hostile.mvbak", bad, b"1" * 500 + b"last")
    with pytest.raises(BackupError, match="does not match its hash"):
        extract_archive(path, tmp_path / "out", key=KEY, trusted_signers=TRUSTED)
    assert created == []
    path = craft(tmp_path / "fine.mvbak", good, b"1" * 500 + b"last")
    extract_archive(path, tmp_path / "out", key=KEY, trusted_signers=TRUSTED)
    assert created == [1]


def test_a_failure_while_writing_leaves_nothing(tmp_path, small, monkeypatch):
    target = tmp_path / "target"
    before = names_in(tmp_path)
    calls = []
    real_end = archive._TreeWriter.end_file

    def fail_on_second(self, entry):
        calls.append(entry.path)
        if len(calls) == 2:
            raise OSError(5, "Input/output error")
        real_end(self, entry)

    monkeypatch.setattr(archive._TreeWriter, "end_file", fail_on_second)
    with pytest.raises(BackupError, match="Input/output error"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert len(calls) == 2 and not target.exists() and names_in(tmp_path) == before

    monkeypatch.setattr(archive._TreeWriter, "end_file", real_end)
    monkeypatch.setattr(
        archive.os, "rename", lambda *a, **k: (_ for _ in ()).throw(OSError(39, "Directory not empty"))
    )
    with pytest.raises(BackupError, match="Directory not empty"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert not target.exists() and names_in(tmp_path) == before

    monkeypatch.undo()
    monkeypatch.setattr(archive, "_check_written_tree", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):  # even an interrupt cleans up
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert not target.exists() and names_in(tmp_path) == before


def test_what_was_written_is_read_back_and_compared(tmp_path, small, monkeypatch):
    """A disk that stores something other than what it was given does not produce a restored tree."""
    target = tmp_path / "target"
    before = names_in(tmp_path)
    real_write = archive._TreeWriter.write

    def corrupting_write(self, data):
        real_write(self, bytes(data).replace(b"2", b"3", 1))

    monkeypatch.setattr(archive._TreeWriter, "write", corrupting_write)
    with pytest.raises(BackupError, match="restored file does not match"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert not target.exists() and names_in(tmp_path) == before

    def lossy_write(self, data):  # drops the tail: sizes differ
        real_write(self, bytes(data)[:-1])

    monkeypatch.setattr(archive._TreeWriter, "write", lossy_write)
    with pytest.raises(BackupError, match="restored file does not match"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert not target.exists() and names_in(tmp_path) == before

    monkeypatch.setattr(archive._TreeWriter, "write", real_write)
    real_begin = archive._TreeWriter.begin

    def begin_and_plant(self, entries):
        real_begin(self, entries)
        with open(os.path.join(self._root, "stowaway"), "wb") as handle:
            handle.write(b"not in the manifest")

    monkeypatch.setattr(archive._TreeWriter, "begin", begin_and_plant)
    with pytest.raises(BackupError, match="does not match the manifest"):
        extract_archive(small, target, key=KEY, trusted_signers=TRUSTED)
    assert not target.exists() and names_in(tmp_path) == before


def test_restored_files_are_synced_before_the_rename(tmp_path, small, monkeypatch):
    events = []
    real_fsync, real_rename = os.fsync, os.rename
    monkeypatch.setattr(archive.os, "fsync", lambda fd: events.append("fsync") or real_fsync(fd))
    monkeypatch.setattr(archive.os, "rename", lambda *a, **k: events.append("rename") or real_rename(*a, **k))
    extract_archive(small, tmp_path / "target", key=KEY, trusted_signers=TRUSTED)
    assert events.count("rename") == 1
    renamed_at = events.index("rename")
    assert events[:renamed_at].count("fsync") >= 3 + 2  # three files, then the directories
    assert "fsync" in events[renamed_at:]  # and the parent directory afterwards


def test_an_archive_that_changes_between_passes_is_rejected(tmp_path, small, monkeypatch):
    data = small.read_bytes()
    real_authenticate = archive._authenticate

    def alter_after(position):
        def authenticate(handle, key, trusted):
            scan = real_authenticate(handle, key, trusted)
            changed = bytearray(data)
            changed[position] ^= 1
            small.write_bytes(changed)  # same file, rewritten in place after it was authenticated
            return scan

        return authenticate

    expected = {
        3: "changed while it was being read",  # in the magic line
        len(MAGIC) + 30: "changed while it was being read",  # in the header
        len(data) // 2: "failed authentication",  # in a chunk
        len(data) - 1: "changed while it was being read",  # only the signature bytes differ
    }
    for position, match in expected.items():
        small.write_bytes(data)
        monkeypatch.setattr(archive, "_authenticate", alter_after(position))
        with pytest.raises(BackupError, match=match):
            verify_archive(small, key=KEY, trusted_signers=TRUSTED)

    # between the verifying pass and the writing pass of a restore
    monkeypatch.setattr(archive, "_authenticate", real_authenticate)
    small.write_bytes(data)
    real_mkdtemp = archive.tempfile.mkdtemp
    before = names_in(tmp_path)

    def mkdtemp_and_alter(*args, **kwargs):
        changed = bytearray(data)
        changed[-1] ^= 1
        small.write_bytes(changed)
        return real_mkdtemp(*args, **kwargs)

    monkeypatch.setattr(archive.tempfile, "mkdtemp", mkdtemp_and_alter)
    with pytest.raises(BackupError, match="changed while it was being read"):
        extract_archive(small, tmp_path / "target", key=KEY, trusted_signers=TRUSTED)
    assert not (tmp_path / "target").exists() and names_in(tmp_path) == before


def test_restore_accepts_path_objects_and_strings(tmp_path, small, monkeypatch):
    extract_archive(str(small), str(tmp_path / "as-str"), key=bytearray(KEY), trusted_signers=tuple(TRUSTED))
    extract_archive(small, tmp_path / "as-path", key=KEY, trusted_signers=[bytearray(SIGNER.public_key)])
    assert read_tree(tmp_path / "as-str") == read_tree(tmp_path / "as-path")
    monkeypatch.chdir(tmp_path)  # a relative destination resolves against the current directory
    extract_archive("small.mvbak", "relative-target", key=KEY, trusted_signers=TRUSTED)
    assert set(read_tree(tmp_path / "relative-target")) == {"d", "d/one", "two", "zero"}
