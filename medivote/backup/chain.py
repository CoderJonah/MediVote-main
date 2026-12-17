"""Backups of a node: a consistent copy of its data directory, and a restore that re-verifies the chain.

``medivote.backup.manager`` moves directory trees around without knowing
what is in them.  This module is where backups meet the chain (it is the one
backup module that imports ``medivote.chain``):

* :func:`backup_node` copies a node's data directory to a private staging
  directory, proves that the copy opens as a valid chain, and only then
  archives it.  A backup that would not restore is never reported as good.
* :func:`restore_node` restores the newest backup whose chain verifies
  completely against the genesis document, and can refuse one that ends
  below a height the caller knows the chain has reached.
* :func:`generate_backup_key`, :func:`split_backup_key` and
  :func:`recover_backup_key` make the backup key and hand it to custodians.

Layout
------
The block store is the directory ``blocks`` inside the data directory
(:data:`BLOCK_STORE_DIR`); every function takes ``store_dir`` to say
otherwise, and ``store_dir=""`` means the data directory is the store
itself.  A file ``genesis.json`` (:data:`GENESIS_FILE`) in the data
directory, if there is one, must be the genesis document the store belongs
to.  Everything else in the data directory is copied as it is.

Backing up a running node
-------------------------
The block store only ever appends: records to the last segment file, and a
new segment once the last one is full.  :func:`backup_node` relies on that
and on nothing else:

1. Each directory is listed in full before any of its files is read, so the
   copy holds the segments that existed at that moment.  If a later segment
   exists, every earlier one was already complete.  Segments created after
   the listing are not copied.
2. Each file is copied up to the size it had when it was opened.  The last
   segment may therefore end in the middle of a record that was being
   written; nothing else can be incomplete.
3. The staged copy is opened with full verification
   (:func:`check_restored_chain`).  An incomplete final record is what the
   store's own crash recovery expects and removes; anything else (damage, a
   hash that does not link, a commit that does not finalise its block) makes
   the backup fail.
4. **Nothing is truncated or repaired, anywhere.**  The data directory is
   only read.  The archive holds the bytes exactly as they were copied: the
   verification in step 3 is undone on the staged copy before it is
   archived, so an incomplete final record is in the archive too, and is
   dropped by the store's recovery when the backup is restored.
   ``ChainCheck.recovered_bytes`` says how many bytes that was, at backup
   time and again at restore time.  (Why not archive the tidied copy?  The
   store cannot tell an append that never completed from a committed record
   that later lost a sector, and a backup should not be the place where
   that evidence disappears.)

The result restores to a valid chain that is the same as, or a few blocks
shorter than, what the node had when the backup finished.  If the node is
*restarted* during the copy, the copy of the last segment can mix bytes
from before and after the restart's own recovery.  Such a record fails its
checksum: step 3 either drops it as an incomplete final record or, more
likely, fails the backup.  Run it again.  It can never yield a wrong chain,
because every record that is kept is verified in full.

Files outside the block store get no such care: a file that is rewritten in
place while it is copied may be copied half old, half new.  Files replaced
atomically (rename) are copied whole.  Symbolic links, sockets, pipes and
devices in the data directory make the backup fail unless excluded.

The staging directory holds a **plaintext** copy of the data directory
until the archive is written.  It is created with mode 0700 in the
manager's working directory (or ``staging_dir``), needs as much room as the
data directory, and is removed afterwards, but removing a file does not
wipe a disk: keep it on storage you would trust with the data directory.

Private keys
------------
Whoever holds the backup key can read every backup.  Private keys must not
become readable that way, so each file outside the block store is looked at
before it is copied:

* A file that is an encrypted keystore file (``medivote.crypto.keystore``:
  canonical JSON with exactly its fields; recognised by parsing, whatever
  the file is called) is **included**.  It stays protected by its own
  password.
* A file that *looks like a raw key* makes the whole backup **fail**, with
  an error naming the file (never its content).  That is: a PEM or OpenSSH
  private key block; a file of exactly 32 or 64 bytes; text that is nothing
  but the hex or base64 of 32 or 64 bytes; text that is nothing but 12, 15,
  18, 21 or 24 lower-case words (a recovery phrase); JSON in which a field
  named like a secret (``private``, ``secret``, ``seed``, ``mnemonic``,
  ``priv_key``, ``signing_key``, ``sk``) holds something key-sized (hex of
  16 bytes or more, base64 of 32 or 64 bytes, such a phrase, a large
  integer, a list of 16 or more byte values); and any file whose *name*
  says private key
  (``*.key``, ``*.pem``, ``*.sk``, ``*.seed``, ``*.p12``, ``*.pfx``,
  ``*.jks``, ``*secret*``, ``*private*``, ``*privkey*``, ``*priv_key*``,
  ``*mnemonic*``, ``id_rsa`` and friends) but which is not a keystore file.
* A file or directory matching one of the caller's ``exclude`` patterns is
  **left out** without being opened.  Patterns are shell-style
  (``fnmatch``, case-sensitive) and are tried against the path relative to
  the data directory (``keys/validator.key``) and against the last name
  alone (``*.key``); ``*`` also matches ``/``.

These are rules of thumb and err on both sides.  A raw key under a harmless
name in a shape not listed above is not recognised, and of a file larger
than 64 KiB only the first 64 KiB are searched, and only for a PEM block.
Text is read as UTF-8, or as what its byte order mark says (UTF-8 or UTF-16);
a key in any other encoding is not recognised.
A 32-byte file or a lone hex string that is really a public key or a hash
is refused; exclude it, or keep it in a file with other content.  The
store's own files (``store.json``, ``LOCK``, ``blocks-NNNNNN.seg``) are not
examined.

Restoring a validator
---------------------
A restored node is behind: it lost whatever happened after the backup,
including its own record of what it signed (the consensus sign guard file,
if it is in the data directory at all, is restored as old as the backup).
A validator that starts signing again from a restored directory can sign a
second, different message for a height it already signed before the loss,
which is exactly what the sign guard exists to prevent.  Nothing here can
know what was signed after the backup was taken, so a restore does not leave
that to chance:

:func:`restore_node` writes a **restore marker** (``restore-marker.json``,
see ``medivote.chain.consensus.signguard``) into the root of the restored
directory, in the same step that puts the directory in place.  Every sign
guard whose file lies in or below that directory then refuses to sign:

* everything, until the operator has said through which height the validator
  may have signed before it was lost: pass ``signed_through`` to
  :func:`restore_node`, or call :func:`allow_signing_after_restore`
  afterwards and restart the node;
* after that, everything at that height or below.  The node follows the
  chain without signing until the chain has passed it, and signs again from
  the next height on.

What the operator must do: find the height ``T`` the *network* has reached
(ask the other validators or an explorer, at any time after this validator
stopped; never take the height of the restored copy), and give
``signed_through = T + 1``.  A validator signs at a height only after the
block before it is final, so it cannot have signed above ``T + 1``.  A value
at or below the height of the restored chain is raised to that height plus
one, the least that can be right.  Do not delete the marker: it is harmless
once the chain has passed it.  If the validator's guard directory is *not*
inside the data directory and was lost too, write the marker into it as well
(``signguard.write_restore_marker``) before the validator is started; a
guard file that survived outside the restored directory is current and
needs nothing.  The marker cannot protect a validator that runs without a
guard file (``guard_dir=None``), or one whose key is used on a second
machine.  ``min_height`` protects the *chain* from rollback, not the signer.

Only :func:`restore_node` writes the marker.  A data directory that was put
back by any other means (``BackupManager.restore`` or ``restore_archive``
used directly, a copy made by hand, a file-system or virtual-machine
snapshot that was rolled back) is as old as that copy and has no marker:
before a validator is started from it, write one by hand with
``signguard.write_restore_marker(data_dir, RestoreMarker(restored_height=H))``
where ``H`` is the height of the copied chain, and then proceed as above.

What a restore verifies, and what it cannot
-------------------------------------------
:func:`check_restored_chain` re-checks, against the genesis document the
caller trusts: every record checksum; every block (link to its predecessor,
times, limits, transaction root and signatures, the commit it carries for
the previous block); and that every block's own commit is signed by more
than two thirds of the genesis validators' voting power.  It then walks the
chain once more through the store's read path and checks the links and
commits itself.  It does not re-execute transactions, so ``state_root`` is
not checked here: the node does that when it starts from the restored
directory (``medivote/chain/driver.py`` replays the stored blocks through the
application and compares the roots).  And no check can tell
a chain that ends early from one that is complete: that is what
``min_height`` is for.  A backup whose blocks are final is a true prefix of
the chain; with ``min_height`` the caller also bounds how short it may be.
"""

from __future__ import annotations

import base64
import binascii
import collections
import fnmatch
import json
import os
import re
import secrets
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence, Union

from ..chain.block import commit_finalises
from ..chain.consensus.signguard import (
    RESTORE_MARKER_FILE,
    RestoreMarker,
    read_restore_marker,
    write_restore_marker,
)
from ..chain.genesis import Genesis
from ..chain.store import BlockStore
from ..codec import MAX_SAFE_INT, canonical_loads, from_hex
from ..crypto import keystore
from ..errors import BackupError, EncodingError, MediVoteError, StorageError
from .archive import (
    _DIR_OPEN,
    _DIR_OPEN_NOFOLLOW,
    _IO_BLOCK,
    _O_CLOEXEC,
    _O_NOFOLLOW,
    KEY_BYTES,
    _Beneath,
    _check_relpath,
    _is_inside,
    _open_regular_at,
    _special_kind,
)
from .manager import BackupManager, BackupReport, RestoreReport
from .secretshare import recover_secret, share_from_text, share_set_id, share_to_text, split_secret

PathArg = Union[str, "os.PathLike[str]"]

BLOCK_STORE_DIR = "blocks"
GENESIS_FILE = "genesis.json"
MIN_CUSTODIAN_THRESHOLD = 2

_STORE_META = "store.json"
_STORE_LOCK = "LOCK"
_SEGMENT = re.compile(r"blocks-[0-9]{6}\.seg")
_STAGING_PREFIX = "medivote-node-backup-"
_TREE = "tree"
_SAVED_SEGMENT = "last-segment"

_RAW_KEY_SIZES = (32, 64)
_PEM_PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_HEX = re.compile(r"[0-9a-fA-F]+")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_WORD = re.compile(r"[a-z]+")
_PHRASE_WORDS = (12, 15, 18, 21, 24)
_SECRET_NAME_PARTS = ("private", "secret", "seed", "mnemonic", "privkey", "priv_key", "signing_key", "signingkey")
_SECRET_NAMES = frozenset({"sk"})
_KEY_FILE_NAMES = (
    "*.key",
    "*.pem",
    "*.sk",
    "*.seed",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*secret*",
    "*private*",
    "*privkey*",
    "*priv_key*",
    "*mnemonic*",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
)
_KEYSTORE_FIELDS = frozenset(
    {"cipher", "ct", "kdf", "kind", "n", "nonce", "p", "public", "r", "salt", "version"}
)
_MAX_JSON_DEPTH = 32
_MIN_SECRET_BYTES = 16


@dataclass(frozen=True)
class ChainCheck:
    """A block store that verified completely.

    ``recovered_bytes`` is the size of an incomplete final record that the
    store's crash recovery found (and, when restoring, removed); 0 for a
    copy of a store at rest.
    """

    height: int
    tip_hash: bytes
    recovered_bytes: int = 0


@dataclass(frozen=True)
class NodeBackupReport(BackupReport):
    """A :class:`BackupReport` plus what was found in the data directory.

    ``chain`` is the chain in the backup.  ``key_files`` are the encrypted
    keystore files that were included and ``excluded`` what the caller's
    patterns left out, both as paths relative to the data directory.
    """

    chain: ChainCheck
    key_files: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()


@dataclass(frozen=True)
class NodeRestoreReport(RestoreReport):
    """A :class:`RestoreReport` plus the chain that was verified in the restored directory.

    ``restore_marker`` is the marker that was written into the directory
    (see "Restoring a validator" in the module documentation): while its
    ``signed_through`` is ``None`` no sign guard in the directory signs.
    """

    chain: ChainCheck
    restore_marker: RestoreMarker | None = None


# -- the backup key and its custodians ---------------------------------------


def generate_backup_key() -> bytes:
    """A new backup key: 32 bytes from the operating system's random generator."""
    return secrets.token_bytes(KEY_BYTES)


def split_backup_key(key: bytes, threshold: int, n: int) -> list[str]:
    """Split the backup key into ``n`` text shares, any ``threshold`` of which rebuild it.

    One share for each key custodian, in the form
    ``mvshare1-xxxx-xxxx-...`` that can be written down or printed.  Fewer
    than ``threshold`` shares say nothing about the key.  ``threshold`` must
    be at least 2: with a threshold of 1 every "share" would be the key.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise BackupError("the backup key must be exactly 32 bytes")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < MIN_CUSTODIAN_THRESHOLD:
        raise BackupError(
            "the threshold must be at least 2: with a threshold of 1 every custodian would hold the whole key"
        )
    return [share_to_text(share) for share in split_secret(bytes(key), threshold, n)]


def recover_backup_key(shares: Sequence[str]) -> bytes:
    """Rebuild the backup key from the text shares of at least ``threshold`` custodians.

    Raises :class:`BackupError` if a share is mistyped (the error gives its
    position in ``shares``, counted from 1, and never its content), if the
    shares are too few, come from different splits or disagree, or if what
    they rebuild is not a 32-byte key.  More shares than needed are welcome:
    they are checked against each other.
    """
    if isinstance(shares, (str, bytes, bytearray)) or not isinstance(shares, Sequence):
        raise BackupError("shares must be a sequence of share texts")
    decoded = []
    for position, text in enumerate(shares, start=1):
        try:
            decoded.append(share_from_text(text))
        except BackupError as exc:
            raise BackupError(f"share {position} of {len(shares)}: {exc}") from None
    total = len(decoded)
    sets = [share_set_id(share) for share in decoded]
    if len(set(sets)) > 1:
        # Shares of two splits (the key was split again and somebody brought an old share, or a
        # share of another key).  The split most shares agree on is taken as the one meant.
        counts = collections.Counter(sets).most_common()
        if counts[0][1] > counts[1][1]:
            odd = [str(position) for position, set_id in enumerate(sets, start=1) if set_id != counts[0][0]]
            raise BackupError(
                f"share {' and share '.join(odd)} of {total} "
                f"{'is' if len(odd) == 1 else 'are'} from a different split than the other shares "
                "(an older split of the key, or a split of another key): "
                + ("leave it out or bring the right one" if len(odd) == 1 else "leave them out or bring the right ones")
            )
        raise BackupError(
            f"the {total} shares come from {len(counts)} different splits and no split has the most shares: "
            "they cannot be combined, and nothing says which of them is the wrong one"
        )
    try:
        key = recover_secret(decoded)
    except BackupError as exc:
        wrong = _the_one_wrong_share(decoded)
        if wrong is None:
            raise
        raise BackupError(
            f"share {wrong} of {total} is wrong (the other shares agree with each other and rebuild a key "
            f"without it): leave it out, or bring the right share.  ({exc})"
        ) from None
    if len(key) != KEY_BYTES:
        raise BackupError("these shares rebuild a secret that is not a 32-byte backup key")
    return key


def _the_one_wrong_share(decoded: Sequence[bytes]) -> int | None:
    """The position (from 1) of the one share without which the others rebuild a key; ``None`` if
    there is no such share or more than one (then nothing says which share is the wrong one)."""
    found: list[int] = []
    for skip in range(len(decoded)):
        rest = [share for position, share in enumerate(decoded) if position != skip]
        try:
            ok = bool(rest) and len(recover_secret(rest)) == KEY_BYTES
        except BackupError:
            ok = False
        if ok:
            found.append(skip + 1)
            if len(found) > 1:
                return None
    return found[0] if found else None


# -- verifying a block store -------------------------------------------------


def _check_store_dir(store_dir: Any) -> str:
    if not isinstance(store_dir, str):
        raise BackupError("store_dir must be a string")
    if store_dir in ("", "."):
        return ""
    try:
        return _check_relpath(store_dir)
    except BackupError as exc:
        raise BackupError(f"store_dir must be a relative path inside the data directory: {exc}") from exc


def _store_path(directory: str, store_rel: str) -> str:
    return os.path.join(directory, *store_rel.split("/")) if store_rel else directory


def _is_regular(path: str) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def check_restored_chain(directory: PathArg, genesis: Genesis, *, store_dir: str = BLOCK_STORE_DIR) -> ChainCheck:
    """Verify the block store in a restored (or staged) data directory, completely.

    Opens ``<directory>/<store_dir>`` with ``BlockStore(..., verify="full")``,
    which re-checks every record, block and commit against ``genesis``, then
    walks every block and commit through the store and checks the chain of
    hashes and the commits again.  Returns the height and the tip hash.
    Raises :class:`BackupError` if anything at all is wrong, including a
    directory that holds no block store (opening one would quietly create an
    empty store, and "height 0" is not what a restore should report), a
    store of another chain, and a ``genesis.json`` in ``directory`` that is
    not ``genesis``.

    Opening the store removes an incomplete final record, as it does when a
    node starts; ``recovered_bytes`` in the result says how much.  This is
    the ``post_restore_check`` of :func:`restore_node`.
    """
    if not isinstance(genesis, Genesis):
        raise BackupError("genesis must be a Genesis")
    store_rel = _check_store_dir(store_dir)
    root = os.fspath(directory)
    path = _store_path(root, store_rel)
    shown = store_rel or "."
    try:
        if os.path.islink(path) or not os.path.isdir(path):
            raise BackupError(f"there is no block store directory {shown!r} in {root!r}")
        if not _is_regular(os.path.join(path, _STORE_META)):
            raise BackupError(
                f"{shown!r} in {root!r} is not a block store: it has no {_STORE_META} "
                "(is this the right directory, and the right store_dir?)"
            )
        own_genesis = os.path.join(root, GENESIS_FILE)
        if os.path.lexists(own_genesis):
            if not _is_regular(own_genesis):
                raise BackupError(f"{GENESIS_FILE} in {root!r} is not a regular file")
            if Genesis.load(own_genesis).hash() != genesis.hash():
                raise BackupError(
                    f"{GENESIS_FILE} in {root!r} is a different genesis document from the one expected"
                )
        with BlockStore(path, genesis, verify="full") as store:
            height, tip_hash, recovered = store.height, store.tip_hash, store.recovered_bytes
            _walk(store, genesis, height, tip_hash)
    except BackupError:
        raise
    except (MediVoteError, OSError) as exc:
        raise BackupError(f"the block store {shown!r} in {root!r} does not verify: {exc}") from exc
    return ChainCheck(height, tip_hash, recovered)


def _walk(store: BlockStore, genesis: Genesis, height: int, tip_hash: bytes) -> None:
    """Follow the chain from the genesis document to the tip through the store's read path.

    Deliberately independent of how the store verified itself on opening:
    it trusts only the genesis document and what ``iter_blocks`` hands out.
    """
    expected_prev = genesis.hash()
    count = 0
    for block, commit in store.iter_blocks():
        count += 1
        if block.header.height != count:
            raise BackupError(f"block {count} of the store says it has height {block.header.height}")
        if block.header.prev_hash != expected_prev:
            raise BackupError(f"block {count} does not link to the block before it")
        block_hash = block.hash()
        if not commit_finalises(commit, genesis, count, block_hash):
            raise BackupError(f"the commit stored with block {count} does not finalise it")
        expected_prev = block_hash
    if count != height:
        raise BackupError(f"the store reports height {height} but hands out {count} blocks")
    if expected_prev != tip_hash:
        raise BackupError("the store's tip is not the last block it hands out")


# -- recognising key files ---------------------------------------------------


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_keystore_file(data: bytes) -> bool:
    """True iff ``data`` is a well-formed ``medivote.crypto.keystore`` file (version 1).

    The same structural rules as ``keystore.load_keyfile``, applied to bytes
    in memory so that a file can be classified before it is written anywhere.
    """
    if len(data) > keystore.MAX_KEYFILE_BYTES:
        return False
    try:
        obj = canonical_loads(data, max_bytes=keystore.MAX_KEYFILE_BYTES)
    except EncodingError:
        return False
    if not isinstance(obj, dict) or set(obj) != _KEYSTORE_FIELDS:
        return False
    n, kind, public, ct_hex = obj["n"], obj["kind"], obj["public"], obj["ct"]
    if not _is_plain_int(obj["version"]) or obj["version"] != keystore.FORMAT_VERSION:
        return False
    if obj["kdf"] != keystore.KDF_NAME or obj["cipher"] != keystore.CIPHER_NAME:
        return False
    if not _is_plain_int(n) or not keystore.MIN_SCRYPT_N <= n <= keystore.MAX_SCRYPT_N or n & (n - 1):
        return False
    if not _is_plain_int(obj["r"]) or obj["r"] != keystore.SCRYPT_R:
        return False
    if not _is_plain_int(obj["p"]) or obj["p"] != keystore.SCRYPT_P:
        return False
    if not isinstance(kind, str) or not 1 <= len(kind) <= keystore.MAX_KIND_CHARS:
        return False
    if not kind.isascii() or not kind.isprintable():
        return False
    if not isinstance(public, str) or len(public) > keystore.MAX_PUBLIC_CHARS:
        return False
    try:
        public.encode("utf-8")
    except UnicodeEncodeError:
        return False
    if not isinstance(ct_hex, str) or len(ct_hex) > 2 * (keystore.MAX_SECRET_BYTES + keystore.TAG_BYTES):
        return False
    try:
        from_hex(obj["salt"], keystore.SALT_BYTES)
        from_hex(obj["nonce"], keystore.NONCE_BYTES)
        ciphertext = from_hex(ct_hex)
    except (EncodingError, TypeError):
        return False
    return len(ciphertext) > keystore.TAG_BYTES


def _encoded_length(text: str) -> tuple[int | None, int | None]:
    """How many bytes ``text`` is the hex form of, and the base64 form of (``None`` where it is neither)."""
    compact = "".join(text.split())
    if compact[:2] in ("0x", "0X"):
        compact = compact[2:]
    as_hex = len(compact) // 2 if compact and _HEX.fullmatch(compact) and len(compact) % 2 == 0 else None
    as_base64 = None
    if compact and _BASE64.fullmatch(compact):
        body = compact.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            as_base64 = len(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
        except (binascii.Error, ValueError):
            pass
    return as_hex, as_base64


def _is_encoded_raw_key(text: str) -> bool:
    """Hex or base64 of exactly 32 or 64 bytes."""
    as_hex, as_base64 = _encoded_length(text)
    return as_hex in _RAW_KEY_SIZES or as_base64 in _RAW_KEY_SIZES


def _is_phrase(text: str) -> bool:
    words = text.split()
    return len(words) in _PHRASE_WORDS and all(_WORD.fullmatch(word) for word in words)


class _JsonObject:
    """A JSON object as its list of members, so that a name given twice is looked at twice."""

    def __init__(self, members: list[tuple[str, Any]]) -> None:
        self.members = members


def _holds_key_material(value: Any, depth: int) -> bool:
    """Whether a JSON value under a secret-sounding name is big enough to be a key."""
    if depth > _MAX_JSON_DEPTH:
        return False
    if isinstance(value, str):
        as_hex, _ = _encoded_length(value)
        return (as_hex is not None and as_hex >= _MIN_SECRET_BYTES) or _is_encoded_raw_key(value) or _is_phrase(value)
    if _is_plain_int(value):
        return bool(value >= 2**64)
    if isinstance(value, list):
        if len(value) >= _MIN_SECRET_BYTES and all(_is_plain_int(item) and 0 <= item <= 255 for item in value):
            return True
        return any(_holds_key_material(item, depth + 1) for item in value)
    if isinstance(value, _JsonObject):
        return any(_holds_key_material(item, depth + 1) for _, item in value.members)
    return False


def _names_a_secret(obj: Any, depth: int = 0) -> bool:
    if depth > _MAX_JSON_DEPTH:
        return False
    if isinstance(obj, list):
        return any(_names_a_secret(item, depth + 1) for item in obj)
    if not isinstance(obj, _JsonObject):
        return False
    for name, value in obj.members:
        lowered = name.lower()
        if lowered in _SECRET_NAMES or any(part in lowered for part in _SECRET_NAME_PARTS):
            if _holds_key_material(value, depth + 1):
                return True
        if _names_a_secret(value, depth + 1):
            return True
    return False


_BYTE_ORDER_MARKS = ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))


def _decode_marked_text(data: bytes) -> str | None:
    """The text of a file that starts with a byte order mark (as editors and shells on
    Windows write them), or ``None``.  Without this a key saved as UTF-16, or as UTF-8
    with a mark, would not be recognised as hex, base64, a phrase, JSON or PEM."""
    for mark, encoding in _BYTE_ORDER_MARKS:
        if data.startswith(mark):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                return None
    return None


def _raw_key_reason(data: bytes, complete: bool) -> str | None:
    """Why ``data`` (a whole small file, or the start of a large one) looks like an unencrypted private key."""
    if _PEM_PRIVATE_KEY.search(data):
        return "contains a PEM private key block"
    marked = _decode_marked_text(data) if complete else None
    if marked is not None and _PEM_PRIVATE_KEY.search(marked.encode("utf-8", "replace")):
        return "contains a PEM private key block"
    if not complete:
        return None
    if len(data) in _RAW_KEY_SIZES:
        return f"is exactly {len(data)} bytes long, the size of a raw key"
    if marked is not None:
        text = marked
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if _is_encoded_raw_key(text):
        return "is nothing but the hex or base64 form of 32 or 64 bytes, the size of a raw key"
    if _is_phrase(text):
        return "is a list of words like a recovery phrase"
    try:
        obj = json.loads(text, parse_float=str, parse_constant=str, object_pairs_hook=_JsonObject)
    except (ValueError, RecursionError):
        return None
    if _names_a_secret(obj):
        return "is JSON with a field named like a secret that holds key material"
    return None


def _classify(relpath: str, data: bytes, complete: bool) -> bool:
    """True for an encrypted keystore file, False for an ordinary file; raises for what looks like a raw key."""
    if complete and _is_keystore_file(data):
        return True
    reason = _raw_key_reason(data, complete)
    name = relpath.rpartition("/")[2].lower()
    if reason is None and any(fnmatch.fnmatchcase(name, pattern) for pattern in _KEY_FILE_NAMES):
        reason = "is named like a private key file but is not an encrypted keystore file"
    if reason is not None:
        raise BackupError(
            f"refusing to back up {relpath!r}: it {reason}.  Private keys go into a backup only as "
            "encrypted keystore files (medivote.crypto.keystore); otherwise leave the file out with "
            "an exclude pattern"
        )
    return False


# -- the staging copy --------------------------------------------------------


@dataclass
class _Staged:
    key_files: list[str] = field(default_factory=list)
    excluded: list[str] = field(default_factory=list)


def _check_patterns(exclude: Any) -> tuple[str, ...]:
    if isinstance(exclude, (str, bytes)) or not isinstance(exclude, Sequence):
        raise BackupError("exclude must be a sequence of name patterns")
    patterns = tuple(exclude)
    if any(not isinstance(pattern, str) or not pattern for pattern in patterns):
        raise BackupError("exclude patterns must be non-empty strings")
    return patterns


def _is_excluded(relpath: str, patterns: Sequence[str]) -> bool:
    name = relpath.rpartition("/")[2]
    return any(fnmatch.fnmatchcase(relpath, pattern) or fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _is_store_file(relpath: str, store_rel: str) -> bool:
    """One of the block store's own files, which are checked by opening the store, not by looking for keys."""
    directory, _, name = relpath.rpartition("/")
    return directory == store_rel and (name in (_STORE_META, _STORE_LOCK) or _SEGMENT.fullmatch(name) is not None)


def _copy_file(source_dir_fd: int, name: str, target_dir_fd: int, relpath: str, *, look_for_keys: bool) -> bool:
    """Copy one regular file between two open directories.  Returns whether it is an encrypted keystore file.

    At most the size the file had when it was opened is copied, so a file
    that is being appended to yields a prefix and the copy always ends.  The
    file is classified (:func:`_classify`) before a byte of it is written.
    """
    with _open_regular_at(name, source_dir_fd, "file in the data directory", relpath) as source:
        size = os.fstat(source.fileno()).st_size
        head = source.read(min(size, keystore.MAX_KEYFILE_BYTES + 1))
        is_key_file = look_for_keys and _classify(relpath, head, len(head) <= keystore.MAX_KEYFILE_BYTES)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        with os.fdopen(os.open(name, flags, 0o600, dir_fd=target_dir_fd), "wb") as out:
            out.write(head)
            remaining = size - len(head)
            while remaining > 0:
                block = source.read(min(_IO_BLOCK, remaining))
                if not block:
                    break
                out.write(block)
                remaining -= len(block)
    return is_key_file


def _copy_tree(source_fd: int, target_fd: int, patterns: Sequence[str], store_rel: str) -> _Staged:
    """Copy the data directory open at ``source_fd`` into the empty directory open at ``target_fd``.

    Every directory is listed completely before anything in it is read (see
    the module documentation for why that matters), and reached through
    descriptors without following links.
    """
    staged = _Staged()
    source, target = _Beneath(source_fd), _Beneath(target_fd)
    pending = [""]
    try:
        while pending:
            directory = pending.pop()
            try:
                directory_fd = source.directory(directory)
            except FileNotFoundError:
                continue  # removed since its parent was listed
            with os.scandir(directory_fd) as listing:
                children = sorted(listing, key=lambda child: child.name)
            prefix = directory + "/" if directory else ""
            for child in children:
                name = child.name
                try:
                    name.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise BackupError(f"file name is not valid UTF-8: {prefix + name!r}") from exc
                relpath = _check_relpath(prefix + name)
                if _is_excluded(relpath, patterns):
                    staged.excluded.append(relpath)
                    continue
                if child.is_symlink():
                    raise BackupError(f"symbolic link in the data directory: {relpath!r} (remove it or exclude it)")
                if child.is_dir(follow_symlinks=False):
                    os.mkdir(name, 0o700, dir_fd=target.directory(directory))
                    pending.append(relpath)
                elif child.is_file(follow_symlinks=False):
                    try:
                        is_key_file = _copy_file(
                            directory_fd,
                            name,
                            target.directory(directory),
                            relpath,
                            look_for_keys=not _is_store_file(relpath, store_rel),
                        )
                    except FileNotFoundError:
                        continue  # removed since the directory was listed
                    if is_key_file:
                        staged.key_files.append(relpath)
                else:
                    try:
                        kind = _special_kind(os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode)
                    except FileNotFoundError:
                        continue
                    raise BackupError(f"{kind} in the data directory: {relpath!r} (exclude it)")
    finally:
        source.close()
        target.close()
    staged.key_files.sort()
    staged.excluded.sort()
    return staged


def _store_files(path: str) -> dict[str, int]:
    """Name and size of every file directly inside a block store directory."""
    sizes = {}
    with os.scandir(path) as listing:
        for child in listing:
            sizes[child.name] = child.stat(follow_symlinks=False).st_size
    return sizes


def _verify_and_leave_as_copied(staging: str, tree: str, genesis: Genesis, store_rel: str) -> ChainCheck:
    """Prove that the staged copy opens as a valid chain, and leave it byte for byte as it was copied.

    Opening a block store may cut an incomplete record off its last segment
    and create a lock file.  The last segment is set aside first and put
    back if it was cut, and a lock file that was not copied is removed.  If
    anything else in the store directory changed, that is an error.
    """
    path = _store_path(tree, store_rel)
    if os.path.islink(path) or not os.path.isdir(path):
        raise BackupError(
            f"there is no block store directory {store_rel or '.'!r} in the data directory "
            "(was it excluded, or is store_dir wrong?)"
        )
    before = _store_files(path)
    segments = sorted(name for name in before if _SEGMENT.fullmatch(name))
    saved = os.path.join(staging, _SAVED_SEGMENT)
    if segments:
        shutil.copyfile(os.path.join(path, segments[-1]), saved)
    result = check_restored_chain(tree, genesis, store_dir=store_rel)
    if segments and os.path.getsize(os.path.join(path, segments[-1])) != before[segments[-1]]:
        os.replace(saved, os.path.join(path, segments[-1]))
    if _STORE_LOCK not in before:
        try:
            os.unlink(os.path.join(path, _STORE_LOCK))
        except FileNotFoundError:
            pass
    if _store_files(path) != before:
        raise BackupError("the staged copy of the block store changed while it was being verified")
    return result


def _genesis_of(tree: str, genesis: Genesis | None) -> Genesis:
    if genesis is not None:
        return genesis  # its type is checked by check_restored_chain
    path = os.path.join(tree, GENESIS_FILE)
    if not _is_regular(path):
        raise BackupError(
            f"the genesis document is needed to verify the copy: pass genesis=..., "
            f"or keep it as {GENESIS_FILE} in the data directory"
        )
    try:
        return Genesis.load(path)
    except MediVoteError as exc:
        raise BackupError(f"{GENESIS_FILE} in the data directory is not a genesis document: {exc}") from exc


# -- backing up and restoring a node -----------------------------------------


def backup_node(
    manager: BackupManager,
    data_dir: PathArg,
    *,
    label: str = "",
    genesis: Genesis | None = None,
    exclude: Sequence[str] = (),
    store_dir: str = BLOCK_STORE_DIR,
    staging_dir: PathArg | None = None,
) -> NodeBackupReport:
    """Back up a node's data directory, which may belong to a running node.

    The directory is copied to a private staging directory, the copy is
    verified to open as a valid chain (:func:`check_restored_chain`), and
    only then is it archived and stored by ``manager``.  The data directory
    is only read; nothing in it or in the copy is truncated.  See the module
    documentation for exactly what the copy guarantees and for the rule on
    private key files.

    ``genesis`` is the genesis document to verify against; without it,
    ``genesis.json`` from the data directory is used.  ``exclude`` are name
    patterns of files and directories to leave out.  ``staging_dir`` is
    where the plaintext copy is made (default: the manager's working
    directory, else the system's temporary directory).

    Returns the manager's report with the verified chain added.  Raises
    :class:`BackupError` if the copy does not verify or a file looks like a
    raw private key (nothing is stored anywhere in either case), and
    :class:`~medivote.backup.manager.BackupFailed` if too few destinations
    took a verified copy.
    """
    if not isinstance(manager, BackupManager):
        raise BackupError("manager must be a BackupManager")
    patterns = _check_patterns(exclude)
    store_rel = _check_store_dir(store_dir)
    source = os.path.abspath(os.fspath(data_dir))
    base = manager.work_dir if staging_dir is None else os.fspath(staging_dir)
    staging: str | None = None
    source_fd = tree_fd = -1
    try:
        if not os.path.isdir(source):
            raise BackupError(f"the data directory does not exist: {source!r}")
        source_fd = os.open(source, _DIR_OPEN)
        staging = tempfile.mkdtemp(prefix=_STAGING_PREFIX, dir=base)
        if _is_inside(os.path.realpath(source), os.path.realpath(staging)):
            raise BackupError("the staging directory must not be inside the data directory")
        tree = os.path.join(staging, _TREE)
        os.mkdir(tree, 0o700)
        tree_fd = os.open(tree, _DIR_OPEN_NOFOLLOW)
        staged = _copy_tree(source_fd, tree_fd, patterns, store_rel)
        chain = _verify_and_leave_as_copied(staging, tree, _genesis_of(tree, genesis), store_rel)
        report = manager.backup(tree, label)
    except OSError as exc:
        raise BackupError(f"could not back up the data directory {source!r}: {exc}") from exc
    finally:
        for fd in (source_fd, tree_fd):
            if fd >= 0:
                os.close(fd)
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
    return NodeBackupReport(
        report.object_name,
        report.info,
        report.copies,
        report.required_copies,
        chain=chain,
        key_files=tuple(staged.key_files),
        excluded=tuple(staged.excluded),
    )


def restore_node(
    manager: BackupManager,
    dest_dir: PathArg,
    genesis: Genesis,
    *,
    archive_name: str | None = None,
    min_height: int | None = None,
    store_dir: str = BLOCK_STORE_DIR,
    signed_through: int | None = None,
) -> NodeRestoreReport:
    """Restore a node's data directory and verify its whole chain before it is put in place.

    ``manager.restore`` does the restoring; every candidate backup is
    checked with :func:`check_restored_chain` against ``genesis`` while it
    is still in the staging area.  A backup that fails the check is dropped
    and the next older one is tried, so one bad backup does not stop a
    recovery; the report's ``failures`` say what was passed over.

    ``min_height`` is rollback protection: a backup whose chain ends below
    it is refused like any other bad backup.  Give it the height you know
    the chain has reached (from the other validators, an explorer, the last
    report of :func:`backup_node`), or storage that withholds the newer
    backups can hand you an old state of the chain as the newest there is.
    Since older backups are not higher, a refusal on these grounds normally
    ends in :class:`BackupError` with nothing restored.

    ``dest_dir`` must be absent or empty.  Read "Restoring a validator" in
    the module documentation before starting a validator from the result:
    the restored directory gets a restore marker, and a sign guard in it
    signs nothing until ``signed_through`` is known.  ``signed_through`` is
    the highest height the validator may have signed at before it was lost
    (the height the network has reached, plus one); it is raised to the
    height of the restored chain plus one if it is lower.  Without it,
    call :func:`allow_signing_after_restore` later.
    """
    if not isinstance(manager, BackupManager):
        raise BackupError("manager must be a BackupManager")
    if not isinstance(genesis, Genesis):
        raise BackupError("genesis must be a Genesis")
    if min_height is not None and (isinstance(min_height, bool) or not isinstance(min_height, int) or min_height < 0):
        raise BackupError("min_height must be a non-negative integer or None")
    if signed_through is not None and not _is_height(signed_through):
        raise BackupError("signed_through must be a non-negative integer or None")
    store_rel = _check_store_dir(store_dir)
    accepted: list[tuple[ChainCheck, RestoreMarker]] = []

    def check(tree: Path) -> None:
        result = check_restored_chain(tree, genesis, store_dir=store_rel)
        if min_height is not None and result.height < min_height:
            raise BackupError(
                f"rollback refused: this backup ends at height {result.height}, "
                f"below the required minimum of {min_height}"
            )
        # Written while the tree is still in the staging area, so that the directory
        # never exists at its destination without its marker.
        marker = _mark_restored(os.fspath(tree), result.height, signed_through)
        accepted.append((result, marker))

    report = manager.restore(dest_dir, archive_name=archive_name, post_restore_check=check)
    chain, marker = accepted[-1]
    return NodeRestoreReport(
        report.object_name,
        report.destination,
        report.info,
        report.dest_dir,
        report.failures,
        chain=chain,
        restore_marker=marker,
    )


# -- the restore marker --------------------------------------------------------


def _is_height(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SAFE_INT


def _marker_for(restored_height: int, signed_through: int | None, earlier: RestoreMarker | None) -> RestoreMarker:
    """The marker for a chain of ``restored_height``: never lower than what can be right,
    and never lower than a height an earlier marker in the same directory already forbids."""
    floor = signed_through
    if floor is not None:
        floor = max(floor, restored_height + 1)
        if earlier is not None and earlier.signed_through is not None:
            floor = max(floor, earlier.signed_through)
    return RestoreMarker(restored_height=restored_height, signed_through=floor)


def _mark_restored(tree: str, restored_height: int, signed_through: int | None) -> RestoreMarker:
    path = os.path.join(tree, RESTORE_MARKER_FILE)
    try:
        earlier: RestoreMarker | None = None
        if os.path.lexists(path):
            if not _is_regular(path):
                raise BackupError(f"{RESTORE_MARKER_FILE} in the backup is not a regular file")
            try:  # the backup was itself made from a restored directory
                earlier = read_restore_marker(tree)
            except StorageError:
                earlier = None  # unreadable: the new marker replaces it
        marker = _marker_for(restored_height, signed_through, earlier)
        write_restore_marker(tree, marker)
    except (StorageError, OSError) as exc:
        raise BackupError(f"the restore marker could not be written: {exc}") from exc
    return marker


def restore_marker(data_dir: PathArg) -> RestoreMarker | None:
    """The restore marker in ``data_dir``, or ``None`` if the directory was not restored from a backup.

    Raises :class:`BackupError` if there is a marker that cannot be read.
    """
    try:
        return read_restore_marker(data_dir)
    except StorageError as exc:
        raise BackupError(str(exc)) from exc


def allow_signing_after_restore(data_dir: PathArg, signed_through: int) -> RestoreMarker:
    """Tell the sign guards in a restored directory from which height they may sign again.

    ``signed_through`` is the highest height the validator may have signed at
    before it was lost: the height the **network** has reached (at any time
    after the validator stopped), plus one.  Guards in ``data_dir`` then
    refuse every height up to and including it, and work as usual above it.
    Restart the node afterwards: guards read the marker when they are opened.

    The value cannot be below the height of the restored chain plus one, and
    a directory without a restore marker is refused (there is nothing to
    allow).  A value that was set can be raised and is never lowered.
    Returns the marker as written.  Raises :class:`BackupError`.
    """
    if not _is_height(signed_through):
        raise BackupError("signed_through must be a non-negative integer")
    current = restore_marker(data_dir)
    if current is None:
        raise BackupError(f"there is no {RESTORE_MARKER_FILE} in {os.fspath(data_dir)!r}: it was not restored")
    if signed_through <= current.restored_height:
        raise BackupError(
            f"signed_through must be above the height of the restored chain ({current.restored_height}): "
            "the validator was already working on the next height when the backup was made.  "
            "Use the height the network has reached, plus one"
        )
    if current.signed_through is not None and signed_through < current.signed_through:
        # Lowering it could let the validator sign at a height it was told it may have signed at.
        raise BackupError(
            f"signed_through is already {current.signed_through} and is never lowered (asked for: {signed_through}): "
            "a lower height could let the validator sign a height it has already signed.  If "
            f"{current.signed_through} was a mistake, restore the backup again into a new directory"
        )
    marker = RestoreMarker(restored_height=current.restored_height, signed_through=signed_through)
    try:
        write_restore_marker(data_dir, marker)
    except StorageError as exc:
        raise BackupError(str(exc)) from exc
    return marker
