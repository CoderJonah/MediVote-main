"""``medivote backup``: the backup key, its custodians, and backups of a node.

The backup key
--------------
One 32-byte key encrypts every backup.  It exists in two forms only: an
encrypted key file (``backup key-new``, ``backup key-recover``) and the
shares of its custodians (``backup key-split``), any ``threshold`` of which
rebuild it.  No command prints the key or a share, and none accepts either
as an argument: arguments show up in process lists.  A command that needs
the key takes ``--key-file FILE`` (asking for the file's password), and
without it asks at a prompt that does not echo, for the custodians' shares
one after the other (or for the key itself as 64 hex digits).

``key-new`` and ``key-recover`` print a *key id*, sixteen hex digits
derived from the key.  It is public: write it down next to the shares, and
compare it after a recovery to know the right key was rebuilt.

Who signed a backup
-------------------
Every archive is signed.  ``backup create`` signs with the Ed25519 key in
``--signer KEYFILE`` (normally the node's key) and prints its public key.
``list``, ``verify`` and ``restore`` accept only archives signed by a key
named with ``--trusted-signer`` (or by ``--signer``); they do not need the
signer's secret key, so a node can be restored after its own key is lost.

Storage is not trusted: every copy is read back and verified, and a restore
re-verifies the whole chain against the genesis document before anything is
put in place.  Give ``backup restore`` a ``--min-height`` if you know how
far the chain had got: without it, storage that withholds the newer backups
can hand back an older state of the chain as the newest there is.
"""

from __future__ import annotations

import argparse
import os
from datetime import datetime, timezone
from typing import Any, Sequence

from ..backup.chain import (
    BLOCK_STORE_DIR,
    generate_backup_key,
    backup_node,
    recover_backup_key,
    restore_node,
    split_backup_key,
)
from ..backup.destinations import Destination, LocalDirectoryDestination
from ..backup.manager import DEFAULT_MIN_COPIES, BackupManager, BackupRecord, CopyStatus
from ..codec import from_hex
from ..crypto.sigs import SigningKey
from ..errors import BackupError, EncodingError, MediVoteError
from .common import (
    BACKUP_KEY_BYTES,
    BACKUP_KIND,
    EXIT_FAILED,
    EXIT_OK,
    CliError,
    Subparsers,
    UsageError,
    prompt_secret,
    add_command,
    add_group,
    add_password_option,
    backup_key_id,
    emit,
    load_genesis,
    load_signing_key,
    open_key_file,
    parse_public_key,
    read_password,
    read_secret_line,
    safe_text,
    warn,
    write_key_file,
)

MAX_PROMPTED_SHARES = 255
_SHARE_FILE = "backup-key-share-{index}-of-{count}.txt"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


# -- the backup key ----------------------------------------------------------


def _recover(shares: Sequence[str]) -> bytes:
    """The key from share texts.  Errors name a share by position, never by content."""
    try:
        return recover_backup_key(list(shares))
    except BackupError as exc:
        raise CliError(f"the backup key could not be rebuilt: {exc}") from None


def _prompt_backup_key() -> bytes:
    """Ask, without echo, for the key (64 hex digits) or for its custodians' shares."""
    shares: list[str] = []
    while len(shares) < MAX_PROMPTED_SHARES:
        number = len(shares) + 1
        hint = " (or the backup key as 64 hex digits)" if number == 1 else ""
        entry = "".join(prompt_secret(f"Key share {number}{hint}; empty line when done: ").split())
        if not entry:
            break
        if number == 1 and len(entry) == 2 * BACKUP_KEY_BYTES:
            key: bytes | None
            try:
                key = from_hex(entry.lower(), BACKUP_KEY_BYTES)
            except EncodingError:
                key = None
            if key is None:  # raised outside the handler: nothing of the entry may be chained
                raise CliError("that is neither a backup key (64 hex digits) nor a key share")
            return key
        shares.append(entry)
    if not shares:
        raise CliError("no backup key was given")
    return _recover(shares)


def read_backup_key(args: argparse.Namespace) -> bytes:
    """The backup key from ``--key-file`` (an encrypted key file) or from a prompt."""
    if args.key_file is None:
        return _prompt_backup_key()
    password = read_password(args.key_password_file, f"Password for backup key file {args.key_file}")
    _, key, _ = open_key_file(args.key_file, password, (BACKUP_KIND,))
    return key


def _add_key_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--key-file",
        metavar="FILE",
        default=None,
        help="the encrypted backup key file (default: ask for the key or its shares at a prompt)",
    )
    add_password_option(parser, "--key-password-file", "the backup key file's password")


def _key_new(args: argparse.Namespace) -> int:
    path: str = args.out
    if os.path.lexists(path):
        raise CliError(f"key file {path!r} already exists; refusing to overwrite it")
    password = read_password(args.password_file, f"New password for {path}", new=True)
    key_id = write_key_file(path, generate_backup_key(), password, BACKUP_KIND)
    emit(
        args,
        {"file": path, "key_id": key_id, "kind": BACKUP_KIND},
        [
            f"backup key id: {key_id}",
            f"key file: {safe_text(path)}",
            "next: 'backup key-split' gives the key to its custodians; without the key no backup can be read",
        ],
    )
    return EXIT_OK


def _key_split(args: argparse.Namespace) -> int:
    directory: str = args.out_dir
    count: int = args.shares
    threshold: int = args.threshold
    if not 2 <= threshold <= count <= 255:
        raise UsageError("need 2 <= --threshold <= --shares <= 255")
    paths = [os.path.join(directory, _SHARE_FILE.format(index=i, count=count)) for i in range(1, count + 1)]
    for path in paths:
        if os.path.lexists(path):
            raise CliError(f"share file {path!r} already exists; refusing to overwrite it")
    key = read_backup_key(args)
    shares = split_backup_key(key, threshold, count)
    if _recover(shares[:threshold]) != key or _recover(shares[-threshold:]) != key:  # pragma: no cover
        raise CliError("internal error: the new shares do not rebuild the key; nothing was written")
    written: list[str] = []
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        for path, share in zip(paths, shares):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
            written.append(path)
            try:
                os.fchmod(fd, 0o600)
                data = memoryview((share + "\n").encode("ascii"))
                while data:
                    data = data[os.write(fd, data) :]
                os.fsync(fd)
            finally:
                os.close(fd)
    except OSError as exc:
        for path in written:  # all or nothing: a partial set of shares helps nobody
            try:
                os.unlink(path)
            except OSError:
                pass
        raise CliError(f"could not write the share files: {exc.strerror or exc}") from None
    emit(
        args,
        {"files": paths, "key_id": backup_key_id(key), "shares": count, "threshold": threshold},
        [
            f"backup key id: {backup_key_id(key)}",
            f"shares: {count}, any {threshold} of them rebuild the key",
            *(f"share file: {safe_text(path)}" for path in paths),
            "next: give each file to one custodian, then delete it here; fewer than "
            f"{threshold} shares say nothing about the key",
        ],
    )
    return EXIT_OK


def _key_recover(args: argparse.Namespace) -> int:
    path: str = args.out
    if os.path.lexists(path):
        raise CliError(f"key file {path!r} already exists; refusing to overwrite it")
    if args.share_files:
        key = _recover([read_secret_line(name, "share file") for name in args.share_files])
    else:
        key = _prompt_backup_key()
    password = read_password(args.password_file, f"New password for {path}", new=True)
    key_id = write_key_file(path, key, password, BACKUP_KIND)
    emit(
        args,
        {"file": path, "key_id": key_id, "kind": BACKUP_KIND},
        [
            f"backup key id: {key_id}",
            f"key file: {safe_text(path)}",
            "check: this id must be the one printed when the key was made",
        ],
    )
    return EXIT_OK


# -- destinations and the manager --------------------------------------------


def _destinations(directories: Sequence[str]) -> tuple[list[Destination], dict[str, str]]:
    """One destination per directory, named ``dest1``, ``dest2``, ... in the order given."""
    seen: dict[str, str] = {}
    destinations: list[Destination] = []
    shown: dict[str, str] = {}
    for position, directory in enumerate(directories, start=1):
        if not os.path.isdir(directory):
            raise CliError(
                f"backup destination {directory!r} is not an existing directory "
                "(it is never created: an unmounted drive must not turn into a directory on this disk)"
            )
        real = os.path.realpath(directory)
        if real in seen:
            raise UsageError(
                f"{directory!r} and {seen[real]!r} are the same directory: two copies in one place are one copy"
            )
        seen[real] = directory
        name = f"dest{position}"
        destinations.append(LocalDirectoryDestination(name, directory))
        shown[name] = directory
    return destinations, shown


def _manager(args: argparse.Namespace, directories: Sequence[str], *, signer_required: bool) -> tuple[
    BackupManager, dict[str, str], bytes | None
]:
    """The backup manager for a command, the directory of each destination, and the signer's public key."""
    destinations, shown = _destinations(directories)
    trusted = [parse_public_key(text, "a trusted signer") for text in (args.trusted_signer or [])]
    if args.signer is None:
        if signer_required:
            raise UsageError("--signer KEYFILE is required: a backup must be signed")
        if not trusted:
            raise UsageError("give --trusted-signer KEY (the public key backups must be signed by) or --signer KEYFILE")
    key = read_backup_key(args)
    public: bytes | None = None
    if args.signer is not None:
        password = read_password(args.signer_password_file, f"Password for signer key file {args.signer}")
        signer = load_signing_key(args.signer, password)
        public = signer.public_key
    else:
        # Reading backups needs no signature, but the manager wants a signer.  This key is made
        # here and forgotten when the command ends: no archive can ever have been signed by it.
        signer = SigningKey.generate()
    min_copies = getattr(args, "min_copies", None)
    manager = BackupManager(
        destinations=destinations,
        key=key,
        signer=signer,
        trusted_signers=[signer.public_key, *trusted],
        min_copies=DEFAULT_MIN_COPIES if min_copies is None else min_copies,
        work_dir=args.work_dir,
    )
    return manager, shown, public


def _add_manager_options(parser: argparse.ArgumentParser, *, signer_required: bool) -> None:
    _add_key_options(parser)
    parser.add_argument(
        "--signer",
        metavar="KEYFILE",
        default=None,
        required=signer_required,
        help="the key file of the Ed25519 key that signs backups"
        + ("" if signer_required else " (its public key is then trusted)"),
    )
    add_password_option(parser, "--signer-password-file", "the signer key file's password")
    parser.add_argument(
        "--trusted-signer",
        metavar="KEY",
        action="append",
        default=None,
        help="a public key (hex) whose signature on a backup is accepted; repeat",
    )
    parser.add_argument(
        "--work-dir",
        metavar="DIR",
        default=None,
        help="where files in transit are kept (default: the system temporary directory); "
        "when creating a backup it briefly holds an unencrypted copy of the data directory",
    )


def _utc(created_ms: int) -> str:
    return datetime.fromtimestamp(created_ms // 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _where(name: str, shown: dict[str, str]) -> str:
    return f"{name} ({safe_text(shown[name])})" if name in shown else safe_text(name)


def _copy_obj(copy: CopyStatus, shown: dict[str, str]) -> dict[str, Any]:
    return {
        "destination": copy.destination,
        "directory": shown.get(copy.destination),
        "error": copy.error,
        "object_name": copy.object_name,
        "ok": copy.ok,
    }


def _copy_line(copy: CopyStatus, shown: dict[str, str]) -> str:
    what = safe_text(copy.object_name) if copy.object_name else "(could not list the destination)"
    verdict = "ok" if copy.ok else f"FAILED: {safe_text(' '.join(copy.error.split()))}"
    return f"  {_where(copy.destination, shown)}: {what}: {verdict}"


# -- create, list, verify, restore -------------------------------------------


def _create(args: argparse.Namespace) -> int:
    genesis = None if args.genesis is None else load_genesis(args.genesis)
    manager, shown, public = _manager(args, args.to, signer_required=True)
    report = backup_node(
        manager,
        args.data_dir,
        label=args.label,
        genesis=genesis,
        exclude=tuple(args.exclude or ()),
        store_dir=args.store_dir,
    )
    for copy in report.failures:  # enough copies verified, but not all: the operator should know
        warn(f"no verified copy at {_where(copy.destination, shown)}: {copy.error}")
    obj = {
        "backup": report.object_name,
        "copies": [_copy_obj(copy, shown) for copy in report.copies],
        "created": _utc(report.info.created_ms),
        "excluded": list(report.excluded),
        "height": report.chain.height,
        "key_files": list(report.key_files),
        "label": report.info.label,
        "required_copies": report.required_copies,
        "signer": None if public is None else public.hex(),
        "tip_hash": report.chain.tip_hash.hex(),
        "verified_copies": report.verified_copies,
    }
    lines = [
        f"backup: {safe_text(report.object_name)}",
        f"created: {obj['created']}",
        f"signer: {obj['signer']}",
        f"chain height: {report.chain.height}",
        f"tip hash: {obj['tip_hash']}",
        f"verified copies: {report.verified_copies} (required: {report.required_copies})",
        *(_copy_line(copy, shown) for copy in report.copies),
        *(f"encrypted key file included: {safe_text(name)}" for name in report.key_files),
        *(f"excluded: {safe_text(name)}" for name in report.excluded),
    ]
    emit(args, obj, lines)
    return EXIT_OK


def _record_obj(record: BackupRecord, shown: dict[str, str]) -> dict[str, Any]:
    info = record.info
    return {
        "backup": record.object_name,
        "bytes": None if info is None else info.total_bytes,
        "copies": [_copy_obj(copy, shown) for copy in record.copies],
        "created": _utc(record.created_ms),
        "files": None if info is None else info.file_count,
        "label": None if info is None else info.label,
        "signer": None if info is None else info.signer.hex(),
        "verified": record.verified,
    }


def _list(args: argparse.Namespace) -> int:
    manager, shown, _ = _manager(args, args.sources, signer_required=False)
    records = manager.list_backups()
    lines: list[str] = []
    for record in records:
        info = record.info
        if info is None:
            lines.append(f"{safe_text(record.object_name)}  created {_utc(record.created_ms)} (unverified)  NO COPY VERIFIES")
        else:
            label = f"  label {info.label!r}" if info.label else ""
            lines.append(
                f"{safe_text(record.object_name)}  created {_utc(record.created_ms)}  "
                f"verified copies {len(record.verified_destinations)}  files {info.file_count}  "
                f"bytes {info.total_bytes}{label}"
            )
        lines += [_copy_line(copy, shown) for copy in record.copies]
    lines.append(f"backups: {len(records)}")
    emit(args, {"backups": [_record_obj(record, shown) for record in records]}, lines)
    return EXIT_OK


def _verify(args: argparse.Namespace) -> int:
    manager, shown, _ = _manager(args, args.sources, signer_required=False)
    copies = manager.verify_all()
    failed = [copy for copy in copies if not copy.ok]
    good = len(copies) - len(failed)
    lines = [_copy_line(copy, shown) for copy in copies]
    lines.append(f"copies: {len(copies)}, verified: {good}, failed: {len(failed)}")
    emit(
        args,
        {"copies": [_copy_obj(copy, shown) for copy in copies], "failed": len(failed), "verified": good},
        lines,
    )
    if failed:
        raise CliError(f"{len(failed)} of {len(copies)} backup copies did not verify")
    if not good:
        raise CliError("no backup was found at any destination: nothing was verified")
    return EXIT_OK


def _restore(args: argparse.Namespace) -> int:
    genesis = load_genesis(args.genesis)
    if args.min_height is not None and args.min_height < 0:
        raise UsageError("--min-height must not be negative")
    manager, shown, _ = _manager(args, args.sources, signer_required=False)
    if args.min_height is None:
        warn(
            "no --min-height given: storage that withholds the newer backups can hand back an older state of the chain"
        )
    report = restore_node(
        manager,
        args.into,
        genesis,
        archive_name=args.archive,
        min_height=args.min_height,
        store_dir=args.store_dir,
    )
    for copy in report.failures:
        warn(f"passed over {copy.destination}/{copy.object_name or '(listing)'}: {copy.error}")
    obj = {
        "backup": report.object_name,
        "created": _utc(report.info.created_ms),
        "destination": report.destination,
        "directory": shown.get(report.destination),
        "height": report.chain.height,
        "into": os.fspath(report.dest_dir),
        "label": report.info.label,
        "passed_over": [_copy_obj(copy, shown) for copy in report.failures],
        "recovered_bytes": report.chain.recovered_bytes,
        "signer": report.info.signer.hex(),
        "tip_hash": report.chain.tip_hash.hex(),
    }
    lines = [
        f"restored: {safe_text(report.object_name)}",
        f"created: {obj['created']}",
        f"signed by: {obj['signer']}",
        f"from: {_where(report.destination, shown)}",
        f"into: {safe_text(obj['into'])}",
        f"chain height: {report.chain.height}",
        f"tip hash: {obj['tip_hash']}",
        "verified: every block and commit, against the genesis document",
        f"copies passed over: {len(report.failures)}",
        *(_copy_line(copy, shown) for copy in report.failures),
        "note: before a restored validator signs again, read 'Restoring a validator' in medivote/backup/chain.py",
    ]
    emit(args, obj, lines)
    return EXIT_OK


def register(subparsers: Subparsers) -> None:
    """Add the ``backup`` group."""
    commands = add_group(
        subparsers,
        "backup",
        "the backup key, its custodians, and backups of a node",
        "Encrypted, signed backups of a node's data directory.  The backup key and its shares "
        "are read from files or prompts, never from arguments, and are never printed.",
    )

    key_new = add_command(
        commands,
        "key-new",
        _key_new,
        "create a backup key in a new encrypted key file",
        json_output=True,
    )
    key_new.add_argument("--out", required=True, metavar="FILE", help="the key file to create")
    add_password_option(key_new, what="the new key file's password")

    key_split = add_command(
        commands,
        "key-split",
        _key_split,
        "split the backup key into one share file per custodian",
        "Write N share files (mode 0600), any T of which rebuild the backup key.  "
        "The shares are written to files only, never printed.",
        json_output=True,
    )
    key_split.add_argument("--threshold", required=True, type=int, metavar="T", help="shares needed to rebuild the key (at least 2)")
    key_split.add_argument("--shares", required=True, type=int, metavar="N", help="number of custodians")
    key_split.add_argument("--out-dir", required=True, metavar="DIR", help="where the share files are written")
    _add_key_options(key_split)

    key_recover = add_command(
        commands,
        "key-recover",
        _key_recover,
        "rebuild the backup key from custodians' share files",
        "Rebuild the backup key from share files (or, with no SHARE, from shares typed at a prompt) "
        "and store it in a new encrypted key file.",
        json_output=True,
    )
    key_recover.add_argument("share_files", nargs="*", metavar="SHARE", help="a share file; give at least the threshold")
    key_recover.add_argument("--out", required=True, metavar="FILE", help="the key file to create")
    add_password_option(key_recover, what="the new key file's password")

    create = add_command(
        commands,
        "create",
        _create,
        "back up a node's data directory to every destination",
        "Copy the data directory (the node may be running), prove the copy is a valid chain, "
        "then store an encrypted, signed archive at every destination and verify each copy.",
        json_output=True,
    )
    create.add_argument("data_dir", metavar="DATA_DIR", help="the node's data directory")
    create.add_argument("--to", required=True, nargs="+", action="extend", metavar="DEST_DIR", help="an existing directory to store a copy in; give several")
    create.add_argument("--label", default="", metavar="TEXT", help="a note stored in the archive")
    create.add_argument("--genesis", default=None, metavar="FILE", help="the genesis file (default: genesis.json in DATA_DIR)")
    create.add_argument("--store-dir", default=BLOCK_STORE_DIR, metavar="NAME", help="the block store inside DATA_DIR (default: %(default)s; '' if DATA_DIR is the store)")
    create.add_argument("--exclude", action="append", default=None, metavar="PATTERN", help="leave out files and directories matching this shell pattern; repeat")
    create.add_argument("--min-copies", type=int, default=None, metavar="N", help=f"verified copies required (default: {DEFAULT_MIN_COPIES}, or one per destination if fewer)")
    _add_manager_options(create, signer_required=True)

    listing = add_command(commands, "list", _list, "list the backups at the destinations, newest first", json_output=True)
    verify = add_command(
        commands,
        "verify",
        _verify,
        "fully verify every backup copy at every destination",
        "Read and verify every copy.  Exit status 1 if any copy fails or nothing was found.",
        json_output=True,
    )
    restore = add_command(
        commands,
        "restore",
        _restore,
        "restore the newest backup whose whole chain verifies",
        "Restore into a new directory.  Each candidate is verified against the genesis document "
        "before anything is put in place; a backup that fails is passed over for the next older one.",
        json_output=True,
    )
    for parser in (listing, verify, restore):
        parser.add_argument("--from", dest="sources", required=True, nargs="+", action="extend", metavar="DEST_DIR", help="a directory that holds backup copies; give several")
        _add_manager_options(parser, signer_required=False)
    restore.add_argument("--into", required=True, metavar="NEW_DIR", help="where to restore; must be absent or empty")
    restore.add_argument("--genesis", required=True, metavar="FILE", help="the genesis file the chain must verify against")
    restore.add_argument("--min-height", type=int, default=None, metavar="N", help="refuse a backup whose chain ends below this height (rollback protection)")
    restore.add_argument("--archive", default=None, metavar="NAME", help="restore this backup instead of the newest")
    restore.add_argument("--store-dir", default=BLOCK_STORE_DIR, metavar="NAME", help="the block store inside the data directory (default: %(default)s)")
