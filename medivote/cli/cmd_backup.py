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
import stat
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
    load_key_file,
    load_signing_key,
    open_key_file,
    parse_public_key,
    password_from_args,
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
    load_key_file(args.key_file, "--key-file")  # a missing or malformed file fails before any password is asked for
    password = password_from_args(
        args, f"Password for backup key file {args.key_file}", flag="--key-password-file"
    )
    _, key, _ = open_key_file(args.key_file, password, (BACKUP_KIND,), option="--key-file")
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
    password = password_from_args(args, f"New password for {path}", new=True)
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


def _warn_if_others_can_write(directory: str) -> None:
    """Warn if other users could exchange the files in ``directory`` (it is used all the same)."""
    try:
        info = os.stat(directory)
    except OSError:
        return
    if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
        warn(
            f"{directory!r} can be written by other users (mode {stat.S_IMODE(info.st_mode):04o}): "
            "they could exchange a share file for another; use a directory only you can write to"
        )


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
    complete = False
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        _warn_if_others_can_write(directory)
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
        complete = True
    except OSError as exc:
        raise CliError(f"could not write the share files: {exc.strerror or exc}") from None
    finally:
        # All or nothing, whatever stopped it (an interrupt included): a partial set of shares
        # helps nobody, and shares nobody knows about must not stay behind on a disk.
        if not complete:
            for path in written:  # only names this command created itself, exclusively
                try:
                    os.unlink(path)
                except OSError:
                    pass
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
        key = _recover(
            [
                read_secret_line(name, "share file", option=f"SHARE argument {position}")
                for position, name in enumerate(args.share_files, start=1)
            ]
        )
    else:
        key = _prompt_backup_key()
    password = password_from_args(args, f"New password for {path}", new=True)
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
        load_key_file(args.signer, "--signer")  # fail before asking for its password
        password = password_from_args(
            args, f"Password for signer key file {args.signer}", flag="--signer-password-file"
        )
        signer = load_signing_key(args.signer, password, option="--signer")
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
    """``created_ms`` as UTC text.  Total: a time no calendar has must not abort a listing.

    The number comes from an archive header or an object name; one backup
    with an absurd time would otherwise turn ``backup list`` into an
    internal error and hide every other backup.
    """
    try:
        return datetime.fromtimestamp(created_ms // 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError, OSError):
        return f"(no such time: {created_ms} ms)"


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


def _unlistable(directories: Sequence[str]) -> list[CopyStatus]:
    """The destinations that cannot be listed, each as a failed copy without a name.

    ``BackupManager.list_backups`` leaves such a destination out without a
    word (unless all of them fail), so a listing would silently lack every
    backup that only that destination holds.
    """
    problems: list[CopyStatus] = []
    for position, directory in enumerate(directories, start=1):
        name = f"dest{position}"
        try:
            LocalDirectoryDestination(name, directory).list()
        except Exception as exc:  # whatever it is, the destination was not listed
            reason = " ".join(str(exc).split()) or type(exc).__name__
            problems.append(CopyStatus(name, "", False, f"could not list: {reason}", None))
    return problems


def _list(args: argparse.Namespace) -> int:
    manager, shown, _ = _manager(args, args.sources, signer_required=False)
    records = manager.list_backups()
    problems = _unlistable(args.sources)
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
    lines += [_copy_line(copy, shown) for copy in problems]
    lines.append(f"backups: {len(records)}")
    emit(
        args,
        {
            "backups": [_record_obj(record, shown) for record in records],
            "unlisted": [_copy_obj(copy, shown) for copy in problems],
        },
        lines,
    )
    if problems:
        raise CliError(
            f"{len(problems)} of {len(shown)} destinations could not be listed: the list is incomplete"
        )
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


_KEY_FILE_JSON = {
    "file": "the key file's path, as given",
    "key_id": "the backup key's public id, 16 hex digits (not the key)",
    "kind": "always 'backup'",
}
_COPY = "{destination, directory, error, object_name, ok}"
_TEMPORARY = "temporary files under --work-dir (default: the system temporary directory), removed before the command ends."
_NEVER_PRINTED = "The backup key and its shares are never printed and never accepted as arguments."
_READ_REFUSES = (
    "to run without --trusted-signer or --signer, and to accept an archive signed by any other key, "
    "that does not decrypt under the backup key, or that was altered"
)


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
        "Create the 32-byte key that encrypts every backup, store it encrypted under a password in "
        "a new key file, and print its public key id.  Without this key no backup can be read: give "
        "it to custodians with 'backup key-split'.",
        writes="the key file FILE (--out), readable by its owner only (mode 0600).  Nothing else.",
        refuses="to replace anything that already exists at FILE; an empty password.  " + _NEVER_PRINTED,
        json_keys=_KEY_FILE_JSON,
    )
    key_new.add_argument("--out", required=True, metavar="FILE", help="the key file to create")
    add_password_option(key_new, what="the new key file's password")

    key_split = add_command(
        commands,
        "key-split",
        _key_split,
        "split the backup key into one share file per custodian",
        "Split the backup key into N shares, any T of which rebuild it while fewer say nothing "
        "about it.  The key comes from --key-file, or from a prompt that does not echo.",
        writes="DIR/backup-key-share-<i>-of-<N>.txt, one share per file, each readable by its owner "
        "only (mode 0600); DIR is created (mode 0700) if it does not exist.  All N files or none.",
        refuses="to replace an existing share file; a threshold below 2 or above N; more than 255 "
        "shares.  " + _NEVER_PRINTED,
        json_keys={
            "files": "the share files written, in custodian order",
            "key_id": "the backup key's public id, 16 hex digits (not the key)",
            "shares": "N, the number of shares",
            "threshold": "T, the number of shares that rebuild the key",
        },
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
        "Rebuild the backup key from share files (or, with no SHARE, from shares typed at a prompt "
        "that does not echo) and store it in a new encrypted key file.  Compare the key id it prints "
        "with the one printed when the key was made.",
        writes="the key file FILE (--out), readable by its owner only (mode 0600).  Nothing else.",
        refuses="to replace anything that already exists at FILE; fewer shares than the threshold; "
        "shares that are damaged or do not belong together (the error names a share by its position, "
        "never by its content).  " + _NEVER_PRINTED,
        json_keys=_KEY_FILE_JSON,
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
        "then store an encrypted, signed archive at every destination and read each copy back to "
        "verify it.",
        writes="one archive, medivote-<time>-<id>.mvbak, in every --to directory; " + _TEMPORARY
        + "  While it runs --work-dir holds an unencrypted copy of the data directory.  DATA_DIR is only read.",
        refuses="an unsigned backup (--signer is required); a destination that is not an existing "
        "directory (it is never created: an unmounted drive must not become a directory on this "
        "disk); the same directory given twice; a data directory whose chain does not verify or that "
        "holds an unencrypted private key; to succeed with fewer verified copies than --min-copies.",
        json_keys={
            "backup": "the archive's name",
            "copies": f"one {_COPY} per destination",
            "created": "when it was made, UTC, YYYY-MM-DDTHH:MM:SSZ",
            "excluded": "what --exclude left out",
            "height": "the height of the chain in the backup",
            "key_files": "the encrypted key files that are inside the backup",
            "label": "the --label text",
            "required_copies": "how many verified copies were required",
            "signer": "the public key that signed the archive, hex",
            "tip_hash": "the hash of the last block in the backup, hex",
            "verified_copies": "how many copies were read back and verified",
        },
    )
    create.add_argument("data_dir", metavar="DATA_DIR", help="the node's data directory")
    create.add_argument("--to", required=True, nargs="+", action="extend", metavar="DEST_DIR", help="an existing directory to store a copy in; give several")
    create.add_argument("--label", default="", metavar="TEXT", help="a note stored in the archive")
    create.add_argument("--genesis", default=None, metavar="FILE", help="the genesis file (default: genesis.json in DATA_DIR)")
    create.add_argument("--store-dir", default=BLOCK_STORE_DIR, metavar="NAME", help="the block store inside DATA_DIR (default: %(default)s; '' if DATA_DIR is the store)")
    create.add_argument("--exclude", action="append", default=None, metavar="PATTERN", help="leave out files and directories matching this shell pattern; repeat")
    create.add_argument("--min-copies", type=int, default=None, metavar="N", help=f"verified copies required (default: {DEFAULT_MIN_COPIES}, or one per destination if fewer)")
    _add_manager_options(create, signer_required=True)

    listing = add_command(
        commands,
        "list",
        _list,
        "list the backups at the destinations, newest first",
        "List the backups found in the --from directories, newest first, and for each copy whether "
        "it decrypts and carries a trusted signature.  A copy that fails is listed as FAILED and the "
        "exit status stays 0: use 'backup verify' for a check that fails loudly.",
        writes="nothing at the destinations; " + _TEMPORARY,
        refuses=_READ_REFUSES + " (such a copy is listed as failed, never as a backup); to pass off an "
        "incomplete list as the whole: a destination that cannot be listed is named and the exit status is 1.",
        json_keys={
            "backups": f"a list, newest first, of {{backup, bytes, copies: [{_COPY}], created, files, label, "
            "signer, verified}}; bytes, files, label and signer are null when no copy verifies",
            "unlisted": f"the destinations that could not be listed, each {_COPY} with an empty object_name "
            "(exit status 1 unless empty)",
        },
    )
    verify = add_command(
        commands,
        "verify",
        _verify,
        "fully verify every backup copy at every destination",
        "Read every backup copy in the --from directories and verify it: it must decrypt under the "
        "backup key, be intact, and be signed by a trusted key.",
        writes="nothing at the destinations; " + _TEMPORARY,
        refuses="to report success when it verified nothing: exit status 1 if no backup is found at "
        "any destination, and if any single copy fails; " + _READ_REFUSES + ".",
        json_keys={
            "copies": f"one {_COPY} per copy found",
            "failed": "how many copies did not verify (exit status 1 unless 0)",
            "verified": "how many copies verified (exit status 1 if 0)",
        },
    )
    restore = add_command(
        commands,
        "restore",
        _restore,
        "restore the newest backup whose whole chain verifies",
        "Restore a node's data directory from the newest backup that verifies.  Each candidate is "
        "decrypted, checked against its trusted signature, and its whole chain verified against the "
        "genesis document before anything is put in place; a backup that fails is passed over for "
        "the next older one, and the output says which were passed over.",
        writes="the directory NEW_DIR (--into), put in place only once the backup verified; "
        + _TEMPORARY + "  The --from directories are only read.",
        refuses="to restore over existing data: NEW_DIR must be absent or empty, and there is no "
        "option to force it; " + _READ_REFUSES + "; a chain that does not verify against --genesis; a "
        "chain that ends below --min-height (without --min-height it warns that an older state "
        "cannot be told from the newest).  When it refuses, NEW_DIR is left as it was.",
        json_keys={
            "backup": "the archive that was restored",
            "created": "when that backup was made, UTC, YYYY-MM-DDTHH:MM:SSZ",
            "destination": "the destination it was read from (dest1 is the first --from directory)",
            "directory": "that destination's directory",
            "height": "the height of the restored chain",
            "into": "the restored data directory",
            "label": "the backup's label",
            "passed_over": f"the copies that were tried and refused, each {_COPY}",
            "recovered_bytes": "bytes of an incomplete final record removed from the restored store (0 normally)",
            "signer": "the public key that signed the archive, hex",
            "tip_hash": "the hash of the last restored block, hex",
        },
    )
    for parser in (listing, verify, restore):
        parser.add_argument("--from", dest="sources", required=True, nargs="+", action="extend", metavar="DEST_DIR", help="a directory that holds backup copies; give several")
        _add_manager_options(parser, signer_required=False)
    restore.add_argument("--into", required=True, metavar="NEW_DIR", help="where to restore; must be absent or empty")
    restore.add_argument("--genesis", required=True, metavar="FILE", help="the genesis file the chain must verify against")
    restore.add_argument("--min-height", type=int, default=None, metavar="N", help="refuse a backup whose chain ends below this height (rollback protection)")
    restore.add_argument("--archive", default=None, metavar="NAME", help="restore this backup instead of the newest")
    restore.add_argument("--store-dir", default=BLOCK_STORE_DIR, metavar="NAME", help="the block store inside the data directory (default: %(default)s)")
