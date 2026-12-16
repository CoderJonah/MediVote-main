"""``medivote keys``: make, inspect and re-encrypt key files.

A key file (``medivote.crypto.keystore``) holds one secret key encrypted
under a password, and in the clear its *kind* and its public key.

==================  ==========  =============================================
kind                key type    used for
==================  ==========  =============================================
validator           Ed25519     signing blocks and consensus votes
admin               Ed25519     creating elections
registrar           Ed25519     putting voter keys on the roll
trustee-sign        Ed25519     a trustee's signed messages
node                Ed25519     a node's identity and its backups' signature
trustee-transport   secp256k1   receiving key shares during key generation
voter               secp256k1   casting one ballot (the ring signature)
==================  ==========  =============================================

Ed25519 files hold the 32-byte seed; secp256k1 files hold the scalar as 32
bytes big endian (a ``voter`` file is exactly what
``medivote.protocol.voter.VoterKey.save`` writes).

No command here prints a secret key, and none takes a password as an
argument.  ``keys show`` needs no password: kind and public key are stored
in the clear.  They are *authenticated* only when the file is decrypted, so
without ``--verify`` they are what the file claims, and the output says so.
"""

from __future__ import annotations

import argparse
import os

from ..crypto import keystore
from ..crypto.group import random_scalar, scalar_to_bytes
from ..crypto.sigs import SigningKey
from .common import (
    BACKUP_KIND,
    ED25519_KINDS,
    EXIT_OK,
    KEY_KINDS,
    SECP256K1_KINDS,
    CliError,
    Subparsers,
    add_command,
    add_group,
    add_password_option,
    checked_public,
    decrypt_key_file,
    emit,
    load_key_file,
    password_from_args,
    safe_text,
    warn,
    write_key_file,
)

_ALL_KINDS: tuple[str, ...] = KEY_KINDS + (BACKUP_KIND,)


def _generate(kind: str) -> bytes:
    """A fresh secret key of ``kind`` from the operating system's random generator."""
    if kind in ED25519_KINDS:
        return SigningKey.generate().seed
    if kind in SECP256K1_KINDS:
        return scalar_to_bytes(random_scalar())
    raise CliError(f"cannot generate a key of kind {kind!r}")  # unreachable: argparse limits the choices


def _refuse_existing(path: str, what: str) -> None:
    if os.path.lexists(path):
        raise CliError(f"{what} {path!r} already exists; refusing to overwrite it")


def _new(args: argparse.Namespace) -> int:
    path: str = args.out
    _refuse_existing(path, "key file")  # before asking for a password that would then be wasted
    password = password_from_args(args, f"New password for {path}", new=True)
    public = write_key_file(path, _generate(args.kind), password, args.kind)
    emit(
        args,
        {"file": path, "kind": args.kind, "public_key": public},
        [f"kind: {args.kind}", f"public key: {public}", f"key file: {safe_text(path)}"],
    )
    return EXIT_OK


_UNVERIFIED = "no (this is what the file claims; use --verify to check it against the secret key)"
_VERIFIED = "yes (the file decrypts and the public key belongs to the secret key)"
_DECRYPTS_ONLY = "partly (the file decrypts; this version cannot derive the public key of a key of this kind)"


def _show(args: argparse.Namespace) -> int:
    path: str = args.file
    obj = load_key_file(path, "FILE")
    kind: str = obj["kind"]
    public: str = obj["public"]
    decrypted = checked = False
    if args.verify or not public:
        # Nothing to show without the password (no public label), or the caller wants proof.
        password = password_from_args(args, f"Password for {path}")
        kind, secret = decrypt_key_file(path, obj, password)
        decrypted = True
        if kind in _ALL_KINDS:
            public = checked_public(kind, secret, public, path)
            checked = True
    emit(
        args,
        {
            "decrypted": decrypted,
            "file": path,
            "kind": kind,
            "public_key": public,
            "scrypt_n": obj["n"],
            "verified": checked,
        },
        [
            f"kind: {safe_text(kind)}",
            f"public key: {safe_text(public) if public else '(not recorded)'}",
            f"key file: {safe_text(path)}",
            "verified: " + (_VERIFIED if checked else _DECRYPTS_ONLY if decrypted else _UNVERIFIED),
        ],
    )
    if args.verify and not checked:
        # The check that was asked for could not be made.  The output above says so, but a
        # script goes by the exit status: 0 would let an unchecked label pass as a verified one.
        raise CliError(
            f"{path!r} decrypts, but this version cannot derive the public key of a key of kind "
            f"{safe_text(kind)!r}: the recorded public key was not verified"
        )
    return EXIT_OK


def _passwd(args: argparse.Namespace) -> int:
    path: str = args.file
    if os.path.islink(path):
        # Reading would follow the link and writing would replace it: the link would become a
        # new key file and the file behind it would keep its old password, under "password changed".
        raise CliError(
            f"{path!r} is a symbolic link; name the key file itself, so that the file whose "
            "password changes is the one that is used"
        )
    obj = load_key_file(path, "FILE")
    try:
        if os.lstat(path).st_nlink > 1:
            warn(f"{path!r} has other names (hard links); those keep the old password")
    except OSError:
        pass
    old = password_from_args(args, f"Current password for {path}")
    kind, secret = decrypt_key_file(path, obj, old)
    public: str = obj["public"]
    known = kind in _ALL_KINDS
    if known:
        public = checked_public(kind, secret, public, path)
    new = password_from_args(args, f"New password for {path}", flag="--new-password-file", new=True)
    if known:
        write_key_file(path, secret, new, kind, overwrite=True)
    else:
        # A kind this version does not know: keep its label and its cost exactly as they are.
        fresh = keystore.encrypt_key(secret, new, kind=kind, public=public, scrypt_n=obj["n"])
        keystore.save_keyfile(path, fresh, overwrite=True)
    emit(
        args,
        {"file": path, "kind": kind, "public_key": public},
        [
            f"password changed: {safe_text(path)}",
            f"kind: {safe_text(kind)}",
            f"public key: {safe_text(public) if public else '(not recorded)'}",
            "note: copies and backups of the old file still open with the old password",
        ],
    )
    return EXIT_OK


_KEY_JSON = {
    "file": "the key file's path, as given",
    "kind": "what the key is for (validator, admin, ...)",
    "public_key": "the public key in lower-case hex (64 digits for Ed25519 kinds, 66 for secp256k1 kinds)",
}


def register(subparsers: Subparsers) -> None:
    """Add the ``keys`` group."""
    commands = add_group(
        subparsers,
        "keys",
        "create, inspect and re-encrypt key files",
        "Key files hold one secret key encrypted under a password (scrypt + AES-256-GCM).",
    )
    new = add_command(
        commands,
        "new",
        _new,
        "create a key and store it in a new encrypted key file",
        "Create a key, store it encrypted under a password in a new key file and print its public key.",
        writes="the key file FILE (--out), readable by its owner only (mode 0600).  Nothing else.",
        refuses="to replace or write through anything that already exists at FILE (there is no option "
        "to force it: move the old file away first); an empty password; a password given as an "
        "argument.  The secret key is never printed.",
        json_keys=_KEY_JSON,
    )
    new.add_argument("--kind", required=True, choices=KEY_KINDS, help="what the key is for")
    new.add_argument("--out", required=True, metavar="FILE", help="the key file to create")
    add_password_option(new, what="the new key file's password")

    show = add_command(
        commands,
        "show",
        _show,
        "print a key file's kind and public key",
        "Print the kind and public key recorded in a key file.  No password is needed unless "
        "the file records no public key or --verify is given.  Without --verify the two are what "
        "the file claims (they are authenticated only by decrypting it), and the output says so.",
        writes="nothing.",
        refuses="a file that is not a key file; with --verify, a wrong password, a file whose "
        "recorded public key does not belong to the secret key inside, and (exit status 1 after the "
        "output) a key of a kind whose public key this version cannot derive, because it could not "
        "be verified.  The secret key is never printed.",
        json_keys={
            **_KEY_JSON,
            "decrypted": "true if the file was decrypted with the password",
            "scrypt_n": "the scrypt cost the file was encrypted with",
            "verified": "true only if the public key was derived from the decrypted secret key and matches",
        },
    )
    show.add_argument("file", metavar="FILE", help="the key file")
    show.add_argument(
        "--verify",
        action="store_true",
        help="ask for the password and check that the public key belongs to the secret key",
    )
    add_password_option(show)

    passwd = add_command(
        commands,
        "passwd",
        _passwd,
        "re-encrypt a key file under a new password",
        "Decrypt a key file with its current password and replace it with the same key encrypted "
        "under a new password.",
        writes="FILE, replaced in one step (mode 0600): it holds the old or the new encryption, never "
        "half of each.  Copies and backups of the old file still open with the old password.",
        refuses="a wrong current password, an empty new password, a FILE that is a symbolic link (the "
        "file behind it would keep its old password), and a file whose recorded public key "
        "does not belong to its secret key; in each case FILE is left exactly as it was.",
        json_keys=_KEY_JSON,
    )
    passwd.add_argument("file", metavar="FILE", help="the key file")
    add_password_option(passwd, what="the current password")
    add_password_option(passwd, "--new-password-file", "the new password")
