"""The data directory of one node.

::

    <root>/                    0700
        genesis.json           the genesis document (canonical JSON)
        config.json            NodeConfig
        blocks/                the block store
        guard/                 the validator's sign guard (and write-ahead log)
        snapshots/             state snapshots
        keys/                  0700
            validator.json     the node key, an encrypted keystore file, 0600

``create_data_dir`` makes it, ``open_data_dir`` checks one that exists.  A
directory or key file that others can read or write is refused instead of
silently repaired: somebody should look at why it is like that.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Optional, Union

from ..chain.genesis import Genesis, fsync_directory
from ..crypto import keystore
from ..crypto.sigs import SEED_BYTES, SigningKey
from ..errors import CryptoError, StorageError
from .config import NodeConfig

DIR_MODE = 0o700
KEY_FILE_MODE = 0o600
KEY_KIND = "medivote/node/ed25519"

GENESIS_NAME = "genesis.json"
CONFIG_NAME = "config.json"
BLOCKS_NAME = "blocks"
GUARD_NAME = "guard"
SNAPSHOTS_NAME = "snapshots"
KEYS_NAME = "keys"
KEY_FILE_NAME = "validator.json"

PathLike = Union[str, "os.PathLike[str]"]


@dataclass(frozen=True)
class DataDir:
    """The paths inside one data directory."""

    root: str

    @property
    def genesis_path(self) -> str:
        return os.path.join(self.root, GENESIS_NAME)

    @property
    def config_path(self) -> str:
        return os.path.join(self.root, CONFIG_NAME)

    @property
    def blocks_dir(self) -> str:
        return os.path.join(self.root, BLOCKS_NAME)

    @property
    def guard_dir(self) -> str:
        return os.path.join(self.root, GUARD_NAME)

    @property
    def snapshots_dir(self) -> str:
        return os.path.join(self.root, SNAPSHOTS_NAME)

    @property
    def keys_dir(self) -> str:
        return os.path.join(self.root, KEYS_NAME)

    @property
    def key_path(self) -> str:
        return os.path.join(self.keys_dir, KEY_FILE_NAME)

    def directories(self) -> tuple[str, ...]:
        return (self.root, self.blocks_dir, self.guard_dir, self.snapshots_dir, self.keys_dir)

    # -- contents --------------------------------------------------------------------

    def load_genesis(self) -> Genesis:
        return Genesis.load(self.genesis_path)

    def load_config(self) -> NodeConfig:
        return NodeConfig.load(self.config_path)

    def save_config(self, config: NodeConfig) -> None:
        config.save(self.config_path)

    def has_key(self) -> bool:
        return os.path.lexists(self.key_path)

    def save_key(self, key: SigningKey, password: str, *, scrypt_n: int = keystore.DEFAULT_SCRYPT_N) -> None:
        """Encrypt the node key under ``password`` and write it (0600).  Refuses to replace one."""
        if not isinstance(key, SigningKey):
            raise StorageError("the node key must be a SigningKey")
        obj = keystore.encrypt_key(
            key.seed, password, kind=KEY_KIND, public=key.public_key.hex(), scrypt_n=scrypt_n
        )
        keystore.save_keyfile(self.key_path, obj)

    def load_key(self, password: str) -> SigningKey:
        """Decrypt the node key.  ``CryptoError`` for a wrong password, ``StorageError`` for a bad file."""
        check_private(self.key_path, directory=False)
        obj = keystore.load_keyfile(self.key_path)
        kind, secret = keystore.decrypt_key(obj, password)
        if kind != KEY_KIND or len(secret) != SEED_BYTES:
            raise CryptoError("the key file does not hold a node key")
        key = SigningKey(secret)
        if obj["public"] != key.public_key.hex():
            raise CryptoError("the key file's public label does not match its key")
        return key


def check_private(path: str, *, directory: bool) -> None:
    """Refuse ``path`` unless it is a real directory (or regular file) only its owner can use."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise StorageError(f"could not inspect {path}: {exc.strerror or exc}") from exc
    if directory and not stat.S_ISDIR(info.st_mode):
        raise StorageError(f"{path} is not a directory")
    if not directory and not stat.S_ISREG(info.st_mode):
        raise StorageError(f"{path} is not a regular file")
    if info.st_mode & 0o077:
        raise StorageError(
            f"{path} is accessible to other users (mode {stat.S_IMODE(info.st_mode):04o}); "
            f"expected {(DIR_MODE if directory else KEY_FILE_MODE):04o}"
        )
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise StorageError(f"{path} belongs to another user")


def create_data_dir(
    root: PathLike,
    *,
    genesis: Genesis,
    config: Optional[NodeConfig] = None,
    key: Optional[SigningKey] = None,
    password: Optional[str] = None,
    scrypt_n: int = keystore.DEFAULT_SCRYPT_N,
) -> DataDir:
    """Create a new data directory with the genesis document, a configuration and (optionally) the node key.

    ``root`` must not exist or be an empty directory.  Raises ``StorageError``.
    """
    if not isinstance(genesis, Genesis):
        raise StorageError("a genesis document is required")
    if (key is None) != (password is None):
        raise StorageError("give both a key and a password, or neither")
    layout = DataDir(os.path.abspath(os.fspath(root)))
    try:
        if os.path.lexists(layout.root):
            if not os.path.isdir(layout.root) or os.path.islink(layout.root) or os.listdir(layout.root):
                raise StorageError(f"{layout.root} exists and is not an empty directory")
        for directory in layout.directories():
            os.makedirs(directory, mode=DIR_MODE, exist_ok=True)
            os.chmod(directory, DIR_MODE)  # makedirs applies the umask and keeps an existing mode
    except OSError as exc:
        raise StorageError(f"could not create {layout.root}: {exc.strerror or exc}") from exc
    genesis.save(layout.genesis_path)
    layout.save_config(config if config is not None else NodeConfig())
    if key is not None and password is not None:
        layout.save_key(key, password, scrypt_n=scrypt_n)
    try:
        for directory in layout.directories():
            fsync_directory(directory)
    except OSError as exc:
        raise StorageError(f"could not sync {layout.root}: {exc.strerror or exc}") from exc
    return layout


def open_data_dir(root: PathLike) -> DataDir:
    """Check an existing data directory: every directory private, the key file (if any) private."""
    layout = DataDir(os.path.abspath(os.fspath(root)))
    for directory in layout.directories():
        check_private(directory, directory=True)
    for path in (layout.genesis_path, layout.config_path):
        if not os.path.isfile(path):
            raise StorageError(f"{path} is missing")
    if layout.has_key():
        check_private(layout.key_path, directory=False)
    return layout
