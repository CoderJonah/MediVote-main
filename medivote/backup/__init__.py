"""Backups: encrypted signed archives, key splitting, replication and restore.

A node's data directory can be backed up to several places and restored
after loss or corruption without trusting the storage.

    secretshare    split the backup key among several holders (Shamir, GF(256))
    archive        the archive format: create, verify, extract
    destinations   where archives are stored
    manager        replication, verification, retention and restore

This layer backs up a directory tree and knows nothing about blocks; chain
re-verification after a restore plugs in through ``post_restore_check``.
"""

from .archive import (
    ArchiveInfo,
    create_archive,
    extract_archive,
    read_archive_info,
    verify_archive,
)
from .destinations import Destination, LocalDirectoryDestination
from .manager import (
    BackupFailed,
    BackupManager,
    BackupRecord,
    BackupReport,
    CopyStatus,
    PruneFailed,
    RestoreReport,
    RetentionPolicy,
    archive_object_name,
)
from .secretshare import recover_secret, share_from_text, share_to_text, split_secret

__all__ = [
    "ArchiveInfo",
    "BackupFailed",
    "BackupManager",
    "BackupRecord",
    "BackupReport",
    "CopyStatus",
    "Destination",
    "LocalDirectoryDestination",
    "PruneFailed",
    "RestoreReport",
    "RetentionPolicy",
    "archive_object_name",
    "create_archive",
    "extract_archive",
    "read_archive_info",
    "recover_secret",
    "share_from_text",
    "share_to_text",
    "split_secret",
    "verify_archive",
]
