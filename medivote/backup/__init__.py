"""Backups: encrypted signed archives, key splitting, replication and restore.

A node's data directory can be backed up to several places and restored
after loss or corruption without trusting the storage.

    secretshare    split the backup key among several holders (Shamir, GF(256))
    archive        the archive format: create, verify, extract
    destinations   where archives are stored
    manager        replication, verification, retention and restore
    chain          a node's data directory: consistent copy, chain re-verification
                   on restore, rollback protection, key custodians

Everything exported here backs up a directory tree and knows nothing about
blocks; chain re-verification after a restore plugs in through
``post_restore_check``.  ``medivote.backup.chain`` is the one module that
imports ``medivote.chain``, and it is imported by name, not from here.
"""

from .archive import (
    ArchiveInfo,
    create_archive,
    extract_archive,
    read_archive_info,
    read_unverified_archive_info,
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
    "read_unverified_archive_info",
    "recover_secret",
    "share_from_text",
    "share_to_text",
    "split_secret",
    "verify_archive",
]
