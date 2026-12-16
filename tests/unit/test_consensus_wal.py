"""The write-ahead log (medivote/chain/consensus/wal.py) and what ConsensusCore does
with it: the file format and its failure modes first, then persistence before
release, recovery after a crash at every point, reconciliation with the sign
guard, and the stall that a restart without a log can cause.
"""

import os
import random
import stat

import pytest
from pathlib import Path

from medivote.chain.commit import PRECOMMIT, PREVOTE, SIG_TAG_VOTE, vote_sign_bytes
from medivote.chain.consensus import wal as wal_module
from medivote.chain.consensus.core import Broadcast, ConsensusCore, sign_digest
from medivote.chain.consensus.messages import (
    DEFAULT_MAX_VALUE_BYTES,
    MAX_ROUND,
    PROPOSE,
    SIG_TAG_PROPOSAL,
    Proposal,
    ProposalHeader,
    Vote,
    proposal_sign_bytes,
    sign_proposal,
    sign_vote,
)
from medivote.chain.consensus.signguard import SignGuard
from medivote.chain.consensus.sim import NetworkConfig, Simulation
from medivote.chain.consensus.wal import (
    PolkaSeen,
    ProposalLogged,
    RoundEntered,
    UnknownLock,
    ValueLogged,
    VoteSigned,
    WriteAheadLog,
    record_from_obj,
    record_to_obj,
)
from medivote.codec import canonical_bytes, canonical_loads, tagged_hash, to_hex
from medivote.crypto.sigs import SigningKey
from medivote.errors import ConsensusError, StorageError

from .test_consensus_core import (
    CHAIN,
    HEIGHT,
    V1,
    V2,
    V3,
    App,
    Bench,
    decisions,
    enter_round,
    lock,
    one_vote,
    precommit_timeout,
    propose_timeout,
    sent,
    timers,
    vid,
)

ME = bytes(range(32))  # the file does not care whose key this is
WAL_TAG = "medivote/consensus/wal"


def sample_records(bench):
    """One record of every kind (they need not make sense together: the file does not check)."""
    header = ProposalHeader.of(bench.proposal(0, V1), vid(V1))
    prevotes = tuple(bench.prevote(i, 0, V1) for i in (0, 1, 2))
    return [
        RoundEntered(0),
        ValueLogged(V1),
        ProposalLogged(header),
        VoteSigned(bench.prevote(1, 0, V1)),
        PolkaSeen(0, vid(V1), True, prevotes),
        VoteSigned(bench.precommit(1, 0, V1)),
        UnknownLock(3),
        RoundEntered(1),
        PolkaSeen(1, vid(V2), False, prevotes[:1]),
        VoteSigned(bench.prevote(1, 1, None)),
    ]


def write_log(path, records, one_by_one=True):
    log = WriteAheadLog(path)
    assert log.begin(CHAIN, HEIGHT, ME) == ()
    if one_by_one:
        for record in records:
            log.append(record)
    else:
        log.append(*records)
    log.close()
    return path.read_bytes()


def read_log(path, **kwargs):
    log = WriteAheadLog(path, **kwargs)
    try:
        return log.begin(CHAIN, HEIGHT, ME)
    finally:
        log.close()


def line(previous, obj):
    """One log line as the format defines it, built independently of the module."""
    payload = canonical_bytes(obj)
    digest = tagged_hash(WAL_TAG, previous, payload)
    return digest, to_hex(digest).encode() + b" " + payload + b"\n"


def records_on_disk(path):
    """Decode the file without opening it as a log (it may be locked by a core)."""
    lines = path.read_bytes().split(b"\n")[:-1]
    return [record_from_obj(canonical_loads(entry[65:])) for entry in lines[1:]]


# -- the file ------------------------------------------------------------------------


def test_every_kind_of_record_survives_a_round_trip(tmp_path):
    records = sample_records(Bench())
    for record in records:
        assert record_from_obj(record_to_obj(record)) == record
        assert canonical_loads(canonical_bytes(record_to_obj(record))) == record_to_obj(record)
    path = tmp_path / "wal"
    log = WriteAheadLog(path)
    assert log.height is None and not log.closed and log.path == str(path)
    assert log.begin(CHAIN, HEIGHT, ME) == () and log.height == HEIGHT
    log.append(*records[:4])
    log.append()  # nothing: allowed, writes nothing
    log.append(records[4])
    log.append(*records[5:])
    log.close()
    assert log.closed
    again = WriteAheadLog(path)
    assert again.begin(CHAIN, HEIGHT, ME) == tuple(records)
    again.append(RoundEntered(2))  # the chain of digests continues over a reopen
    assert again.begin(CHAIN, HEIGHT, ME) == tuple(records) + (RoundEntered(2),)  # re-read from disk
    again.close()
    assert read_log(path) == tuple(records) + (RoundEntered(2),)


def test_the_file_is_what_the_format_says(tmp_path):
    """An independent encoder produces the same bytes, so the format is pinned down."""
    records = sample_records(Bench())
    data = write_log(tmp_path / "wal", records)
    digest, expected = line(
        bytes(32), {"chain_id": CHAIN, "height": HEIGHT, "kind": "open", "validator": ME.hex(), "version": 1}
    )
    for record in records:
        digest, encoded = line(digest, record_to_obj(record))
        expected += encoded
    assert data == expected
    assert record_to_obj(RoundEntered(4)) == {"kind": "round", "round": 4}
    assert record_to_obj(UnknownLock(4)) == {"kind": "unknown_lock", "round": 4}
    assert record_to_obj(ValueLogged(b"\x01\xff")) == {"kind": "value", "value": "01ff"}
    with pytest.raises(StorageError):
        record_to_obj("round")


def bad_record_objects():
    good = [record_to_obj(record) for record in sample_records(Bench())]
    round_, value, proposal, vote, polka = good[:5]
    return {
        "not a dict": ["round", 0],
        "no kind": {"round": 0},
        "kind is not text": {"kind": 1, "round": 0},
        "unknown kind": {"kind": "lock", "round": 0},
        "a second header": {"chain_id": CHAIN, "height": HEIGHT, "kind": "open", "validator": ME.hex(), "version": 1},
        "extra key": {**round_, "step": "propose"},
        "missing key": {"kind": "round"},
        "round is a bool": {"kind": "round", "round": True},
        "round is negative": {"kind": "round", "round": -1},
        "round is too large": {"kind": "round", "round": MAX_ROUND + 1},
        "round is text": {"kind": "unknown_lock", "round": "0"},
        "unknown lock extra key": {"kind": "unknown_lock", "round": 0, "value": "00"},
        "value is not hex": {"kind": "value", "value": "zz"},
        "value is upper case hex": {"kind": "value", "value": "AB"},
        "value is odd hex": {"kind": "value", "value": "abc"},
        "value is not text": {"kind": "value", "value": 5},
        "value is too large": {"kind": "value", "value": "00" * 65},
        "proposal header is malformed": {"kind": "proposal", "header": {**proposal["header"], "round": -1}},
        "proposal header is not a dict": {"kind": "proposal", "header": "x"},
        "proposal with a value": {**proposal, "value": "00"},
        "vote is malformed": {"kind": "vote", "vote": {**vote["vote"], "type": "commit"}},
        "vote is a list": {"kind": "vote", "vote": [vote["vote"]]},
        "polka locked is not a bool": {**polka, "locked": 1},
        "polka without prevotes": {**polka, "prevotes": []},
        "polka prevotes is not a list": {**polka, "prevotes": {"0": polka["prevotes"][0]}},
        "polka prevotes is a number": {**polka, "prevotes": 3},
        "polka prevotes is text": {**polka, "prevotes": "votes"},
        "polka with too many prevotes": {**polka, "prevotes": polka["prevotes"] * 67},
        "polka value id too short": {**polka, "value_id": "00"},
        "polka value id is not text": {**polka, "value_id": None},
        "polka round is a bool": {**polka, "round": False},
        "polka with a malformed vote": {**polka, "prevotes": [1]},
        "polka missing key": {key: polka[key] for key in polka if key != "locked"},
    }


@pytest.mark.parametrize("name", sorted(bad_record_objects()))
def test_record_decoding_is_strict(name):
    with pytest.raises(StorageError):
        record_from_obj(bad_record_objects()[name], 64)


def test_a_malformed_record_in_the_file_raises_even_with_a_good_checksum(tmp_path):
    for name, obj in bad_record_objects().items():
        if not isinstance(obj, dict):
            continue  # the file check is about records that decode as JSON objects
        path = tmp_path / "wal"
        digest, data = line(
            bytes(32), {"chain_id": CHAIN, "height": HEIGHT, "kind": "open", "validator": ME.hex(), "version": 1}
        )
        path.write_bytes(data + line(digest, obj)[1])
        with pytest.raises(StorageError):
            WriteAheadLog(path, max_value_bytes=64)
        assert path.read_bytes() == data + line(digest, obj)[1], name  # left as it was
        path.unlink()


def test_a_torn_final_record_is_discarded_wherever_it_was_cut(tmp_path):
    records = sample_records(Bench())
    path = tmp_path / "wal"
    data = write_log(path, records)
    last_start = data.rfind(b"\n", 0, len(data) - 1) + 1
    assert len(data) - last_start > 300  # the last record is a vote: a few hundred bytes
    for cut in range(last_start, len(data)):
        path.write_bytes(data[:cut])
        assert read_log(path) == tuple(records[:-1]), cut
        assert path.read_bytes() == data[:last_start], cut  # and the fragment is gone from the file
    # after the repair the log is appended to as if the torn record had never been started
    path.write_bytes(data[: last_start + 100])
    log = WriteAheadLog(path)
    assert log.begin(CHAIN, HEIGHT, ME) == tuple(records[:-1])
    log.append(records[-1], RoundEntered(9))
    log.close()
    assert path.read_bytes()[: len(data)] == data
    assert read_log(path) == tuple(records) + (RoundEntered(9),)


def test_a_zero_filled_tail_is_a_torn_record_too(tmp_path):
    """A file system may extend the file before the data arrives; the tail then reads as zeros."""
    records = sample_records(Bench())
    path = tmp_path / "wal"
    data = write_log(path, records)
    for tail in (b"\x00", b"\x00" * 500, data[-200:-100] and b"ab12" + b"\x00" * 50):
        path.write_bytes(data + tail)
        assert read_log(path) == tuple(records)
        assert path.read_bytes() == data


@pytest.mark.parametrize(
    "tail",
    [
        b"garbage",  # not the start of a line
        b"ABCDEF",  # digests are lower case
        b"0" * 64 + b"x",  # 64 digits must be followed by a space
        b"0" * 65,
        b"\x00" * 10 + b"ab",  # zeros are only accepted at the very end
        b" ",
        b"a" * 64 + b" " + b"a" * (2 * 16 + 128 * 1024 + 1),  # longer than any record can be
    ],
    ids=["text", "upper", "no-space", "65-digits", "zeros-first", "space", "too-long"],
)
def test_a_tail_that_is_not_a_torn_record_raises_and_is_left_alone(tmp_path, tail):
    records = sample_records(Bench())
    path = tmp_path / "wal"
    data = write_log(path, records)
    path.write_bytes(data + tail)
    with pytest.raises(StorageError):
        WriteAheadLog(path, max_value_bytes=16 if len(tail) > 1000 else DEFAULT_MAX_VALUE_BYTES)
    assert path.read_bytes() == data + tail


def test_every_flipped_bit_before_the_final_newline_raises(tmp_path):
    """Corruption anywhere but in a torn tail is an error, never a silently shorter log."""
    records = sample_records(Bench())[:3]
    path = tmp_path / "wal"
    data = write_log(path, records)
    for position in range(len(data) - 1):
        damaged = bytearray(data)
        damaged[position] ^= 1
        path.write_bytes(bytes(damaged))
        with pytest.raises(StorageError):
            WriteAheadLog(path)
        assert path.read_bytes() == bytes(damaged), position  # not "repaired"
    # The one exception is the final newline: without it the last record is, by definition, torn.
    path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    with pytest.raises(StorageError):  # ... but only if what is there could be an unfinished line
        WriteAheadLog(path)
    path.write_bytes(data[:-1])
    assert read_log(path) == tuple(records[:-1])


def test_dropped_repeated_reordered_and_foreign_lines_are_detected(tmp_path):
    records = sample_records(Bench())
    path = tmp_path / "wal"
    data = write_log(path, records)
    lines = data.split(b"\n")[:-1]
    assert len(lines) == len(records) + 1

    def refused(new_lines):
        path.write_bytes(b"".join(entry + b"\n" for entry in new_lines))
        with pytest.raises(StorageError):
            WriteAheadLog(path)

    for index in range(len(lines) - 1):  # every line but the last one
        refused(lines[:index] + lines[index + 1 :])  # dropped
        refused(lines[:index] + [lines[index + 1], lines[index]] + lines[index + 2 :])  # swapped
    for index in range(len(lines)):
        refused(lines[: index + 1] + lines[index:])  # repeated
    other = (tmp_path / "other")
    foreign = write_log(other, [RoundEntered(5)] + records).split(b"\n")[:-1]
    refused(lines[:3] + [foreign[4]] + lines[4:])  # the same record, copied from another log
    refused(lines + [foreign[1]])
    # What the checksums cannot show is a log that ends early at a line boundary: that is a valid,
    # shorter log.  ConsensusCore notices it through the sign guard (see the reconciliation tests).
    path.write_bytes(b"".join(entry + b"\n" for entry in lines[:-1]))
    assert read_log(path) == tuple(records[:-1])


def test_the_first_line_must_be_a_header(tmp_path):
    path = tmp_path / "wal"
    good = {"chain_id": CHAIN, "height": HEIGHT, "kind": "open", "validator": ME.hex(), "version": 1}
    bad_headers = [
        {"kind": "round", "round": 0},
        {**good, "version": 2},
        {**good, "version": True},
        {**good, "extra": 1},
        {key: good[key] for key in good if key != "height"},
        {**good, "validator": ME.hex()[:-2]},
        {**good, "validator": 7},
        {**good, "chain_id": ""},
        {**good, "chain_id": 3},
        {**good, "height": -1},
        {**good, "height": True},
        {**good, "height": "8"},
        {**good, "kind": "header"},
    ]
    for obj in bad_headers:
        path.write_bytes(line(bytes(32), obj)[1])
        with pytest.raises(StorageError):
            WriteAheadLog(path)
    path.write_bytes(line(bytes(32), good)[1])
    assert read_log(path) == ()
    path.write_bytes(b"\n")  # an empty first line
    with pytest.raises(StorageError):
        WriteAheadLog(path)
    not_canonical = b'{"kind": "round", "round": 0}'
    path.write_bytes(
        line(bytes(32), good)[1]
        + to_hex(tagged_hash(WAL_TAG, line(bytes(32), good)[0], not_canonical)).encode()
        + b" "
        + not_canonical
        + b"\n"
    )
    with pytest.raises(StorageError, match="canonical"):
        WriteAheadLog(path)


def test_begin_binds_the_log_to_chain_height_and_validator(tmp_path):
    records = sample_records(Bench())
    path = tmp_path / "wal"
    data = write_log(path, records)
    for chain, height, validator in [
        ("other-chain", HEIGHT, ME),
        (CHAIN, HEIGHT, ME[::-1]),
        (CHAIN, HEIGHT - 1, ME),  # the log is from a later height than the one asked for
        ("other-chain", HEIGHT + 1, ME),  # another chain is never emptied, whatever the height
    ]:
        log = WriteAheadLog(path)
        with pytest.raises(StorageError):
            log.begin(chain, height, validator)
        log.close()
        assert path.read_bytes() == data
    assert read_log(path) == tuple(records)


def test_begin_checks_its_arguments_before_it_writes_a_header(tmp_path):
    """A header that could not be read back would make the log useless at the next start."""
    path = tmp_path / "wal"
    bad = [
        ("", HEIGHT, ME),
        (7, HEIGHT, ME),
        (CHAIN, -1, ME),
        (CHAIN, True, ME),
        (CHAIN, "8", ME),
        (CHAIN, 2**53, ME),
        (CHAIN, HEIGHT, ME[:31]),
        (CHAIN, HEIGHT, ME + b"\x00"),
        (CHAIN, HEIGHT, ME.hex()),
    ]
    for chain, height, validator in bad:
        log = WriteAheadLog(path)
        with pytest.raises(StorageError):
            log.begin(chain, height, validator)
        log.close()
        assert path.read_bytes() == b""
    log = WriteAheadLog(path)
    assert log.begin(CHAIN, 2**53 - 1, ME) == () and log.height == 2**53 - 1
    log.close()


def test_a_new_log_file_is_made_durable_in_its_directory(tmp_path, monkeypatch):
    """Creating a file is a change to the directory: without a sync of the directory a crash
    can leave the records of a height in a file that has no name."""
    synced = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)) or real_fsync(fd))
    WriteAheadLog(tmp_path / "wal").close()
    assert True in synced


def test_a_new_height_empties_the_log_in_place(tmp_path):
    records = sample_records(Bench())
    path = tmp_path / "wal"
    data = write_log(path, records)
    log = WriteAheadLog(path)
    assert log.height == HEIGHT
    assert log.begin(CHAIN, HEIGHT + 1, ME) == () and log.height == HEIGHT + 1
    log.append(RoundEntered(0))
    log.close()
    assert len(path.read_bytes()) < len(data) / 4
    log = WriteAheadLog(path)
    assert log.begin(CHAIN, HEIGHT + 1, ME) == (RoundEntered(0),)
    with pytest.raises(StorageError, match="later height"):
        log.begin(CHAIN, HEIGHT, ME)  # there is no way back
    log.close()


def test_append_needs_begin_and_an_open_log(tmp_path):
    path = tmp_path / "wal"
    log = WriteAheadLog(path)
    with pytest.raises(StorageError, match="begun"):
        log.append(RoundEntered(0))
    log.begin(CHAIN, HEIGHT, ME)
    log.append(RoundEntered(0))
    with pytest.raises(StorageError):
        log.append("round 1")  # not a record: nothing of the batch is written
    with pytest.raises(StorageError):
        log.append(RoundEntered(1), object())
    with pytest.raises(StorageError, match="encoded"):
        log.append(RoundEntered(1), RoundEntered(2.5))  # a record that has no canonical form
    log.close()
    log.close()  # twice is fine
    with pytest.raises(StorageError, match="closed"):
        log.append(RoundEntered(1))
    with pytest.raises(StorageError, match="closed"):
        log.begin(CHAIN, HEIGHT, ME)
    reopened = WriteAheadLog(path)
    with pytest.raises(StorageError, match="begun"):
        reopened.append(RoundEntered(1))  # a log that was read but not begun is not written to
    assert reopened.begin(CHAIN, HEIGHT, ME) == (RoundEntered(0),)
    reopened.close()


@pytest.mark.skipif(wal_module.fcntl is None, reason="no flock on this platform")
def test_one_log_cannot_be_open_twice(tmp_path):
    path = tmp_path / "wal"
    first = WriteAheadLog(path)
    first.begin(CHAIN, HEIGHT, ME)
    with pytest.raises(StorageError, match="in use"):
        WriteAheadLog(path)
    first.append(RoundEntered(0))  # the failed second open disturbed nothing
    first.close()
    second = WriteAheadLog(path)
    assert second.begin(CHAIN, HEIGHT, ME) == (RoundEntered(0),)
    second.close()


def test_symbolic_links_and_other_non_files_are_refused(tmp_path):
    target = tmp_path / "target"
    data = write_log(target, [RoundEntered(0)])
    link = tmp_path / "link"
    os.symlink(target, link)
    with pytest.raises(StorageError):
        WriteAheadLog(link)
    assert target.read_bytes() == data
    dangling = tmp_path / "dangling"
    os.symlink(tmp_path / "nowhere", dangling)
    with pytest.raises(StorageError):
        WriteAheadLog(dangling)
    assert not (tmp_path / "nowhere").exists()  # the link was not followed to create a file
    with pytest.raises(StorageError):
        WriteAheadLog(tmp_path)  # a directory
    with pytest.raises(StorageError):
        WriteAheadLog(tmp_path / "missing-directory" / "wal")
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(StorageError, match="regular"):
        WriteAheadLog(fifo)
    for bad in (0, -1, True, "64", 1.5):
        with pytest.raises(StorageError):
            WriteAheadLog(tmp_path / "x", max_value_bytes=bad)


def test_a_new_log_is_private_to_its_owner(tmp_path):
    path = tmp_path / "wal"
    old = os.umask(0)
    try:
        WriteAheadLog(path).close()
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_append_is_one_write_then_fsync_before_it_returns(tmp_path, monkeypatch):
    log = WriteAheadLog(tmp_path / "wal")
    log.begin(CHAIN, HEIGHT, ME)
    events = []
    real_write, real_fsync = os.write, os.fsync
    monkeypatch.setattr(wal_module.os, "write", lambda fd, data: events.append("write") or real_write(fd, data))
    monkeypatch.setattr(wal_module.os, "fsync", lambda fd: events.append("fsync") or real_fsync(fd))
    log.append(*sample_records(Bench()))
    assert events == ["write", "fsync"]
    log.close()


def test_a_write_that_fails_is_reported_and_leaves_no_half_batch(tmp_path, monkeypatch):
    path = tmp_path / "wal"
    log = WriteAheadLog(path)
    log.begin(CHAIN, HEIGHT, ME)
    log.append(RoundEntered(0))
    good = path.read_bytes()
    real_fsync, real_write = os.fsync, os.write
    calls = []

    def failing_fsync(fd):
        calls.append(fd)
        if len(calls) == 1:
            raise OSError("disk on fire")
        real_fsync(fd)

    monkeypatch.setattr(wal_module.os, "fsync", failing_fsync)
    with pytest.raises(StorageError, match="could not be written"):
        log.append(RoundEntered(1), RoundEntered(2))
    assert path.read_bytes() == good  # the batch that was not confirmed is cut off again
    with pytest.raises(StorageError, match="failed earlier"):
        log.append(RoundEntered(1))  # and nothing is written until the log was read back
    assert log.begin(CHAIN, HEIGHT, ME) == (RoundEntered(0),)
    log.append(RoundEntered(1))

    def short_write(fd, data):
        real_write(fd, bytes(data[:10]))
        raise OSError("no space left")

    monkeypatch.setattr(wal_module.os, "write", short_write)
    with pytest.raises(StorageError):
        log.append(RoundEntered(2))
    monkeypatch.undo()
    log.close()
    assert read_log(path) == (RoundEntered(0), RoundEntered(1))


def test_records_larger_than_the_limits_are_refused_both_ways(tmp_path):
    path = tmp_path / "wal"
    small = WriteAheadLog(path, max_value_bytes=16)
    small.begin(CHAIN, HEIGHT, ME)
    before = path.read_bytes()
    with pytest.raises(StorageError, match="too long"):
        small.append(RoundEntered(0), ValueLogged(b"x" * 200_000))
    assert path.read_bytes() == before
    small.append(ValueLogged(b"x" * 16))  # still usable: nothing was written
    small.close()
    big = WriteAheadLog(path)
    big.begin(CHAIN, HEIGHT, ME)
    big.append(ValueLogged(b"y" * 17))
    big.close()
    with pytest.raises(StorageError):
        WriteAheadLog(path, max_value_bytes=16)  # a value above this reader's limit
    long = tmp_path / "long"
    big = WriteAheadLog(long)
    big.begin(CHAIN, HEIGHT, ME)
    big.append(ValueLogged(b"z" * 200_000))
    big.close()
    with pytest.raises(StorageError, match="too long"):  # refused by its length, before it is hashed or parsed
        WriteAheadLog(long, max_value_bytes=16)


# -- ConsensusCore with a log ----------------------------------------------------------


class SpyLog(WriteAheadLog):
    """Remembers what is durably on disk, and can be told to fail."""

    def __init__(self, path):
        super().__init__(path)
        self.durable = []
        self.fail = False

    def append(self, *records):
        if self.fail:
            raise StorageError("no space left on device")
        super().append(*records)
        self.durable.extend(records)


class SpyGuard(SignGuard):
    """Notes what the log held at the moment each signature was authorized."""

    def __init__(self, path, log):
        super().__init__(path)
        self.log = log
        self.asked = []

    def authorize(self, height, round_, step, digest):
        self.asked.append((round_, step, digest, list(self.log.durable)))
        return super().authorize(height, round_, step, digest)


class Disk:
    """The files of one validator.  ``boot`` builds a core from them as a new process would."""

    def __init__(self, tmp_path, bench, index):
        self.bench, self.index = bench, index
        self.guard_path = tmp_path / f"validator{index}.guard"
        self.wal_path = tmp_path / f"validator{index}.wal"
        self.wal = None

    def boot(self, guard=True, wal=True, **kwargs):
        self.crash()
        self.wal = WriteAheadLog(self.wal_path) if wal else None
        guard_object = SignGuard(self.guard_path if guard is True else None) if guard is not False else None
        return self.bench.core(self.index, wal=self.wal, sign_guard=guard_object, **kwargs)

    def crash(self):
        if self.wal is not None:
            self.wal.close()
            self.wal = None

    def records(self):
        return records_on_disk(self.wal_path)


def forget_guard(path):
    """Make the guard at ``path`` one that never signed: another disk state for the test to
    start from.  (Review: the record alone no longer suffices.  A guard whose record is gone
    while its lock file says it has signed refuses to load, so the lock file goes too.)"""
    path.unlink()
    Path(str(path) + ".lock").unlink()


def lock_state(core):
    return (core.round, core.step, core.locked_round, core.locked_value, core.valid_round, core.valid_value)


def test_the_new_arguments_are_checked_and_optional():
    bench = Bench()
    for bad in ("wal.log", 3, object()):
        with pytest.raises(ConsensusError):
            bench.core(1, wal=bad)
    for bad in (0, -1, True, "4", 2.5):
        with pytest.raises(ConsensusError):
            bench.core(1, max_round_lookbehind=bad)
    core = bench.core(1, wal=None, max_round_lookbehind=None)  # the defaults, spelled out
    assert core.wal_failed is False and core.proposal_evidence == ()


def test_an_observer_leaves_the_log_alone(tmp_path):
    bench = Bench()
    path = tmp_path / "wal"
    log = WriteAheadLog(path)
    observer = bench.core(None, wal=log)
    outsider = ConsensusCore(
        chain_id=CHAIN, height=HEIGHT, validators=bench.validators, key=SigningKey(b"\x77" * 32), app=App(), wal=log
    )
    for core in (observer, outsider):
        core.start()
        bench.feed(core, bench.proposal(0, V1), *(bench.prevote(i, 0, V1) for i in range(4)))
    assert path.read_bytes() == b""  # nobody who cannot sign writes a log


def run_to_round_one(bench, core):
    """Validator 1 locks V1 in round 0, sees the round fail and proposes V1 again in round 1."""
    steps = [core.start()]
    steps.append(bench.feed(core, bench.proposal(0, V1)))
    steps.append(bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(2, 0, V1)))
    steps.append(bench.feed(core, bench.precommit(2, 0, None), bench.precommit(3, 0, None)))
    steps.append(bench.feed(core, precommit_timeout(0)))
    return steps


def test_everything_is_on_disk_before_it_is_released(tmp_path):
    bench = Bench()
    log = SpyLog(tmp_path / "wal")
    guard = SpyGuard(tmp_path / "guard", log)
    core = bench.core(1, wal=log, sign_guard=guard)
    released = []
    for actions in run_to_round_one(bench, core):
        # when a step returns, everything it hands out is already in the log
        for message in sent(actions):
            released.append(message)
            if isinstance(message, Vote):
                assert VoteSigned(message) in log.durable
            else:
                header = ProposalHeader.of(message, vid(message.value))
                assert ProposalLogged(header) in log.durable and ValueLogged(message.value) in log.durable
    assert [type(m).__name__ for m in released] == ["Vote", "Vote", "Proposal", "Vote"]
    assert core.round == 1 and core.locked_round == 0
    # the order on disk: the round before anything signed in it, the value before its proposal,
    # the accepted proposal before the prevote for it, the lock before the precommit
    kinds = [type(record).__name__ for record in log.durable]
    assert kinds == [
        "RoundEntered", "ValueLogged", "ProposalLogged", "VoteSigned", "PolkaSeen", "VoteSigned",
        "RoundEntered", "ProposalLogged", "VoteSigned",
    ]  # fmt: skip
    polka = log.durable[4]
    assert (polka.round, polka.value_id, polka.locked) == (0, vid(V1), True)
    assert {vote.validator for vote in polka.prevotes} == {bench.pk(0), bench.pk(1), bench.pk(2)}
    # and the sign guard was asked for the precommit only after the lock was durable,
    # and for anything in a round only after the round was
    assert [(round_, step) for round_, step, _, _ in guard.asked] == [
        (0, PREVOTE), (0, PRECOMMIT), (1, PROPOSE), (1, PREVOTE),
    ]  # fmt: skip
    for round_, step, digest, durable in guard.asked:
        assert RoundEntered(round_) in durable
        if step == PRECOMMIT:
            assert polka in durable
    assert records_on_disk(tmp_path / "wal") == log.durable


def test_without_a_log_nothing_is_different(tmp_path):
    """The same inputs give the same outputs with and without a log (the log only adds I/O)."""
    bench = Bench()
    plain = run_to_round_one(bench, bench.core(1))
    logged = run_to_round_one(bench, Disk(tmp_path, bench, 1).boot())
    assert plain == logged


@pytest.mark.parametrize("fail_from", [0, 1, 2, 3, 4])
def test_a_log_that_cannot_be_written_stops_the_validator_from_signing(tmp_path, fail_from):
    bench = Bench()
    log = SpyLog(tmp_path / "wal")
    guard = SpyGuard(tmp_path / "guard", log)
    core = bench.core(1, wal=log, sign_guard=guard)
    inputs = [
        None,  # start
        [bench.proposal(0, V1)],
        [bench.prevote(0, 0, V1), bench.prevote(2, 0, V1)],
        [bench.precommit(2, 0, None), bench.precommit(3, 0, None)],
        [precommit_timeout(0)],
    ]
    released_after_failure = []
    for index, step in enumerate(inputs):
        if index == fail_from:
            log.fail = True
        actions = core.start() if step is None else bench.feed(core, *step)
        if log.fail:
            released_after_failure += sent(actions)
    assert core.wal_failed  # (the step at index 3 only sets a timer; the one after it writes)
    assert released_after_failure == []  # not one message that is not in the log
    log.fail = False  # the disk recovers; the validator does not start signing again by itself
    asked, written, made = len(guard.asked), len(log.durable), bench.apps[1].made
    more = bench.feed(core, precommit_timeout(0), bench.proposal(1, V2), propose_timeout(core.round))
    assert sent(more) == []
    # ... and does not even try: no value made, no signature authorized, nothing more written
    assert (len(guard.asked), len(log.durable), bench.apps[1].made) == (asked, written, made)
    # it still follows the others and learns the decision
    actions = bench.feed(core, bench.proposal(2, V3), *(bench.precommit(i, 2, V3) for i in (0, 2, 3)))
    (decision,) = decisions(actions)
    assert decision.value == V3


class FlakyLog(SpyLog):
    """Fails the one write that ``breaks`` picks, and works again afterwards."""

    def __init__(self, path, breaks):
        super().__init__(path)
        self.breaks, self.calls, self.failures = breaks, 0, 0

    def append(self, *records):
        self.calls += 1
        if self.breaks(records):
            self.failures += 1
            raise StorageError("input/output error")
        super().append(*records)


@pytest.mark.parametrize(
    "kind,lost",
    [(ProposalLogged, "the proposal of round 1"), (VoteSigned, "the prevote of round 0"), (RoundEntered, "round 0")],
)
def test_one_failed_write_is_enough_to_stop_signing_for_good(tmp_path, kind, lost):
    """The write that fails is the one that carries the proposal, a vote, or the round.  What it
    carried is not released, and although the disk works again at once, the validator neither
    signs nor writes anything more: after a write that may or may not have reached the disk,
    only a restart (which reads back what is there) knows the state of the log."""
    bench = Bench()
    own = bench.pk(1)

    def breaks(records):
        return any(
            isinstance(r, kind) and (not isinstance(r, ProposalLogged) or r.header.proposer == own) for r in records
        )

    log = FlakyLog(tmp_path / "wal", breaks)
    guard = SpyGuard(tmp_path / "guard", log)
    core = bench.core(1, wal=log, sign_guard=guard)
    released = sent(core.start())
    released += sent(bench.feed(core, bench.proposal(0, V1)))  # prevote V1, if the log takes it
    # round 0 fails; in round 1 this validator is the proposer
    released += sent(bench.feed(core, *(bench.precommit(i, 0, None) for i in (0, 2, 3)), precommit_timeout(0)))
    assert core.round == 1 and log.failures == 1 and core.wal_failed
    calls, asked = log.calls, len(guard.asked)
    if kind is ProposalLogged:
        assert [type(m) for m in released] == [Vote]  # the prevote of round 0 went out before the failure
        assert bench.apps[1].made == 1  # the proposal was made and signed, and stayed inside
    else:
        assert released == []
    more = bench.feed(core, bench.proposal(1, V2), propose_timeout(1), bench.proposal(0, V1))
    more += bench.feed(core, *(bench.prevote(i, core.round, None) for i in (0, 2, 3)))
    more += bench.feed(core, *(bench.precommit(i, core.round, None) for i in (0, 2, 3)), precommit_timeout(core.round))
    assert sent(more) == []
    assert (log.calls, len(guard.asked)) == (calls, asked)  # not signed, not even attempted
    # over the whole run: what was authorized and made before the failure, and nothing after it
    # (round 1, where this validator proposes, comes after the failure in the last two cases)
    expected = {ProposalLogged: (2, 1), VoteSigned: (1, 0), RoundEntered: (0, 0)}[kind]
    assert (len(guard.asked), bench.apps[1].made) == expected
    # a restart reads the log back and carries on from what it holds
    log.close()
    reborn = bench.core(1, wal=WriteAheadLog(tmp_path / "wal"), sign_guard=SignGuard(tmp_path / "guard"))
    assert not reborn.wal_failed
    reborn.start()
    assert reborn.round >= 0


def test_a_restart_restores_round_step_lock_valid_value_and_the_votes_behind_them(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    core = disk.boot()
    core.start()
    bench.feed(core, bench.proposal(0, V1))
    assert lock_state(disk.boot()) == (0, PREVOTE, -1, None, -1, None)  # prevoted, nothing locked
    core = disk.boot()
    core.start()
    bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(2, 0, V1))
    before = lock_state(core)
    assert before == (0, PRECOMMIT, 0, V1, 0, V1)
    held = set(core.messages())
    reborn = disk.boot()
    assert lock_state(reborn) == before  # restored in the constructor, before start()
    # its own two votes, the proposal and the prevotes that justify the lock are all back
    assert set(reborn.messages()) == held
    actions = reborn.start()
    assert sent(actions) == [bench.prevote(1, 0, V1), bench.precommit(1, 0, V1)]  # handed out again
    assert timers(actions) == []  # nothing to wait for in the precommit step
    assert reborn.start() == []
    # and it goes on exactly as a process that never stopped
    survivor = bench.core(1)
    survivor.start()
    bench.feed(survivor, bench.proposal(0, V1), bench.prevote(0, 0, V1), bench.prevote(2, 0, V1))
    rest = [bench.precommit(2, 0, None), bench.precommit(3, 0, None), precommit_timeout(0)]
    reborn_actions = bench.feed(reborn, *rest)
    assert reborn_actions == bench.feed(survivor, *rest)
    (proposal,) = sent(reborn_actions, Proposal)
    assert (proposal.round, proposal.value, proposal.valid_round) == (1, V1, 0)  # [L15-16] validValue


def test_a_restored_lock_can_be_proved_to_the_others(tmp_path):
    """The validators that did not see the quorum accept the re-proposal from what the
    restarted validator hands out [L28]; without the restored prevotes they could not."""
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    core = disk.boot()
    run_to_round_one(bench, core)
    reborn = disk.boot()
    assert lock_state(reborn) == (1, PREVOTE, 0, V1, 0, V1)
    actions = reborn.start()
    (proposal,) = sent(actions, Proposal)
    assert proposal.valid_round == 0 and one_vote(actions, PREVOTE).value_id == vid(V1)
    other = bench.started(3)
    enter_round(bench, other, 1, via=(0, 2))
    assert sent(bench.feed(other, proposal)) == []  # no proof of lock yet: it waits
    proof = [m for m in reborn.messages() if isinstance(m, Vote) and m.type == PREVOTE and m.round == 0]
    assert len(proof) == 3
    assert one_vote(bench.feed(other, *proof), PREVOTE).value_id == vid(V1)


def test_resuming_hands_out_again_what_was_signed_in_the_current_round(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    steps = run_to_round_one(bench, disk.boot())
    lost = sent(steps[-1])  # proposal and prevote of round 1: say the crash came before they left
    assert [type(m).__name__ for m in lost] == ["Proposal", "Vote"]
    actions = disk.boot().start()
    assert sent(actions) == lost and timers(actions) == []
    # in the propose step of a round that is not ours, the propose timer is set again
    other = Disk(tmp_path, bench, 2)
    assert timers(other.boot().start()) == [(propose_timeout(0), 300)]
    reborn = other.boot()
    assert lock_state(reborn)[:2] == (0, PROPOSE)
    actions = reborn.start()
    assert sent(actions) == [] and timers(actions) == [(propose_timeout(0), 300)]
    assert one_vote(bench.feed(reborn, propose_timeout(0)), PREVOTE).value_id is None  # and it works


def test_a_lock_that_was_logged_without_its_precommit_is_completed_on_restart(tmp_path):
    """The lock goes to disk before the precommit is signed.  If the process dies in between,
    the restarted validator is locked and still owes the precommit: [L36] fires again."""
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    core = disk.boot()
    core.start()
    actions = bench.feed(core, bench.proposal(0, V1), bench.prevote(0, 0, V1), bench.prevote(2, 0, V1))
    precommit = one_vote(actions, PRECOMMIT)
    disk.crash()
    # cut the precommit off the log and put the guard back to the prevote: the state on disk
    # a moment before the precommit was signed
    lines = disk.wal_path.read_bytes().split(b"\n")[:-1]
    assert isinstance(disk.records()[-1], VoteSigned) and isinstance(disk.records()[-2], PolkaSeen)
    disk.wal_path.write_bytes(b"".join(entry + b"\n" for entry in lines[:-1]))
    forget_guard(disk.guard_path)
    guard = SignGuard(disk.guard_path)
    prevote = bench.prevote(1, 0, V1)
    assert guard.authorize(HEIGHT, 0, PREVOTE, sign_digest(SIG_TAG_VOTE, vote_sign_bytes(CHAIN, HEIGHT, 0, PREVOTE, vid(V1))))
    reborn = disk.boot()
    assert lock_state(reborn) == (0, PREVOTE, 0, V1, 0, V1)
    again = reborn.start()
    assert sent(again) == [prevote, precommit]  # the very same precommit, now signed and released
    assert disk.records()[-1] == VoteSigned(precommit)
    assert sum(isinstance(record, PolkaSeen) for record in disk.records()) == 1  # not logged twice


# -- a crash at every point --------------------------------------------------------------


class Crash(BaseException):
    """The process dies here.  Not an Exception: nothing in the code under test may catch it."""


class Recorder:
    """Shared by the incarnations of one validator: counts durable writes, kills the process at
    a chosen one, and remembers every signature the key ever produced, released or not."""

    def __init__(self):
        self.signed = {}  # (round, step) -> set of sign bytes
        self.slot = None
        self.writes = 0
        self.batches = []  # per durable write of this incarnation: None (guard) or line lengths (log)
        self.die_at = None
        self.tear = None

    def arm(self, die_at=None, tear=None):
        self.writes, self.batches, self.die_at, self.tear = 0, [], die_at, tear


class RecordingKey(SigningKey):
    def sign(self, tag, message):
        self.recorder.signed.setdefault(self.recorder.slot, set()).add((tag, message))
        return super().sign(tag, message)


class CrashingGuard(SignGuard):
    def __init__(self, path, recorder):
        super().__init__(path)
        self.recorder = recorder

    def authorize(self, height, round_, step, digest):
        before = self.last
        allowed = super().authorize(height, round_, step, digest)
        self.recorder.slot = (round_, step)
        if allowed and self.last != before:  # a record went to disk
            self.recorder.writes += 1
            self.recorder.batches.append(None)
            if self.recorder.die_at == self.recorder.writes:
                raise Crash()
        return allowed


class CrashingLog(WriteAheadLog):
    def __init__(self, path, recorder):
        self.recorder = recorder
        super().__init__(path)

    def _write(self, payloads):
        recorder = self.recorder
        size = os.path.getsize(self.path)
        super()._write(payloads)
        lengths = [64 + 1 + len(payload) + 1 for payload in payloads]
        recorder.writes += 1
        recorder.batches.append(lengths)
        if recorder.die_at == recorder.writes:
            if recorder.tear is not None:  # only part of the write reached the disk
                total = sum(lengths)
                keep = int(total * recorder.tear) if isinstance(recorder.tear, float) else recorder.tear
                assert 0 <= keep < total
                with open(self.path, "r+b") as handle:
                    handle.truncate(size + keep)
            raise Crash()


def crash_script(bench):
    """What validator 1 of four is sent, in order, at one height.  It prevotes V1, locks it,
    proposes it again in round 1, sees that round fail, locks V2 in round 2 instead, skips to
    round 5, proposes V2 there with its proof of lock, locks it again and decides."""
    return [
        bench.proposal(0, V1),
        bench.prevote(0, 0, V1),
        bench.prevote(2, 0, V1),  # quorum: lock V1, precommit V1
        bench.precommit(2, 0, None),
        bench.precommit(3, 0, None),
        precommit_timeout(0),  # round 1: we propose V1 with valid_round 0 and prevote it
        bench.prevote(0, 1, None),
        bench.prevote(2, 1, None),
        bench.prevote(3, 1, None),  # quorum for nil: precommit nil
        bench.precommit(0, 1, None),
        bench.precommit(2, 1, None),
        precommit_timeout(1),  # round 2
        bench.proposal(2, V2),  # locked on V1: prevote nil
        bench.prevote(0, 2, V2),
        bench.prevote(2, 2, V2),
        bench.prevote(3, 2, V2),  # quorum for V2 while in the prevote step: lock V2, precommit V2
        bench.precommit(0, 2, None),
        bench.precommit(3, 2, None),
        precommit_timeout(2),  # round 3
        bench.precommit(2, 5, None),
        bench.precommit(3, 5, None),  # skip to round 5: we propose V2 with valid_round 2
        bench.prevote(0, 5, V2),
        bench.prevote(2, 5, V2),  # lock V2 in round 5, precommit
        bench.precommit(0, 5, V2),
        bench.precommit(2, 5, V2),  # decide
    ]


VALUES = {vid(V1): V1, vid(V2): V2, vid(V3): V3}


class CrashRun:
    """Runs validator 1 through ``crash_script``, killing it where ``plan`` says, restarting it
    from its files each time and feeding it the whole script again (a gossip layer would)."""

    def __init__(self, tmp_path, plan=(), wal=True):
        self.bench = Bench()
        self.script = crash_script(self.bench)
        self.recorder = Recorder()
        self.key = RecordingKey(self.bench.keys[1].seed)
        self.key.recorder = self.recorder
        tmp_path.mkdir(exist_ok=True)
        self.guard_path, self.wal_path = tmp_path / "guard", tmp_path / "wal"
        self.plan = list(plan)
        self.with_wal = wal
        self.released = []
        self.crashes = 0
        self.log = None
        self.core = None
        self.decision = None
        self.reference_batches = None

    def boot(self):
        if self.log is not None:
            self.log.close()
        self.log = CrashingLog(self.wal_path, self.recorder) if self.with_wal else None
        self.core = ConsensusCore(
            chain_id=CHAIN,
            height=HEIGHT,
            validators=self.bench.validators,
            key=self.key,
            app=App("v1"),
            sign_guard=CrashingGuard(self.guard_path, self.recorder),
            wal=self.log,
        )
        self.check()

    def take(self, actions):
        self.released += sent(actions)
        for decision in decisions(actions):
            self.decision = decision
        self.check()

    def precommitted_values(self):
        """Every (round, value) this key ever signed a precommit for, released or not."""
        out = []
        for (round_, step), signatures in self.recorder.signed.items():
            if step != PRECOMMIT:
                continue
            for value_id, value in VALUES.items():
                if (SIG_TAG_VOTE, vote_sign_bytes(CHAIN, HEIGHT, round_, PRECOMMIT, value_id)) in signatures:
                    out.append((round_, value))
        return out

    def check(self):
        # never two different messages for one (round, step)
        for slot, signatures in self.recorder.signed.items():
            assert len(signatures) == 1, slot
        core = self.core
        # the lock covers every precommit for a value, and is never "unknown"
        for round_, value in self.precommitted_values():
            assert core.locked_round > round_ or (core.locked_round, core.locked_value) == (round_, value)
        assert (core.locked_round == -1) == (core.locked_value is None)
        assert (core.valid_round == -1) == (core.valid_value is None)
        assert core.valid_round >= core.locked_round

    def run(self):
        while True:
            die_at, tear = self.plan.pop(0) if self.plan else (None, None)
            self.recorder.arm(die_at, tear)
            try:
                self.boot()
                self.take(self.core.start())
                for item in self.script:
                    self.take(self.bench.feed(self.core, item))
            except Crash:
                self.crashes += 1
                continue
            if die_at is None:
                self.reference_batches = list(self.recorder.batches)
            if self.log is not None:
                self.log.close()
            return self


def test_the_script_without_a_crash(tmp_path):
    run = CrashRun(tmp_path).run()
    assert run.decision is not None and (run.decision.round, run.decision.value) == (5, V2)
    assert [(m.round, type(m).__name__ if isinstance(m, Proposal) else m.type) for m in run.released] == [
        (0, PREVOTE), (0, PRECOMMIT),
        (1, "Proposal"), (1, PREVOTE), (1, PRECOMMIT),
        (2, PREVOTE), (2, PRECOMMIT),
        (5, "Proposal"), (5, PREVOTE), (5, PRECOMMIT),
    ]  # fmt: skip
    assert sorted(run.precommitted_values()) == [(0, V1), (2, V2), (5, V2)]
    assert (run.core.locked_round, run.core.locked_value) == (5, V2)
    by_guard = sum(lengths is None for lengths in run.reference_batches)
    assert (by_guard, len(run.reference_batches) - by_guard) == (10, 19)  # durable writes


@pytest.fixture
def quick_disk(monkeypatch):
    """No waiting for the disk.  These tests kill a validator by abandoning its objects, never
    its machine, so nothing that was written can be lost and ``fsync`` is only time.  (That
    every write is followed by one is tested where the log and the guard are tested.)"""
    monkeypatch.setattr(os, "fsync", lambda fd: None)


def crash_points(tmp_path):
    """Every durable write of the run, and for the log's writes every way of tearing them."""
    reference = CrashRun(tmp_path / "reference").run()
    points = []
    for index, lengths in enumerate(reference.reference_batches, start=1):
        points.append((index, None))  # the write is complete, the process dies before the next thing
        if lengths is None:
            continue
        offsets, start = {0}, 0
        for length in lengths:
            offsets.update({start, start + length // 2, start + length - 1})
            start += length
        points.extend((index, offset) for offset in sorted(offsets) if offset < sum(lengths))
    return reference, points


def test_a_crash_at_every_point_never_double_signs_and_never_loses_a_lock(tmp_path, quick_disk):
    """Kill the validator after each durable write (so that everything the step was about to
    hand out is lost), and in the middle of each write to the log.  Rebuilt from its files it
    must not sign anything that conflicts, must be locked on what it was locked on, and must
    reach the same decision with the same messages as the run that never crashed."""
    reference, points = crash_points(tmp_path)
    assert len(points) > 80
    for number, point in enumerate(points):
        run = CrashRun(tmp_path / f"run{number}", [point]).run()
        assert run.crashes == 1, point
        assert run.decision is not None, point
        assert run.decision.commit == reference.decision.commit, point
        # what reached the network, over both lives, is exactly what the uncrashed run sent
        assert set(run.released) == set(reference.released), point
        assert lock_state(run.core) == lock_state(reference.core), point


def test_dropping_the_actions_of_any_step_loses_nothing(tmp_path, quick_disk):
    """The brief's wording of the same thing: carry a step out, throw its actions away,
    rebuild the core from its files.  Whatever the lost actions held is handed out again or
    is in ``messages()``, and no lock is gone."""
    bench = Bench()
    script = [None] + crash_script(bench)
    reference = CrashRun(tmp_path / "reference").run()
    for cut in range(len(script)):
        disk = Disk(tmp_path / f"cut{cut}", bench, 1)
        os.mkdir(tmp_path / f"cut{cut}")
        core = disk.boot()
        released = []
        for index, item in enumerate(script[: cut + 1]):
            actions = core.start() if item is None else bench.feed(core, item)
            if index < cut:
                released += sent(actions)
        lost, before = sent(actions), lock_state(core)
        reborn = disk.boot()
        assert lock_state(reborn)[2:] == before[2:], cut  # lock and valid value, exactly
        assert reborn.round == before[0], cut
        again = sent(reborn.start())
        assert set(lost) <= set(again) | set(reborn.messages()), cut
        released += again
        for item in script[1:]:
            released += sent(bench.feed(reborn, item))
        assert set(released) == set(reference.released), cut
        assert reborn.decided is not None and reborn.decided.commit == reference.decision.commit, cut
        disk.crash()


def test_repeated_crashes_at_random_points(tmp_path, quick_disk):
    reference = CrashRun(tmp_path / "reference").run()
    rng = random.Random(20261216)
    for number in range(25):
        plan = []
        for _ in range(rng.randint(2, 5)):
            plan.append((rng.randint(1, 12), rng.choice([None, None, rng.random()])))
        run = CrashRun(tmp_path / f"run{number}", plan).run()
        assert run.crashes >= 2, plan
        assert run.decision is not None and run.decision.commit == reference.decision.commit, plan
        assert set(run.released) <= set(reference.released), plan
        assert lock_state(run.core) == lock_state(reference.core), plan


def test_the_same_crashes_without_a_log_forget_the_lock(tmp_path):
    """What the log is for.  With the sign guard alone the validator stays safe (no conflicting
    signature) but comes back locked on a value it cannot name, and prevotes nil where the
    validator with a log prevotes its value."""
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    core = disk.boot(wal=False)
    run_to_round_one(bench, core)
    assert lock_state(core) == (1, PREVOTE, 0, V1, 0, V1)
    reborn = disk.boot(wal=False)
    assert lock_state(reborn) == (-1, PROPOSE, -1, None, -1, None)
    reborn.start()
    assert (reborn.round, reborn.locked_round, reborn.locked_value, reborn.valid_value) == (2, 0, None, None)
    # it refuses even V1, the value it is in fact locked on
    assert one_vote(bench.feed(reborn, bench.proposal(2, V1)), PREVOTE).value_id is None


# -- the log and the sign guard ------------------------------------------------------------


def digest_of_vote(vote_type, round_, value):
    return sign_digest(SIG_TAG_VOTE, vote_sign_bytes(CHAIN, HEIGHT, round_, vote_type, vid(value)))


def test_guard_ahead_by_an_unlogged_prevote_the_same_vote_is_signed_again(tmp_path):
    """Died between the guard's write and the log's: the vote was never released."""
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    disk.boot().start()
    disk.crash()
    assert SignGuard(disk.guard_path).authorize(HEIGHT, 0, PREVOTE, digest_of_vote(PREVOTE, 0, V1))
    reborn = disk.boot()
    assert lock_state(reborn) == (0, PROPOSE, -1, None, -1, None)
    reborn.start()
    assert one_vote(bench.feed(reborn, bench.proposal(0, V1)), PREVOTE).value_id == vid(V1)
    # had it decided otherwise this time, the guard would have kept it silent in that slot
    disk2 = Disk(tmp_path, bench, 2)
    disk2.boot().start()
    disk2.crash()
    assert SignGuard(disk2.guard_path).authorize(HEIGHT, 0, PREVOTE, digest_of_vote(PREVOTE, 0, V1))
    reborn = disk2.boot()
    reborn.start()
    assert sent(bench.feed(reborn, propose_timeout(0))) == []
    assert reborn.step == PREVOTE


def locked_in_round_zero(bench, disk):
    core = disk.boot()
    core.start()
    lock(bench, core, 0, V1, voters=(0, 2))
    disk.crash()


def test_guard_shows_the_precommit_of_the_logged_lock_nothing_is_unknown(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    lines = disk.wal_path.read_bytes().split(b"\n")[:-1]
    disk.wal_path.write_bytes(b"".join(entry + b"\n" for entry in lines[:-1]))  # lose the VoteSigned
    reborn = disk.boot()
    assert lock_state(reborn) == (0, PREVOTE, 0, V1, 0, V1)
    assert not any(isinstance(record, UnknownLock) for record in disk.records())
    assert one_vote(reborn.start(), PRECOMMIT) == bench.precommit(1, 0, V1)


def test_guard_shows_a_precommit_the_log_cannot_explain_the_lock_is_unknown(tmp_path):
    """The log lost its end (it cannot happen by a crash alone).  The guard says a value was
    precommitted in round 0 and the log does not say which: assume the worst, and remember it."""
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    lines = disk.wal_path.read_bytes().split(b"\n")[:-1]
    kinds = [type(record).__name__ for record in disk.records()]
    assert kinds == ["RoundEntered", "ValueLogged", "ProposalLogged", "VoteSigned", "PolkaSeen", "VoteSigned"]
    disk.wal_path.write_bytes(b"".join(entry + b"\n" for entry in lines[:5]))  # ends after the prevote
    reborn = disk.boot()
    assert lock_state(reborn) == (0, PREVOTE, 0, None, -1, None)
    actions = reborn.start()
    assert [m.type for m in sent(actions)] == [PREVOTE]
    assert disk.records()[-1] == UnknownLock(0)
    # it stays in round 0, where the guard lets it sign that same precommit and no other
    assert sent(bench.feed(reborn, bench.prevote(0, 0, V2), bench.prevote(2, 0, V2), bench.prevote(3, 0, V2))) == []
    # and later it prevotes a value only with a proof of lock from round 0 or later [L28-29]
    enter_round(bench, reborn, 2)
    assert one_vote(bench.feed(reborn, bench.proposal(2, V1)), PREVOTE).value_id is None
    again = disk.boot()  # the assumption survives another restart, through the log
    assert (again.round, again.locked_round, again.locked_value) == (2, 0, None)
    assert disk.records().count(UnknownLock(0)) == 1  # written once, not at every restart
    again.start()
    enter_round(bench, again, 3)
    proof = [bench.prevote(i, 2, V3) for i in (0, 2, 3)]
    bench.feed(again, bench.proposal(2, V3), *proof)
    assert one_vote(bench.feed(again, bench.proposal(3, V3, valid_round=2)), PREVOTE).value_id == vid(V3)


def test_a_lost_log_with_a_guard_is_the_restart_without_a_log(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    disk.wal_path.unlink()
    with_log = disk.boot()
    assert (with_log.round, with_log.locked_round, with_log.locked_value) == (-1, 0, None)
    # (Review: the comparison validator gets its own copy of the guard file.  Two guards on
    # one file now act as one guard, so a second core could not sign what the first just did.)
    twin = tmp_path / "guard-of-the-twin.json"
    twin.write_bytes(Path(disk.guard_path).read_bytes())
    without = bench.core(1, sign_guard=SignGuard(twin))
    assert with_log.start() == without.start()
    # (validator 1 proposes in round 1: a new value, which it may not even prevote itself)
    assert lock_state(with_log) == lock_state(without) == (1, PREVOTE, 0, None, -1, None)
    assert disk.records()[:2] == [UnknownLock(0), RoundEntered(1)]
    disk.crash()
    # a guard that ends on a nil precommit or a prevote: nothing was precommitted in that round
    for step, value in [(PRECOMMIT, None), (PREVOTE, V1), (PRECOMMIT, V2)]:
        disk.wal_path.unlink()
        guard = SignGuard(disk.guard_path)
        assert guard.authorize(HEIGHT, guard.last.round + 4, step, digest_of_vote(step, guard.last.round + 4, value))
        reborn = disk.boot()
        reborn.start()
        assert reborn.round == guard.last.round + 1
        assert reborn.locked_round == guard.last.round - (0 if value is V2 else 1)
        assert reborn.locked_value is None
        disk.crash()


def test_guard_and_log_that_contradict_each_other_are_refused(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    forget_guard(disk.guard_path)
    assert SignGuard(disk.guard_path).authorize(HEIGHT, 0, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V2))
    with pytest.raises(StorageError, match="disagree"):
        disk.boot()
    disk.crash()
    # a guard for another height says nothing about this one
    forget_guard(disk.guard_path)
    assert SignGuard(disk.guard_path).authorize(HEIGHT - 1, 7, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V2))
    assert lock_state(disk.boot()) == (0, PRECOMMIT, 0, V1, 0, V1)


def test_guard_shows_another_precommit_in_the_round_of_the_logged_lock(tmp_path):
    """The log says: locked on V1 in round 0, and holds no precommit.  The guard says: a value
    was precommitted in round 0, and it was not V1.  No crash produces this, so nothing is
    known about the lock except its round."""
    bench = Bench()
    path = write_by_hand(tmp_path / "wal", bench, consistent_log(bench)[:5])
    guard = SignGuard(tmp_path / "guard")
    assert guard.authorize(HEIGHT, 0, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V2))
    reborn = bench.core(1, wal=WriteAheadLog(path), sign_guard=guard)
    assert lock_state(reborn) == (0, PREVOTE, 0, None, 0, V1)
    assert sent(reborn.start(), Vote) == [bench.prevote(1, 0, V1)]  # the prevote again; no precommit for V1
    assert records_on_disk(path)[-1] == UnknownLock(0)


def test_guard_shows_a_precommit_for_the_locked_value_in_a_later_round(tmp_path):
    """Locked on V1 in round 0 according to the log; according to the guard a precommit for
    V1 in round 2, which the log does not hold.  The lock moved to round 2 then, and the
    quorum that moved it is lost: a proof of lock from round 0 or 1 must no longer unlock."""
    bench = Bench()
    path = write_by_hand(tmp_path / "wal", bench, consistent_log(bench))  # ends with a nil prevote in round 2
    guard = SignGuard(tmp_path / "guard")
    assert guard.authorize(HEIGHT, 2, PRECOMMIT, digest_of_vote(PRECOMMIT, 2, V1))
    reborn = bench.core(1, wal=WriteAheadLog(path), sign_guard=guard)
    assert (reborn.round, reborn.locked_round, reborn.locked_value) == (2, 2, None)
    reborn.start()
    assert records_on_disk(path)[-1] == UnknownLock(2)
    enter_round(bench, reborn, 3)
    bench.feed(reborn, *(bench.prevote(i, 1, V2) for i in (0, 2, 3)))
    assert one_vote(bench.feed(reborn, bench.proposal(3, V2, valid_round=1)), PREVOTE).value_id is None


def test_a_guard_file_that_is_behind_the_log_is_still_heard(tmp_path):
    """An old guard file (put back from a copy, say) names a value precommit in round 1 that
    the log knows nothing of, although the log goes on to round 2.  The log wrote every
    signature it released, so that precommit never left; but nothing explains the file, and
    the careful reading costs only liveness: locked in round 1 on an unknown value."""
    bench = Bench()
    path = write_by_hand(tmp_path / "wal", bench, consistent_log(bench))
    guard = SignGuard(tmp_path / "guard")
    assert guard.authorize(HEIGHT, 1, PRECOMMIT, digest_of_vote(PRECOMMIT, 1, V2))
    reborn = bench.core(1, wal=WriteAheadLog(path), sign_guard=guard)
    assert (reborn.round, reborn.step, reborn.locked_round, reborn.locked_value) == (2, PREVOTE, 1, None)
    assert sent(reborn.start(), Vote) == [bench.prevote(1, 2, None)]
    assert (guard.last.round, guard.last.step) == (2, PREVOTE)  # and the guard is up to date again
    assert UnknownLock(1) in records_on_disk(path)
    # an old guard record that the log does hold, or that is no value precommit, changes nothing
    for round_, step, value in ((0, PREVOTE, V1), (0, PRECOMMIT, V1), (1, PRECOMMIT, None), (1, PREVOTE, V3)):
        directory = tmp_path / f"{round_}{step}{value is None}"
        directory.mkdir()
        path = write_by_hand(directory / "wal", bench, consistent_log(bench))
        guard = SignGuard(directory / "guard")
        assert guard.authorize(HEIGHT, round_, step, digest_of_vote(step, round_, value))
        reborn = bench.core(1, wal=WriteAheadLog(path), sign_guard=guard)
        assert lock_state(reborn) == (2, PREVOTE, 0, V1, 0, V1), (round_, step, value)


def test_a_guard_that_is_behind_the_log_is_brought_up_to_date(tmp_path):
    """With a guard that only lives in memory the log alone protects the current round."""
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    guard = SignGuard(None)
    reborn = bench.core(1, wal=WriteAheadLog(disk.wal_path), sign_guard=guard)
    assert lock_state(reborn) == (0, PRECOMMIT, 0, V1, 0, V1)
    assert [m.type for m in sent(reborn.start())] == [PREVOTE, PRECOMMIT]
    assert (guard.last.round, guard.last.step, guard.last.digest) == (0, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V1))
    # a second vote in a slot that the log shows as used is not even attempted
    assert sent(bench.feed(reborn, bench.prevote(0, 0, None), bench.prevote(2, 0, None), bench.prevote(3, 0, None))) == []


def test_a_log_that_stops_rounds_before_the_guard_resumes_after_the_guard(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    guard = SignGuard(disk.guard_path)
    assert guard.authorize(HEIGHT, 3, PREVOTE, digest_of_vote(PREVOTE, 3, None))  # rounds 1-3 are not in the log
    reborn = disk.boot()
    assert (reborn.locked_round, reborn.locked_value) == (2, None)  # may have locked anew up to round 2
    reborn.start()
    assert reborn.round == 4
    assert disk.records()[-2:] == [UnknownLock(2), RoundEntered(4)]
    disk.crash()
    # ... but if the missing part is only the round after the lock, the lock is still the known one
    disk2 = Disk(tmp_path, bench, 2)
    core = disk2.boot()
    core.start()
    lock(bench, core, 0, V1, voters=(0, 1))
    disk2.crash()
    assert SignGuard(disk2.guard_path).authorize(HEIGHT, 1, PREVOTE, digest_of_vote(PREVOTE, 1, None))
    reborn = disk2.boot()
    reborn.start()
    assert (reborn.round, reborn.locked_round, reborn.locked_value, reborn.valid_value) == (2, 0, V1, V1)


def consistent_log(bench):
    """A log as validator 1 writes it: prevote and lock on V1 in round 0, nil prevote in round 1."""
    header = ProposalHeader.of(bench.proposal(0, V1), vid(V1))
    return [
        RoundEntered(0),
        ValueLogged(V1),
        ProposalLogged(header),
        VoteSigned(bench.prevote(1, 0, V1)),
        PolkaSeen(0, vid(V1), True, tuple(bench.prevote(i, 0, V1) for i in (0, 1, 2))),
        VoteSigned(bench.precommit(1, 0, V1)),
        RoundEntered(2),
        VoteSigned(bench.prevote(1, 2, None)),
    ]


def inconsistent_logs():
    bench = Bench()
    good = consistent_log(bench)
    other_chain = Bench()
    wrong_chain_vote = sign_vote(bench.keys[1], "other-chain", PREVOTE, HEIGHT, 2, None)
    forged = bench.prevote(1, 2, None)
    forged = Vote(forged.type, forged.height, forged.round, forged.value_id, forged.validator, bytes(64))
    bad_header = ProposalHeader.of(bench.proposal(0, V1, signer=1), vid(V1))  # not the proposer of round 0
    unsigned_header = ProposalHeader.of(
        sign_proposal(bench.keys[0], "other-chain", HEIGHT, 0, V1, vid(V1), -1), vid(V1)
    )
    own = ProposalHeader.of(bench.proposal(1, V1), vid(V1))
    own_other = ProposalHeader.of(bench.proposal(1, V2), vid(V2))
    del other_chain
    return {
        "rounds go backwards": good + [RoundEntered(1)],
        "a round entered twice": good + [RoundEntered(2)],
        "a vote before any round": [good[3]] + good,
        "a vote for a round that is over": good + [VoteSigned(bench.prevote(1, 0, V1))],
        "a vote for a round not entered": good + [VoteSigned(bench.precommit(1, 3, None))],
        "somebody else's vote": good + [VoteSigned(bench.precommit(2, 2, None))],
        "a vote for another height": good + [VoteSigned(bench.precommit(1, 2, None, height=HEIGHT + 1))],
        "a vote for another chain": good[:7] + [VoteSigned(wrong_chain_vote)],
        "a vote with a bad signature": good[:7] + [VoteSigned(forged)],
        "two votes in one slot": good + [VoteSigned(bench.prevote(1, 2, V1))],
        "a proposal without its value": [good[0], good[2]],
        "a proposal for another round": good + [ProposalLogged(good[2].header)],
        "a proposal by the wrong proposer": [good[0], good[1], ProposalLogged(bad_header)],
        "a proposal with a bad signature": [good[0], good[1], ProposalLogged(unsigned_header)],
        "two proposals of ours in one round": [
            RoundEntered(1), ValueLogged(V1), ValueLogged(V2), ProposalLogged(own), ProposalLogged(own_other),
        ],  # fmt: skip
        "a value the application cannot name": [RoundEntered(0), ValueLogged(b"??")],
        "a proposal for another height": [
            good[0],
            good[1],
            ProposalLogged(ProposalHeader.of(bench.proposal(0, V1, height=HEIGHT + 4, signer=0), vid(V1))),
        ],
        "a quorum that names another round": good[:4] + [PolkaSeen(1, vid(V1), True, good[4].prevotes)],
        "a quorum with one more vote, for another value": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes + (bench.prevote(3, 0, V2),))],
        "a quorum with one more vote, from another round": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes + (bench.prevote(3, 1, V1),))],
        "a quorum with one more vote, a precommit": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes + (bench.precommit(3, 0, V1),))],
        "a quorum without its proposal": [good[0], good[4]],
        "a quorum for another round": good[:7] + [PolkaSeen(0, vid(V1), True, good[4].prevotes)],
        "a quorum that is none": good[:4] + [PolkaSeen(0, vid(V1), True, good[4].prevotes[:2])],
        "a quorum of one validator's votes": good[:4] + [PolkaSeen(0, vid(V1), True, good[4].prevotes[:1] * 3)],
        "a quorum with a vote for another value": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes[:2] + (bench.prevote(3, 0, V2),))],
        "a quorum with a precommit in it": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes[:2] + (bench.precommit(3, 0, V1),))],
        "a quorum with a vote of no validator": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes + (sign_vote(SigningKey(b"\x55" * 32), CHAIN, PREVOTE, HEIGHT, 0, vid(V1)),))],
        "a quorum with a forged vote": good[:4]
        + [PolkaSeen(0, vid(V1), True, good[4].prevotes[:2] + (Vote(PREVOTE, HEIGHT, 0, vid(V1), bench.pk(3), bytes(64)),))],
    }


def test_the_consistent_log_restores(tmp_path):
    bench = Bench()
    path = tmp_path / "wal"
    log = WriteAheadLog(path)
    log.begin(CHAIN, HEIGHT, bench.pk(1))
    log.append(*consistent_log(bench))
    log.close()
    core = bench.core(1, wal=WriteAheadLog(path))
    assert lock_state(core) == (2, PREVOTE, 0, V1, 0, V1)


def write_by_hand(path, bench, records, **options):
    log = WriteAheadLog(path, **options)
    log.begin(CHAIN, HEIGHT, bench.pk(1))
    log.append(*records)
    log.close()
    return path


def test_a_logged_value_larger_than_the_core_accepts_is_refused(tmp_path):
    bench = Bench()
    path = write_by_hand(tmp_path / "wal", bench, consistent_log(bench))
    assert bench.core(1, wal=WriteAheadLog(path), max_value_bytes=len(V1)).locked_value == V1
    with pytest.raises(StorageError):
        bench.core(1, wal=WriteAheadLog(path), max_value_bytes=len(V1) - 1)


def test_an_unknown_lock_record_takes_effect_in_the_order_it_was_written(tmp_path):
    """Replay is a function of the log alone: "locked on something in round 0" written after
    the lock on V1 in round 0 forgets V1 (the guard showed another precommit there); written
    before it, the lock that was seen later stands; and it never lowers a later lock."""
    bench = Bench()
    good = consistent_log(bench)
    after = bench.core(1, wal=WriteAheadLog(write_by_hand(tmp_path / "after", bench, good + [UnknownLock(0)])))
    assert (after.locked_round, after.locked_value, after.valid_round, after.valid_value) == (0, None, 0, V1)
    before = bench.core(1, wal=WriteAheadLog(write_by_hand(tmp_path / "before", bench, [UnknownLock(0)] + good)))
    assert (before.locked_round, before.locked_value) == (0, V1)
    later = bench.core(1, wal=WriteAheadLog(write_by_hand(tmp_path / "later", bench, good + [UnknownLock(1)])))
    assert (later.locked_round, later.locked_value) == (1, None)
    one = Bench()
    header = ProposalHeader.of(one.proposal(1, V2), vid(V2))
    relocked = [
        RoundEntered(0), UnknownLock(0),
        RoundEntered(1), ValueLogged(V2), ProposalLogged(header), VoteSigned(one.prevote(1, 1, None)),
        PolkaSeen(1, vid(V2), True, tuple(one.prevote(i, 1, V2) for i in (0, 2, 3))),
        UnknownLock(0),
    ]  # fmt: skip
    lower = one.core(1, wal=WriteAheadLog(write_by_hand(tmp_path / "lower", one, relocked)))
    assert (lower.locked_round, lower.locked_value) == (1, V2)


@pytest.mark.parametrize("name", sorted(inconsistent_logs()))
def test_a_log_that_does_not_verify_is_refused(tmp_path, name):
    """The checksums only show that the file is as it was written.  The core checks again that
    what the file says is something this validator can have done."""
    bench = Bench()
    path = tmp_path / "wal"
    log = WriteAheadLog(path)
    log.begin(CHAIN, HEIGHT, bench.pk(1))
    log.append(*inconsistent_logs()[name])
    log.close()
    with pytest.raises(StorageError):
        bench.core(1, wal=WriteAheadLog(path))


def test_one_file_serves_one_height_after_the_other(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    size = disk.wal_path.stat().st_size
    next_height = Bench(height=HEIGHT + 1)
    assert next_height.keys[(1 - 1) % 4].public_key == bench.pk(1)  # the same validator, one height on
    log = WriteAheadLog(disk.wal_path)
    core = next_height.core(0, wal=log, sign_guard=SignGuard(disk.guard_path))
    assert lock_state(core) == (-1, PROPOSE, -1, None, -1, None)  # nothing carries over
    assert disk.wal_path.stat().st_size < size
    (proposal,) = sent(core.start(), Proposal)
    assert proposal.height == HEIGHT + 1 and proposal.round == 0
    log.close()
    with pytest.raises(StorageError, match="later height"):
        disk.boot()  # the old height cannot be reopened on this file
    disk.crash()
    with pytest.raises(StorageError, match="another chain or validator"):
        next_height.core(1, wal=WriteAheadLog(disk.wal_path))


def test_restore_and_pruning_keep_the_proof_of_the_lock(tmp_path):
    bench = Bench()
    disk = Disk(tmp_path, bench, 1)
    core = disk.boot(max_round_lookbehind=2)
    core.start()
    lock(bench, core, 0, V1, voters=(0, 2))
    bench.feed(core, bench.precommit(2, 9, None), bench.precommit(3, 9, None))  # skip to round 9
    assert core.round == 9  # (validator 1 proposes in round 9: its valid value, with valid_round 0)
    reborn = disk.boot(max_round_lookbehind=2)
    assert (reborn.round, reborn.locked_round, reborn.locked_value, reborn.valid_round) == (9, 0, V1, 0)
    kept = [m for m in reborn.messages() if m.round == 0]
    assert sorted(type(m).__name__ + getattr(m, "type", "") for m in kept) == [
        "Proposal", "Voteprecommit", "Voteprevote", "Voteprevote", "Voteprevote",
    ]  # fmt: skip
    (proposal,) = sent(reborn.start(), Proposal)
    assert (proposal.round, proposal.value, proposal.valid_round) == (9, V1, 0)


# -- whole networks ---------------------------------------------------------------------------


def stall_scenario(tmp_path, with_log, seed=5):
    """Four validators.  A and B see the quorum of prevotes in round 0 and lock; their own
    round 0 votes never reach C and D, who therefore see no quorum.  A and B then crash and
    restart: more than f of the power comes back after locking."""
    sim = Simulation(
        4,
        seed=seed,
        guard_dir=str(tmp_path),
        wal_dir=str(tmp_path) if with_log else None,
        network=NetworkConfig(max_delay_ms=20),
    )
    a = sim.proposer_index(0)
    b, c, d = [index for index in range(4) if index != a]
    heal_ms = 1000

    def lost(src, dst, message, now):
        return now < heal_ms and isinstance(message, Vote) and src in (a, b) and dst in (c, d)

    sim.drop_filter = lost
    for index in (a, b):
        sim.schedule_crash(index, 200)
        sim.schedule_restart(index, 1200)
    return sim, (a, b), (c, d)


def test_more_than_f_validators_restarting_after_locking_stall_without_a_log(tmp_path, quick_disk):
    sim, locked, others = stall_scenario(tmp_path, with_log=False)
    sim.run(200)
    proposal = sim.nodes[locked[0]].sent[0]
    value_id = sim.nodes[locked[0]].app.value_id(proposal.value)
    for index in locked:  # both precommitted the value in round 0 before they crashed
        votes = [m for m in sim.nodes[index].sent if isinstance(m, Vote)]
        assert [(m.type, m.round, m.value_id) for m in votes] == [(PREVOTE, 0, value_id), (PRECOMMIT, 0, value_id)]
    sim.run(30_000)
    assert sim.decisions() == {} and sim.agreement() and sim.double_signs() == []
    for index in locked:
        core = sim.nodes[index].core
        assert core.round > 15 and (core.locked_round, core.locked_value, core.valid_value) == (0, None, None)
        later = [m for m in sim.nodes[index].sent if isinstance(m, Vote) and m.round > 0]
        assert later and all(m.value_id is None for m in later)  # nil, round after round
    for index in others:
        assert sim.nodes[index].core.locked_round == -1  # nobody is left who can prove anything


def test_with_the_log_the_same_restart_recovers_and_decides(tmp_path):
    sim, locked, others = stall_scenario(tmp_path, with_log=True)
    sim.run(60_000)
    assert len(sim.decisions()) == 4 and sim.agreement() and sim.commits_verify() and sim.validity()
    assert sim.double_signs() == []
    assert sim.now < 2000  # soon after the restart at 1200 ms
    assert all(sim.nodes[index].restarts == 1 for index in locked)
    first = sim.nodes[locked[0]].sent[0]
    assert sim.decided_values() == {sim.nodes[locked[0]].app.value_id(first.value)}  # the locked value
    sim.close()


def crash_storm(tmp_path, seed, n, with_log=True):
    """Every validator crashes and restarts several times, often in the middle of a step,
    sometimes all of them at once, on a network that loses and delays messages."""
    rng = random.Random(seed)
    sim = Simulation(
        n,
        seed=seed,
        guard_dir=str(tmp_path),
        wal_dir=str(tmp_path) if with_log else None,
        network=NetworkConfig(stable_at_ms=2500, chaos_max_delay_ms=300, drop_permille=200, duplicate_permille=50),
    )
    for index in range(n):
        at = rng.randint(0, 150)
        for _ in range(rng.randint(3, 8)):
            at += rng.randint(10, 300)
            sim.schedule_crash(index, at, mid_step=rng.random() < 0.7)
            at += rng.randint(10, 200)
            sim.schedule_restart(index, at)
    return sim


@pytest.mark.parametrize("n", [4, 7])
def test_crash_storms_with_logs_are_safe_and_recover(tmp_path, n, quick_disk):
    hit_undecided = hit_locked = hit_mid_step = 0
    for seed in range(4):
        directory = tmp_path / f"seed{seed}"
        directory.mkdir()
        sim = crash_storm(directory, seed, n)
        sim.step_hook = lambda s: s.agreement() or pytest.fail("fork")
        sim.run(60_000)
        assert sim.double_signs() == [], seed
        assert sim.agreement() and sim.commits_verify() and sim.validity(), seed
        assert len(sim.decisions()) == n, seed  # every validator restarted mid-height, and it still ends
        assert sim.now < 10_000, seed
        assert all(node.restarts >= 3 for node in sim.nodes), seed
        assert sim.evidence_against() == set() and sim.proposal_evidence_against() == set(), seed
        hit_undecided += sum(1 for _, _, _, decided, _ in sim.crash_log if not decided)
        hit_locked += sum(1 for _, _, _, decided, locked in sim.crash_log if not decided and locked >= 0)
        hit_mid_step += sum(1 for _, _, mid_step, _, _ in sim.crash_log if mid_step)
        sim.close()
    # the storms do hit validators that are in the middle of the height, locked, and mid-step
    assert hit_undecided >= 25 and hit_locked >= 12 and hit_mid_step >= 25


def test_the_same_storms_with_sign_guards_alone_stay_safe_but_mostly_never_finish(tmp_path, quick_disk):
    """The difference the log makes, on whole networks: nothing ever forks either way, but
    validators that come back not knowing their lock refuse every value."""
    finished = 0
    for seed in range(3):
        directory = tmp_path / f"seed{seed}"
        directory.mkdir()
        sim = crash_storm(directory, seed, 4, with_log=False)
        sim.run(10_000)
        assert sim.double_signs() == [] and sim.agreement() and sim.commits_verify(), seed
        finished += len(sim.decisions()) == 4
    assert finished <= 1
