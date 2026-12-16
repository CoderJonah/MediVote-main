"""The block store: only final blocks get in, nothing committed is lost or silently changed."""
import dataclasses
import os
import stat

import pytest

from medivote.chain import store as store_module
from medivote.chain.block import Block, compute_tx_root
from medivote.chain.commit import Commit
from medivote.chain.genesis import ChainParams
from medivote.chain.store import HEADER_BYTES, MAGIC, BlockStore, NotFound
from medivote.chain.tx import unsigned_tx
from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto.merkle import verify_merkle_proof
from medivote.crypto.sigs import SigningKey
from medivote.errors import ChainError, StorageError

from .test_block import CHAIN, GENESIS_TIME, Net, rebody, rebuild

SEGMENT = "blocks-000001.seg"


@pytest.fixture(scope="module")
def net():
    return Net()


@pytest.fixture(scope="module")
def chain(net):
    return net.chain(6)


def fill(directory, net, chain, **options):
    with BlockStore(directory, net.genesis, **options) as store:
        for block, commit in chain:
            store.append(block, commit)


def record_bounds(directory, segment=SEGMENT):
    """[(start, end), ...] of the records in a segment file, parsed independently of the store."""
    data = (directory / segment).read_bytes()
    bounds, offset = [], 0
    while offset < len(data):
        assert data[offset : offset + 4] == MAGIC
        length = int.from_bytes(data[offset + 4 : offset + 8], "big")
        bounds.append((offset, offset + HEADER_BYTES + length))
        offset += HEADER_BYTES + length
    assert offset == len(data)
    return bounds


def frame(payload):
    """A record with correct checksums, built from the documented format."""
    prefix = b"\xffMVB" + len(payload).to_bytes(4, "big")
    return prefix + tagged_hash("medivote/store/header", prefix)[:8] + tagged_hash("medivote/store/record", payload) + payload


def record_for(block, commit):
    return frame(canonical_bytes({"block": block.to_obj(), "commit": commit.to_obj()}))


def two_per_segment(chain):
    """A segment size that makes the store put exactly two of these records in each file."""
    return max(len(record_for(block, commit)) for block, commit in chain) * 2 + 50


def write_store(directory, net, pairs):
    """A store directory whose records are whatever ``pairs`` says, with valid checksums."""
    BlockStore(directory, net.genesis).close()
    (directory / SEGMENT).write_bytes(b"".join(record_for(block, commit) for block, commit in pairs))


# -- the honest path ---------------------------------------------------------


def test_empty_store(tmp_path, net):
    with BlockStore(tmp_path / "s", net.genesis) as store:
        assert store.height == 0 and store.tip_hash == net.genesis.hash() and store.recovered_bytes == 0
        assert list(store.iter_blocks()) == [] and store.get_block_by_hash(bytes(32)) is None
        assert store.find_tx(bytes(32)) is None
        store.verify_all()
        for height in (0, 1, -1):
            with pytest.raises(NotFound):
                store.get_block(height)
    assert sorted(os.listdir(tmp_path / "s")) == ["HIGHWATER", "LOCK", "store.json"]
    meta = canonical_loads((tmp_path / "s" / "store.json").read_bytes())
    assert meta == {"chain_id": CHAIN, "format": 1, "genesis_hash": net.genesis.hash().hex()}


@pytest.mark.parametrize("verify", ["full", "fast"])
def test_append_read_and_reopen(tmp_path, net, chain, verify):
    with BlockStore(tmp_path, net.genesis) as store:
        for number, (block, commit) in enumerate(chain, start=1):
            store.append(block, commit)
            assert store.height == number and store.tip_hash == block.hash()
            assert store.get_block(number) == block and store.get_commit(number) == commit
        store.verify_all()
    for _ in range(2):  # reopening is repeatable
        with BlockStore(tmp_path, net.genesis, verify=verify) as store:
            assert store.height == len(chain) and store.tip_hash == chain[-1][0].hash()
            assert store.recovered_bytes == 0
            assert list(store.iter_blocks()) == chain
            assert list(store.iter_blocks(4)) == chain[3:]
            assert list(store.iter_blocks(len(chain) + 1)) == []
            for block, commit in chain:
                height = block.header.height
                assert store.get_block(height) == block and store.get_block(height).hash() == block.hash()
                assert store.get_commit(height) == commit
                assert store.get_block_by_hash(block.hash()) == block
            assert store.get_block_by_hash(net.genesis.hash()) is None
            assert store.get_block_by_hash(b"short") is None
            assert store.get_block_by_hash(chain[0][0].hash().hex()) is None  # type: ignore[arg-type]
            store.verify_all()


def test_record_format_is_the_documented_one(tmp_path, net, chain):
    fill(tmp_path, net, chain[:3])
    data = (tmp_path / SEGMENT).read_bytes()
    assert data == b"".join(record_for(block, commit) for block, commit in chain[:3])
    assert store_module._frame(b"{}") == frame(b"{}") and len(frame(b"")) == HEADER_BYTES == 48
    start, end = record_bounds(tmp_path)[1]
    payload = data[start + HEADER_BYTES : end]
    assert b"\x00" not in payload and b"\xff" not in payload
    obj = canonical_loads(payload)
    assert set(obj) == {"block", "commit"}
    assert Block.from_obj(obj["block"]) == chain[1][0] and Commit.from_obj(obj["commit"]) == chain[1][1]


def test_continue_after_reopen_and_iterate_while_appending(tmp_path, net, chain):
    fill(tmp_path, net, chain[:2])
    with BlockStore(tmp_path, net.genesis, verify="fast") as store:
        iterator = store.iter_blocks()
        assert next(iterator) == chain[0]
        for block, commit in chain[2:]:
            store.append(block, commit)
        assert list(iterator) == chain[1:]  # blocks appended meanwhile are seen
        assert store.height == len(chain)
    with BlockStore(tmp_path, net.genesis) as store:
        assert list(store.iter_blocks()) == chain


def test_lookups_that_find_nothing(tmp_path, net, chain):
    fill(tmp_path, net, chain[:3])
    with BlockStore(tmp_path, net.genesis) as store:
        for bad in (0, 4, -1, 10**9, True, 1.0, "1", None):
            with pytest.raises(NotFound):
                store.get_block(bad)  # type: ignore[arg-type]
            with pytest.raises(NotFound):
                store.get_commit(bad)  # type: ignore[arg-type]
            with pytest.raises(NotFound):
                store.tx_proof(bad, 0)  # type: ignore[arg-type]
        for bad in (0, -1, True, 1.5, None):
            with pytest.raises(NotFound):
                store.iter_blocks(bad)  # type: ignore[arg-type]
        for bad in (-1, 3, 100, True, None, "0"):
            with pytest.raises(NotFound):
                store.tx_proof(1, bad)  # type: ignore[arg-type]
        assert isinstance(NotFound("x"), StorageError) and isinstance(NotFound("x"), LookupError)
        assert store.find_tx(bytes(32)) is None and store.find_tx("ab") is None  # type: ignore[arg-type]
        block_hash, tx_id = chain[0][0].hash(), chain[0][0].txs[0].tx_id
        assert store.get_block_by_hash(block_hash) == chain[0][0] and store.find_tx(tx_id) == (1, 0)
        for junk in (None, [1], {}, bytearray(block_hash), block_hash.hex(), block_hash[:-1], block_hash + b"\x00", 1):
            assert store.get_block_by_hash(junk) is None  # type: ignore[arg-type]
        for junk in (None, [1], {}, bytearray(tx_id), tx_id.hex(), tx_id[:-1], 1):
            assert store.find_tx(junk) is None  # type: ignore[arg-type]
        assert store.find_tx(chain[3][0].txs[0].tx_id) is None  # in a block that was never appended


def test_find_tx_and_proofs_verify_against_the_header(tmp_path, net, chain):
    fill(tmp_path, net, chain)
    with BlockStore(tmp_path, net.genesis, verify="fast") as store:
        for block, _ in chain:
            height = block.header.height
            header = store.get_block(height).header
            for position, tx in enumerate(block.txs):
                assert store.find_tx(tx.tx_id) == (height, position)
                proof = store.tx_proof(height, position)
                size = len(block.txs)
                assert verify_merkle_proof(header.tx_root, tx.encode(), position, size, proof)
                assert not verify_merkle_proof(header.tx_root, tx.encode(), (position + 1) % size, size, proof)
                assert not verify_merkle_proof(header.tx_root, tx.encode(), position, size + 1, proof)
                assert not verify_merkle_proof(header.tx_root, block.txs[(position + 1) % size].encode(), position, size, proof)
                other_root = chain[height % len(chain)][0].header.tx_root
                assert not verify_merkle_proof(other_root, tx.encode(), position, size, proof)


def test_find_tx_reports_the_first_block_when_a_transaction_repeats(tmp_path, net):
    repeated = net.tx()
    first = net.block(txs=[net.tx(), repeated])
    first_commit = net.commit_for(first)
    second = net.block(first, first_commit, txs=[repeated, net.tx()])  # replay protection is the state machine's job
    with BlockStore(tmp_path, net.genesis) as store:
        store.append(first, first_commit)
        store.append(second, net.commit_for(second))
        assert store.find_tx(repeated.tx_id) == (1, 1)
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.find_tx(repeated.tx_id) == (1, 1)
        assert store.find_tx(second.txs[1].tx_id) == (2, 1)


# -- what append refuses -----------------------------------------------------


def test_append_refuses_everything_that_is_not_the_next_final_block(tmp_path, net, chain):
    (b1, c1), (b2, c2), (b3, c3) = chain[:3]
    quorum = net.validators.quorum_power
    with BlockStore(tmp_path, net.genesis) as store:
        store.append(b1, c1)
        size = (tmp_path / SEGMENT).stat().st_size
        other_b2 = net.block(b1, c1)  # a different block at height 2
        refused = {
            "no commit": (b2, None, "does not finalise"),
            "commit as dict": (b2, c2.to_obj(), "does not finalise"),
            "too few signatures": (b2, net.commit_for(b2, signers=net.keys[: quorum - 1]), "does not finalise"),
            "no signatures": (b2, Commit(2, 0, b2.hash(), ()), "does not finalise"),
            "commit for another block at this height": (b2, net.commit_for(other_b2), "does not finalise"),
            "commit of the previous block": (b2, c1, "does not finalise"),
            "commit of a later block": (b2, c3, "does not finalise"),
            "commit relabelled": (b2, Commit(2, c1.round, b2.hash(), c1.signatures), "does not finalise"),
            "commit with wrong height": (b2, Commit(3, c2.round, b2.hash(), c2.signatures), "does not finalise"),
            "commit for another chain": (b2, net.commit_for(b2, chain_id="other-chain"), "does not finalise"),
            "commit by strangers": (b2, Net().commit_for(b2), "does not finalise"),
            "prevotes": (b2, net.commit_for(b2, vote_type="prevote"), "does not finalise"),
            "height too high": (b3, c3, "next height is 2"),
            "height already stored": (b1, c1, "next height is 2"),
            "not a block": (b2.to_obj(), c2, "not a block"),
            "block and commit swapped": (c2, b2, "not a block"),
            "none": (None, None, "not a block"),
            "block fails check_block": (rebuild(b2, time_ms=b1.header.time_ms), c2, "time"),
            "wrong prev_hash": (rebuild(b2, prev_hash=net.genesis.hash()), c2, "prev_hash"),
            "block of another network": (Net().chain(2)[1][0], c2, "prev_hash"),
        }
        tampered = rebody(net, b2, txs=[dataclasses.replace(b2.txs[0], signature=bytes(64))] + list(b2.txs[1:]))
        refused["invalid transaction signature, validly committed"] = (tampered, net.commit_for(tampered), "invalid signature")
        state_changed = rebuild(b2, state_root=bytes(32))
        refused["state root changed after the commit"] = (state_changed, c2, "does not finalise")
        for name, (block, commit, message) in refused.items():
            with pytest.raises(ChainError, match=message):
                store.append(block, commit)  # type: ignore[arg-type]
            assert not isinstance(ChainError(), StorageError)
            assert store.height == 1 and store.tip_hash == b1.hash(), name
            assert (tmp_path / SEGMENT).stat().st_size == size, name
        store.append(b2, c2)  # and the right one still goes in
        store.append(b3, c3)
        store.verify_all()
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 3 and list(store.iter_blocks()) == chain[:3]


def test_a_block_can_be_stored_with_any_valid_commit_for_it(tmp_path, net, chain):
    block = chain[0][0]
    other_commit = net.commit_for(block, round_=5, signers=net.keys[1:])
    assert other_commit != chain[0][1]
    with BlockStore(tmp_path, net.genesis) as store:
        store.append(block, other_commit)
        store.append(*chain[1])  # block 2 carries a different commit for block 1 inside it
        assert store.get_commit(1) == other_commit and store.get_block(2).last_commit == chain[0][1]


# -- wrong genesis, locking, lifecycle ----------------------------------------


def test_wrong_genesis_is_refused_and_nothing_is_touched(tmp_path, net, chain):
    fill(tmp_path, net, chain[:2])
    before = {name: (tmp_path / name).read_bytes() for name in os.listdir(tmp_path)}
    other = Net()  # same chain id, other validators
    renamed = dataclasses.replace(net.genesis, genesis_time_ms=GENESIS_TIME + 1)
    other_params = dataclasses.replace(net.genesis, params=ChainParams(max_txs_per_block=5))
    for genesis in (other.genesis, renamed, other_params, Net(chain_id="elsewhere").genesis):
        for verify in ("full", "fast"):
            with pytest.raises(StorageError, match="different genesis"):
                BlockStore(tmp_path, genesis, verify=verify)
    assert {name: (tmp_path / name).read_bytes() for name in os.listdir(tmp_path)} == before
    with BlockStore(tmp_path, net.genesis) as store:  # the failed attempts released the lock
        assert store.height == 2


def test_wrong_genesis_is_refused_even_for_an_empty_store(tmp_path, net):
    BlockStore(tmp_path, net.genesis).close()
    with pytest.raises(StorageError, match="different genesis"):
        BlockStore(tmp_path, Net().genesis)


def test_damaged_or_missing_store_file(tmp_path, net, chain):
    fill(tmp_path, net, chain[:2])
    meta = tmp_path / "store.json"
    good = meta.read_bytes()
    damaged = [
        b"",
        b"{}",
        good + b"\n",
        good[:-1],
        canonical_bytes({**canonical_loads(good), "format": 2}),
        canonical_bytes({**canonical_loads(good), "format": True}),
        canonical_bytes({**canonical_loads(good), "extra": 1}),
        canonical_bytes({k: v for k, v in canonical_loads(good).items() if k != "format"}),
        canonical_bytes({**canonical_loads(good), "genesis_hash": "00" * 32}),
        canonical_bytes([1]),
        b"x" * 5000,
    ]
    for content in damaged:
        meta.write_bytes(content)
        with pytest.raises(StorageError):
            BlockStore(tmp_path, net.genesis)
    meta.unlink()
    with pytest.raises(StorageError, match="no store.json"):  # block files without their identity
        BlockStore(tmp_path, net.genesis)
    assert not meta.exists()
    meta.write_bytes(good)
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 2


def test_double_open_is_locked_out(tmp_path, net, chain):
    first = BlockStore(tmp_path, net.genesis)
    first.append(*chain[0])
    for verify in ("full", "fast"):
        with pytest.raises(StorageError, match="already open"):
            BlockStore(tmp_path, net.genesis, verify=verify)
    first.append(*chain[1])  # the failed attempts did not disturb the holder
    assert first.height == 2
    first.close()
    second = BlockStore(tmp_path, net.genesis)
    assert second.height == 2
    with pytest.raises(StorageError, match="already open"):
        BlockStore(tmp_path, net.genesis)
    second.close()
    second.close()  # closing twice is fine


def test_another_process_is_locked_out(tmp_path, net, chain):
    with BlockStore(tmp_path, net.genesis) as store:
        store.append(*chain[0])
        pid = os.fork()
        if pid == 0:  # child: a separate process trying to open the same store
            code = 1
            try:
                BlockStore(tmp_path, net.genesis)
            except StorageError as exc:
                code = 0 if "already open" in str(exc) else 2
            except BaseException:
                code = 3
            os._exit(code)
        _, status = os.waitpid(pid, 0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
        store.append(*chain[1])
    pid = os.fork()
    if pid == 0:  # once released, another process can open it
        code = 1
        try:
            with BlockStore(tmp_path, net.genesis) as theirs:
                code = 0 if theirs.height == 2 else 2
        except BaseException:
            code = 3
        os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


def test_closed_store_refuses_work(tmp_path, net, chain):
    store = BlockStore(tmp_path, net.genesis)
    store.append(*chain[0])
    store.close()
    assert store.height == 1 and store.tip_hash == chain[0][0].hash()  # still known from memory
    calls = [
        lambda: store.append(*chain[1]),
        lambda: store.get_block(1),
        lambda: store.get_commit(1),
        lambda: store.get_block_by_hash(chain[0][0].hash()),
        lambda: store.find_tx(chain[0][0].txs[0].tx_id),
        lambda: store.tx_proof(1, 0),
        lambda: store.iter_blocks(),
        lambda: store.verify_all(),
        lambda: store.__enter__(),
    ]
    for call in calls:
        with pytest.raises(StorageError, match="closed"):
            call()


def test_constructor_arguments(tmp_path, net):
    with pytest.raises(ValueError):
        BlockStore(tmp_path, net.genesis, verify="none")
    with pytest.raises(TypeError):
        BlockStore(tmp_path, net.genesis.to_obj())  # type: ignore[arg-type]
    for bad in (0, -1, 2**40):
        with pytest.raises(ValueError):
            BlockStore(tmp_path, net.genesis, segment_bytes=bad)
    with pytest.raises(TypeError):
        BlockStore(tmp_path, net.genesis, segment_bytes=True)
    assert os.listdir(tmp_path) == []  # nothing was created by the refused calls
    nested = tmp_path / "a" / "b" / "store"
    with BlockStore(str(nested), net.genesis) as store:  # creates missing directories, accepts str
        assert store.height == 0
    not_a_directory = tmp_path / "file"
    not_a_directory.write_bytes(b"x")
    with pytest.raises(StorageError):
        BlockStore(not_a_directory, net.genesis)


# -- crash recovery ----------------------------------------------------------


def test_torn_tail_is_truncated_and_reported(tmp_path, net, chain):
    fill(tmp_path / "source", net, chain[:4])
    whole = (tmp_path / "source" / SEGMENT).read_bytes()
    start, end = record_bounds(tmp_path / "source")[-1]
    cuts = [start + 1, start + 3, start + 4, start + 8, start + 16, start + HEADER_BYTES - 1, start + HEADER_BYTES,
            start + HEADER_BYTES + 1, (start + end) // 2, end - 1]
    for number, cut in enumerate(cuts):
        directory = tmp_path / f"torn{number}"
        fill(directory, net, chain[:3])  # block 4 was being appended when the process died
        (directory / SEGMENT).write_bytes(whole[:cut])
        for verify in ("fast", "full"):
            with BlockStore(directory, net.genesis, verify=verify) as store:
                assert store.height == 3 and store.tip_hash == chain[2][0].hash()
                assert store.recovered_bytes == (cut - start if verify == "fast" else 0)  # second open: already clean
                assert list(store.iter_blocks()) == chain[:3]
                store.verify_all()
            assert (directory / SEGMENT).read_bytes() == whole[:start]  # cut back to the record boundary
        with BlockStore(directory, net.genesis) as store:  # the lost block can simply be appended again
            store.append(*chain[3])
            store.append(*chain[4])
        assert (directory / SEGMENT).read_bytes()[:end] == whole
        with BlockStore(directory, net.genesis) as store:
            assert store.height == 5 and store.recovered_bytes == 0


def test_torn_first_record_leaves_an_empty_store(tmp_path, net, chain):
    fill(tmp_path / "source", net, chain[:1])
    whole = (tmp_path / "source" / SEGMENT).read_bytes()
    tmp_path = tmp_path / "torn"
    BlockStore(tmp_path, net.genesis).close()  # nothing stored yet: the first append never completed
    (tmp_path / SEGMENT).write_bytes(whole[: len(whole) // 2])
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 0 and store.tip_hash == net.genesis.hash()
        assert store.recovered_bytes == len(whole) // 2
        store.append(*chain[0])
    assert (tmp_path / SEGMENT).read_bytes() == whole


def test_unwritten_zero_tail_is_recovered(tmp_path, net, chain):
    # A crash can leave a file whose size grew but whose data never reached the disk: zeros.
    fill(tmp_path / "source", net, chain[:3])
    whole = (tmp_path / "source" / SEGMENT).read_bytes()
    start, end = record_bounds(tmp_path / "source")[-1]
    record = whole[start:end]
    sector = (start // 512 + 2) * 512  # a sector boundary inside the last record
    assert start < sector and sector + 512 <= end
    damaged_tails = {
        "all zeros, short": bytes(10),
        "all zeros, a header long": bytes(HEADER_BYTES),
        "all zeros, a page": bytes(4096),
        "all zeros, same length as the record": bytes(len(record)),
        "header written, payload zeros": record[:HEADER_BYTES] + bytes(len(record) - HEADER_BYTES),
        "last sectors never written": whole[start:sector] + bytes(end - sector),
        "one sector in the middle never written": whole[start:sector] + bytes(512) + whole[sector + 512 : end],
        "first part never written": bytes(sector - start) + whole[sector:end],
    }
    for number, (name, tail) in enumerate(damaged_tails.items()):
        directory = tmp_path / f"zero{number}"
        fill(directory, net, chain[:2])
        with open(directory / SEGMENT, "ab") as handle:
            handle.write(tail)
        with BlockStore(directory, net.genesis) as store:
            assert store.height == 2, name
            assert store.recovered_bytes == len(tail), name
            store.append(*chain[2])
        assert (directory / SEGMENT).read_bytes() == whole, name


def test_flipped_byte_anywhere_is_detected_never_repaired(tmp_path, net, chain):
    fill(tmp_path, net, chain[:4])
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    bounds = record_bounds(tmp_path)
    positions = set()
    for start, end in bounds:  # every byte of every record header, and a spread of payload bytes
        positions.update(range(start, start + HEADER_BYTES))
        positions.update(range(start + HEADER_BYTES, end, 29))
        positions.update((end - 1, end - 2))
    assert len(positions) > 400
    for position in sorted(positions):
        damaged = bytearray(whole)
        damaged[position] ^= 0x20
        path.write_bytes(bytes(damaged))
        with pytest.raises(StorageError):
            BlockStore(tmp_path, net.genesis, verify="fast")
        assert path.read_bytes() == bytes(damaged), "the store must not modify a damaged file"
    middle_start, middle_end = bounds[1]
    for position in (middle_start, middle_start + 5, middle_start + 20, (middle_start + middle_end) // 2):
        for mask in (0x01, 0x80, 0xFF):
            damaged = bytearray(whole)
            damaged[position] ^= mask
            path.write_bytes(bytes(damaged))
            with pytest.raises(StorageError):
                BlockStore(tmp_path, net.genesis, verify="full")
            assert path.read_bytes() == bytes(damaged)
    path.write_bytes(whole)
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 4 and store.recovered_bytes == 0


def test_damage_in_front_of_committed_records_is_never_mistaken_for_a_torn_tail(tmp_path, net, chain):
    fill(tmp_path, net, chain[:4])
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    bounds = record_bounds(tmp_path)
    (s2, e2), (s3, e3) = bounds[1], bounds[2]

    huge = b"\xffMVB" + (2**31).to_bytes(4, "big")

    def refuses(content):
        path.write_bytes(content)
        for verify in ("fast", "full"):
            with pytest.raises(StorageError):
                BlockStore(tmp_path, net.genesis, verify=verify)
        assert path.read_bytes() == content

    # record 2 gets a valid header that claims more bytes than the file has: it "looks" incomplete
    longer = b"\xffMVB" + (len(whole) * 2).to_bytes(4, "big")
    fake_header = longer + tagged_hash("medivote/store/header", longer)[:8] + whole[s2 + 16 : s2 + HEADER_BYTES]
    refuses(whole[:s2] + fake_header + whole[s2 + HEADER_BYTES :])
    # a sector of zeros over record 2, with records 3 and 4 intact behind it
    refuses(whole[:s2] + bytes(e2 - s2) + whole[e2:])
    refuses(whole[: s2 + 10] + bytes(600) + whole[s2 + 610 :])
    # record 3 zeroed, record 4 intact
    refuses(whole[:s3] + bytes(e3 - s3) + whole[e3:])
    # a record removed from the middle, or two swapped: checksums fine, chain broken
    refuses(whole[:s2] + whole[e2:])
    refuses(whole[:s2] + whole[s3:e3] + whole[s2:e2] + whole[e3:])
    # a record duplicated
    refuses(whole[:e2] + whole[s2:e2] + whole[e2:])
    # garbage (not zeros, not the beginning of a record) after the last record, long or short
    refuses(whole + b"\x01" * 100)
    refuses(whole + b"\xffMVB" + b"\x01" * 60)
    refuses(whole + b"\x01")
    refuses(whole + b"\x01" * 10)
    refuses(whole + b"\xffMVX")
    refuses(whole + b"\xffMVB" + (500).to_bytes(4, "big") + b"\x01")  # header check does not start right
    refuses(whole + b"\xffMVB" + (500).to_bytes(4, "big") + bytes(8) + b"\x01" * 20)
    refuses(whole + whole[s2 : s2 + 8] + bytes([whole[s2 + 8] ^ 1]) + whole[s2 + 9 : s2 + 30])
    refuses(whole + huge[:8] + tagged_hash("medivote/store/header", huge)[:3])  # impossible length, cut short
    # an impossible length behind a valid header check
    refuses(whole + huge + tagged_hash("medivote/store/header", huge)[:8] + bytes(32) + b"{}")
    empty = b"\xffMVB" + (0).to_bytes(4, "big")
    refuses(whole + empty + tagged_hash("medivote/store/header", empty)[:8] + tagged_hash("medivote/store/record", b""))
    # The last committed record lost a sector AND a later append was torn.  Only the torn append may
    # be dropped; a record that was acknowledged before the next one began is never thrown away.
    s4, e4 = bounds[3]
    sector = (s4 // 512 + 2) * 512
    assert s4 + HEADER_BYTES <= sector and sector + 512 <= e4
    lost_sector = whole[:sector] + bytes(512) + whole[sector + 512 :]
    next_record = record_for(*chain[4])
    for cut in (1, 20, HEADER_BYTES, HEADER_BYTES + 30, len(next_record) - 1):
        refuses(lost_sector + next_record[:cut])
    refuses(lost_sector + bytes(100))
    # Alone at the very end the bytes look exactly like a torn write.  The height mark knows that
    # block 4 was acknowledged, so it is reported as damage and nothing is cut off ...
    refuses(lost_sector)
    with pytest.raises(StorageError, match="committed block is damaged"):
        BlockStore(tmp_path, net.genesis)
    # ... unless there is no mark (a store from before the mark existed, or an operator who
    # deleted it to accept the loss): then only the bytes can decide, as they always did.
    (tmp_path / "HIGHWATER").unlink()
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 3 and store.recovered_bytes == e4 - s4
    path.write_bytes(whole)
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 4


def test_records_with_valid_checksums_but_invalid_content_are_refused(tmp_path, net, chain):
    (b1, c1), (b2, c2), (b3, c3) = chain[:3]
    quorum = net.validators.quorum_power
    weak_commit = net.commit_for(b2, signers=net.keys[: quorum - 1])
    forged_tx_block = rebody(net, b2, txs=[dataclasses.replace(b2.txs[0], signature=bytes(64))] + list(b2.txs[1:]))
    late = rebuild(b2, time_ms=b1.header.time_ms)
    stranger = Net()
    foreign = rebuild(b1, chain_id="elsewhere")
    unlinked = rebuild(b2, prev_hash=bytes(32))
    cases = {
        # (records, refused by fast verification too?)
        "commit below quorum": ([(b1, c1), (b2, weak_commit)], False),
        "commit by strangers": ([(b1, c1), (b2, stranger.commit_for(b2))], False),
        "transaction signature invalid": ([(b1, c1), (forged_tx_block, net.commit_for(forged_tx_block))], False),
        "time not increasing": ([(b1, c1), (late, net.commit_for(late))], False),
        "commit names another block": ([(b1, c1), (b2, c1)], True),
        "commit names another height": ([(b1, c1), (b2, Commit(3, c2.round, b2.hash(), c2.signatures))], True),
        "height skipped": ([(b1, c1), (b3, c3)], True),
        "starts at height 2": ([(b2, c2)], True),
        "same block twice": ([(b1, c1), (b1, c1)], True),
        "prev_hash broken": ([(b1, c1), (rebuild(b2, prev_hash=bytes(32)), c2)], True),
        "body does not match tx_root": ([(b1, c1), (Block(b2.header, b2.txs[:-1], b2.last_commit), c2)], True),
        "last commit does not match its hash": ([(b1, c1), (Block(b2.header, b2.txs, net.commit_for(b1, round_=9)), c2)], True),
        "block of another chain id": ([(Net(chain_id="elsewhere").chain(1)[0])], True),
        # one thing wrong at a time, everything else (including the commit's block hash) consistent
        "only the chain id differs": ([(foreign, net.commit_for(foreign))], True),
        "only prev_hash differs": ([(b1, c1), (unlinked, net.commit_for(unlinked))], True),
        "commit for another block at the same height": ([(b1, c1), (b2, net.commit(b3.hash(), 2))], True),
        "commit with more signatures than a validator set can have": (
            [(b1, c1), (b2, Commit(2, c2.round, b2.hash(), c2.signatures * 70))], True),
    }
    for number, (name, (records, fast_refuses)) in enumerate(cases.items()):
        directory = tmp_path / f"case{number}"
        write_store(directory, net, records)
        content = (directory / SEGMENT).read_bytes()
        # an oversized commit is now refused when the record is decoded, before verification
        expected = "does not decode" if "more signatures" in name else "fails verification"
        with pytest.raises(StorageError, match=expected):
            BlockStore(directory, net.genesis, verify="full")
        if fast_refuses:
            with pytest.raises(StorageError, match=expected):
                BlockStore(directory, net.genesis, verify="fast")
        else:
            # fast mode checks hashes, not signatures: it opens, and verify_all tells the truth
            with BlockStore(directory, net.genesis, verify="fast") as store:
                assert store.height == len(records)
                with pytest.raises(StorageError, match="fails verification"):
                    store.verify_all()
        assert (directory / SEGMENT).read_bytes() == content, name
    # payloads that are not block records at all
    block_obj, commit_obj = b1.to_obj(), c1.to_obj()
    payloads = [
        b"{}",
        b"null",
        b'{"block":1,"commit":2}',
        canonical_bytes({"block": block_obj}),
        canonical_bytes({"block": block_obj, "commit": commit_obj, "extra": 1}),
        canonical_bytes({"block": block_obj, "commit": None}),
        canonical_bytes({"block": commit_obj, "commit": block_obj}),
        canonical_bytes({"block": block_obj, "commit": commit_obj}) + b" ",
        b'{"commit":' + canonical_bytes(commit_obj) + b',"block":' + canonical_bytes(block_obj) + b"}",
        b"not json",
    ]
    for number, payload in enumerate(payloads):
        directory = tmp_path / f"payload{number}"
        BlockStore(directory, net.genesis).close()
        (directory / SEGMENT).write_bytes(frame(payload))
        for verify in ("fast", "full"):
            with pytest.raises(StorageError, match="does not decode"):
                BlockStore(directory, net.genesis, verify=verify)
        assert (directory / SEGMENT).read_bytes() == frame(payload)


def test_complete_final_record_with_a_bad_checksum_is_an_error_not_a_torn_write(tmp_path, net, chain):
    fill(tmp_path, net, chain[:3])
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    start, end = record_bounds(tmp_path)[-1]
    for position in (start + HEADER_BYTES, (start + end) // 2, end - 1, start + 20, start + 6, start):
        damaged = bytearray(whole)
        damaged[position] ^= 0x04
        path.write_bytes(bytes(damaged))
        with pytest.raises(StorageError):
            BlockStore(tmp_path, net.genesis)
        assert path.read_bytes() == bytes(damaged)


def test_damage_after_opening_is_caught_on_read_and_by_verify_all(tmp_path, net, chain):
    fill(tmp_path, net, chain[:4])
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    start, end = record_bounds(tmp_path)[1]
    with BlockStore(tmp_path, net.genesis) as store:
        store.verify_all()
        damaged = bytearray(whole)
        damaged[(start + end) // 2] ^= 0x01
        path.write_bytes(bytes(damaged))
        with pytest.raises(StorageError, match="checksum"):
            store.get_block(2)
        with pytest.raises(StorageError):
            store.get_commit(2)
        with pytest.raises(StorageError):
            store.get_block_by_hash(chain[1][0].hash())
        with pytest.raises(StorageError):
            store.tx_proof(2, 0)
        with pytest.raises(StorageError):
            list(store.iter_blocks())
        with pytest.raises(StorageError):
            store.verify_all()
        assert store.get_block(1) == chain[0][0] and store.get_block(3) == chain[2][0]
        # the file cut short behind the store's back
        path.write_bytes(whole[: end - 5])
        with pytest.raises(StorageError):
            store.get_block(2)
        with pytest.raises(StorageError):
            store.get_block(4)
        with pytest.raises(StorageError):
            store.verify_all()
        # verify_all only reports: what looks like a torn tail is not cut off under a running store
        assert path.read_bytes() == whole[: end - 5] and store.recovered_bytes == 0
        with pytest.raises(StorageError):  # and it will not append to a file it no longer understands
            store.append(*chain[4])
        # records replaced by other valid records
        path.write_bytes(whole[:start] + whole[end:] + whole[start:end])
        with pytest.raises(StorageError):
            store.verify_all()
        path.write_bytes(whole)
    with BlockStore(tmp_path, net.genesis) as store:
        store.verify_all()
        assert store.height == 4


def same_shape_chains(net, length=3):
    """Two different valid chains whose records have exactly the same sizes."""
    chains = []
    for letter in "ab":
        pairs, prev, prev_commit = [], None, None
        for number in range(length):
            block = net.block(prev, prev_commit, txs=[unsigned_tx(CHAIN, "note", {"k": letter * 8, "n": number})])
            commit = net.commit_for(block)
            pairs.append((block, commit))
            prev, prev_commit = block, commit
        chains.append(pairs)
    return chains


def test_valid_records_of_another_history_swapped_in_after_opening_are_caught(tmp_path, net):
    ours, theirs = same_shape_chains(net)
    fill(tmp_path / "ours", net, ours)
    fill(tmp_path / "theirs", net, theirs)
    path = tmp_path / "ours" / SEGMENT
    original, replacement = path.read_bytes(), (tmp_path / "theirs" / SEGMENT).read_bytes()
    assert record_bounds(tmp_path / "ours") == record_bounds(tmp_path / "theirs") and original != replacement
    with BlockStore(tmp_path / "ours", net.genesis) as store:
        # every checksum is right and every block is final: only the store's own index can tell
        path.write_bytes(replacement)
        for height in (1, 2, 3):
            with pytest.raises(StorageError, match=f"is not block {height}"):
                store.get_block(height)
            with pytest.raises(StorageError, match=f"is not block {height}"):
                store.get_commit(height)
        with pytest.raises(StorageError, match="is not block 1"):
            store.get_block_by_hash(ours[0][0].hash())
        assert store.get_block_by_hash(theirs[0][0].hash()) is None
        with pytest.raises(StorageError, match="changed since"):
            store.verify_all()
        # two of our own records in each other's place
        (s2, e2), (s3, e3) = record_bounds(tmp_path / "theirs")[1:]
        assert e2 - s2 == e3 - s3
        path.write_bytes(original[:s2] + original[s3:e3] + original[s2:e2])
        with pytest.raises(StorageError, match="is not block 2"):
            store.get_block(2)
        with pytest.raises(StorageError, match="is not block 3"):
            store.get_block(3)
        assert store.get_block(1) == ours[0][0]
        path.write_bytes(original)
        store.verify_all()
        assert list(store.iter_blocks()) == ours


def test_a_record_added_behind_the_store_is_reported_not_adopted(tmp_path, net, chain):
    fill(tmp_path, net, chain[:3])
    path = tmp_path / SEGMENT
    whole = path.read_bytes()
    with BlockStore(tmp_path, net.genesis) as store:
        with open(path, "ab") as handle:
            handle.write(record_for(*chain[3]))  # a perfectly valid next record, not written by this store
        assert store.height == 3
        with pytest.raises(StorageError, match="changed since"):
            store.verify_all()
        with pytest.raises(StorageError, match="changed size"):
            store.append(*chain[3])
        assert store.height == 3 and path.read_bytes() == whole + record_for(*chain[3])
    with BlockStore(tmp_path, net.genesis) as store:  # a fresh open verifies it like any other record
        assert store.height == 4
        store.verify_all()


def test_a_failed_write_stops_the_store_until_it_is_reopened(tmp_path, net, chain, monkeypatch):
    store = BlockStore(tmp_path, net.genesis)
    store.append(*chain[0])
    real_fsync = os.fsync

    def failing_fsync(fd):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "fsync", failing_fsync)
    with pytest.raises(StorageError, match="could not store block 2"):
        store.append(*chain[1])
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert store.height == 1  # not acknowledged, so not counted
    with pytest.raises(StorageError, match="reopen"):
        store.append(*chain[1])
    assert store.get_block(1) == chain[0][0]  # reading what is committed still works
    store.close()
    # After a failed fsync nobody knows what reached the disk.  Reopening decides from the file:
    # here the bytes did arrive, and the block is a verified final block, so it is there.
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 2 and store.recovered_bytes == 0
        store.append(*chain[2])


def test_a_partial_write_is_cleaned_up_on_reopen(tmp_path, net, chain, monkeypatch):
    store = BlockStore(tmp_path, net.genesis)
    store.append(*chain[0])
    size = (tmp_path / SEGMENT).stat().st_size
    real_write = os.write
    calls = []

    def short_then_fail(fd, data):
        calls.append(len(data))
        if len(calls) == 1:
            return real_write(fd, bytes(data[:100]))  # a short write: the store must continue
        if len(calls) == 2:
            return real_write(fd, bytes(data[:7]))
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "write", short_then_fail)
    with pytest.raises(StorageError, match="No space left"):
        store.append(*chain[1])
    monkeypatch.setattr(os, "write", real_write)
    assert len(calls) == 3 and calls[1] == calls[0] - 100 and calls[2] == calls[1] - 7
    assert (tmp_path / SEGMENT).stat().st_size == size + 107
    with pytest.raises(StorageError, match="reopen"):
        store.append(*chain[1])
    store.close()
    with BlockStore(tmp_path, net.genesis) as store:
        assert store.height == 1 and store.recovered_bytes == 107
        store.append(*chain[1])
        assert store.height == 2
        store.verify_all()


def test_append_fsyncs_before_it_returns(tmp_path, net, chain, monkeypatch):
    synced = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        synced.append(os.fstat(fd).st_size)
        real_fsync(fd)

    with BlockStore(tmp_path, net.genesis) as store:
        monkeypatch.setattr(os, "fsync", recording_fsync)
        for block, commit in chain[:3]:
            before = len(synced)
            store.append(block, commit)
            # the file, at its full new size, was fsynced during this append
            assert (tmp_path / SEGMENT).stat().st_size in synced[before:]
        monkeypatch.setattr(os, "fsync", real_fsync)


def test_recovery_makes_the_truncation_durable(tmp_path, net, chain, monkeypatch):
    fill(tmp_path / "source", net, chain[:3])
    start, end = record_bounds(tmp_path / "source")[-1]
    whole = (tmp_path / "source" / SEGMENT).read_bytes()
    tmp_path = tmp_path / "torn"
    fill(tmp_path, net, chain[:2])  # the append of block 3 was interrupted seven bytes short
    path = tmp_path / SEGMENT
    path.write_bytes(whole[: end - 7])
    synced = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        status = os.fstat(fd)
        synced.append((stat.S_ISREG(status.st_mode), status.st_size))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", recording_fsync)
    store = BlockStore(tmp_path, net.genesis)
    monkeypatch.setattr(os, "fsync", real_fsync)
    try:
        assert store.height == 2 and store.recovered_bytes == end - 7 - start
        assert (True, start) in synced  # the shortened file was fsynced before the store went on
    finally:
        store.close()


def test_a_new_segment_file_is_made_durable_before_a_block_goes_into_it(tmp_path, net, chain, monkeypatch):
    synced = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        synced.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        real_fsync(fd)

    with BlockStore(tmp_path, net.genesis, segment_bytes=two_per_segment(chain)) as store:
        monkeypatch.setattr(os, "fsync", recording_fsync)
        for number, (block, commit) in enumerate(chain[:4], start=1):
            del synced[:]
            store.append(block, commit)
            # blocks 1 and 3 open a new file: its directory entry is synced first, then the record,
            # and last of all the height mark (never before the record it speaks of)
            assert synced == (["directory", "file", "file"] if number % 2 else ["file", "file"]), number
        monkeypatch.setattr(os, "fsync", real_fsync)


def test_a_segment_that_cannot_be_made_durable_stops_the_store(tmp_path, net, chain, monkeypatch):
    options = dict(segment_bytes=two_per_segment(chain))
    store = BlockStore(tmp_path, net.genesis, **options)
    store.append(*chain[0])
    store.append(*chain[1])
    real_fsync = os.fsync

    def no_directory_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(5, "Input/output error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", no_directory_sync)
    with pytest.raises(StorageError, match="could not store block 3"):
        store.append(*chain[2])  # would start blocks-000002.seg
    monkeypatch.setattr(os, "fsync", real_fsync)
    assert store.height == 2
    with pytest.raises(StorageError, match="reopen"):
        store.append(*chain[2])
    store.close()
    with BlockStore(tmp_path, net.genesis, **options) as store:
        assert store.height == 2 and store.recovered_bytes == 0
        for block, commit in chain[2:]:
            store.append(block, commit)
        assert list(store.iter_blocks()) == chain
        store.verify_all()


# -- segments ----------------------------------------------------------------


def test_segments_roll_and_reopen(tmp_path, net, chain):
    fill(tmp_path, net, chain, segment_bytes=two_per_segment(chain))
    names = sorted(name for name in os.listdir(tmp_path) if name.endswith(".seg"))
    assert names == ["blocks-000001.seg", "blocks-000002.seg", "blocks-000003.seg"]
    assert [len(record_bounds(tmp_path, name)) for name in names] == [2, 2, 2]
    for verify in ("full", "fast"):
        with BlockStore(tmp_path, net.genesis, verify=verify) as store:  # a different segment size is fine for reading
            assert list(store.iter_blocks()) == chain
            for block, _ in chain:
                assert store.get_block_by_hash(block.hash()) == block
                assert store.find_tx(block.txs[1].tx_id) == (block.header.height, 1)
            store.verify_all()


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc to count open files")
def test_rolling_segments_does_not_leak_file_descriptors(tmp_path, net, chain):
    def open_files():
        return len(os.listdir("/proc/self/fd"))

    before = open_files()
    record = max(len(record_for(block, commit)) for block, commit in chain)
    with BlockStore(tmp_path, net.genesis, segment_bytes=record) as store:  # one block per file
        store.append(*chain[0])
        with_one_segment = open_files()
        for block, commit in chain[1:]:
            store.append(block, commit)
        assert len([name for name in os.listdir(tmp_path) if name.endswith(".seg")]) == len(chain)
        assert open_files() == with_one_segment  # the lock file and the one segment being written
        list(store.iter_blocks())
        store.verify_all()
        assert open_files() == with_one_segment
    assert open_files() == before


def test_a_record_larger_than_a_segment_still_gets_stored(tmp_path, net, chain):
    fill(tmp_path, net, chain[:3], segment_bytes=1)
    assert sorted(name for name in os.listdir(tmp_path) if name.endswith(".seg")) == [
        "blocks-000001.seg", "blocks-000002.seg", "blocks-000003.seg"]
    with BlockStore(tmp_path, net.genesis, segment_bytes=1) as store:
        assert list(store.iter_blocks()) == chain[:3]
        store.append(*chain[3])
    assert (tmp_path / "blocks-000004.seg").exists()


def test_missing_or_damaged_segments(tmp_path, net, chain):
    options = dict(segment_bytes=two_per_segment(chain))
    fill(tmp_path / "a", net, chain, **options)
    (tmp_path / "a" / "blocks-000002.seg").unlink()
    with pytest.raises(StorageError, match="missing a segment"):
        BlockStore(tmp_path / "a", net.genesis)
    fill(tmp_path / "b", net, chain, **options)
    (tmp_path / "b" / "blocks-000001.seg").unlink()
    with pytest.raises(StorageError, match="missing a segment"):
        BlockStore(tmp_path / "b", net.genesis)
    # a torn record is only tolerated at the very end of the log
    fill(tmp_path / "c", net, chain, **options)
    first = tmp_path / "c" / "blocks-000001.seg"
    content = first.read_bytes()
    first.write_bytes(content[:-10])
    for verify in ("fast", "full"):
        with pytest.raises(StorageError):
            BlockStore(tmp_path / "c", net.genesis, verify=verify)
    assert first.read_bytes() == content[:-10]
    # segments swapped: checksums fine, chain broken
    fill(tmp_path / "d", net, chain, **options)
    one, two = tmp_path / "d" / "blocks-000001.seg", tmp_path / "d" / "blocks-000002.seg"
    one_bytes, two_bytes = one.read_bytes(), two.read_bytes()
    one.write_bytes(two_bytes)
    two.write_bytes(one_bytes)
    with pytest.raises(StorageError, match="fails verification"):
        BlockStore(tmp_path / "d", net.genesis, verify="fast")
    # other files in the directory are left alone and do not confuse the store
    fill(tmp_path / "e", net, chain[:2], **options)
    (tmp_path / "e" / "blocks-000001.seg.bak").write_bytes(b"junk")
    (tmp_path / "e" / "notes.txt").write_bytes(b"junk")
    (tmp_path / "e" / "blocks-1.seg").write_bytes(b"junk")
    with BlockStore(tmp_path / "e", net.genesis) as store:
        assert store.height == 2
    assert (tmp_path / "e" / "notes.txt").read_bytes() == b"junk"


def test_same_blocks_in_another_layout_behind_the_store_are_reported(tmp_path, net, chain):
    options = dict(segment_bytes=two_per_segment(chain))
    fill(tmp_path, net, chain[:4], **options)
    one, two = tmp_path / "blocks-000001.seg", tmp_path / "blocks-000002.seg"
    one_bytes, two_bytes = one.read_bytes(), two.read_bytes()
    with BlockStore(tmp_path, net.genesis, **options) as store:
        one.write_bytes(one_bytes + two_bytes)  # every record still there and valid, the tip unchanged
        two.write_bytes(b"")
        with pytest.raises(StorageError, match="changed since"):
            store.verify_all()
        with pytest.raises(StorageError):
            store.get_block(3)
        with pytest.raises(StorageError, match="changed size"):
            store.append(*chain[4])
        assert store.get_block(2) == chain[1][0]
    assert one.read_bytes() == one_bytes + two_bytes and two.read_bytes() == b""


def test_a_segment_file_that_appears_from_elsewhere_is_never_written_into(tmp_path, net, chain):
    options = dict(segment_bytes=two_per_segment(chain))
    with BlockStore(tmp_path, net.genesis, **options) as store:
        store.append(*chain[0])
        store.append(*chain[1])
        intruder = tmp_path / "blocks-000002.seg"
        intruder.write_bytes(b"someone else's data")
        with pytest.raises(StorageError, match="could not store block 3"):
            store.append(*chain[2])
        assert store.height == 2 and intruder.read_bytes() == b"someone else's data"
        with pytest.raises(StorageError, match="reopen"):
            store.append(*chain[2])
    with pytest.raises(StorageError):  # and a fresh open does not guess either
        BlockStore(tmp_path, net.genesis, **options)
    assert intruder.read_bytes() == b"someone else's data"
    intruder.unlink()
    with BlockStore(tmp_path, net.genesis, **options) as store:
        assert store.height == 2
        store.append(*chain[2])
        assert len(record_bounds(tmp_path, "blocks-000002.seg")) == 1


def test_crash_right_after_starting_a_segment(tmp_path, net, chain):
    options = dict(segment_bytes=two_per_segment(chain))
    fill(tmp_path, net, chain[:2], **options)
    (tmp_path / "blocks-000002.seg").write_bytes(b"")  # created, nothing written yet
    with BlockStore(tmp_path, net.genesis, **options) as store:
        assert store.height == 2 and store.recovered_bytes == 0
        store.append(*chain[2])
    assert len(record_bounds(tmp_path, "blocks-000002.seg")) == 1
    # torn first record of a new segment: two blocks stored, the third never completed
    half = (tmp_path / "blocks-000002.seg").read_bytes()[:40]
    tmp_path = tmp_path / "torn"
    fill(tmp_path, net, chain[:2], **options)
    (tmp_path / "blocks-000002.seg").write_bytes(half)
    with BlockStore(tmp_path, net.genesis, **options) as store:
        assert store.height == 2 and store.recovered_bytes == 40
        for block, commit in chain[2:]:
            store.append(block, commit)
    with BlockStore(tmp_path, net.genesis) as store:
        assert list(store.iter_blocks()) == chain


# -- bigger blocks -----------------------------------------------------------


def test_large_blocks_and_many_transactions(tmp_path):
    net = Net(7)
    prev = prev_commit = None
    stored = []
    with BlockStore(tmp_path, net.genesis) as store:
        for height in range(1, 4):
            txs = [net.tx(signed=i % 2 == 0, pad="p" * (i % 50)) for i in range(150)]
            txs.append(unsigned_tx(CHAIN, "blob", {"data": "z" * 200_000, "h": height}))
            block = net.block(prev, prev_commit, txs=txs)
            commit = net.commit_for(block)
            store.append(block, commit)
            stored.append((block, commit))
            prev, prev_commit = block, commit
        assert store.find_tx(stored[2][0].txs[150].tx_id) == (3, 150)
    with BlockStore(tmp_path, net.genesis) as store:
        assert list(store.iter_blocks()) == stored
        block = store.get_block(2)
        assert block.header.tx_root == compute_tx_root(block.txs)
        for position in (0, 77, 150):
            proof = store.tx_proof(2, position)
            assert verify_merkle_proof(block.header.tx_root, block.txs[position].encode(), position, 151, proof)


def test_keys_are_not_needed_to_read_a_store(tmp_path, net, chain):
    # Anyone holding the genesis document can open and fully verify a copy of the chain.
    fill(tmp_path, net, chain)
    genesis_file = tmp_path / "genesis.json"
    net.genesis.save(genesis_file)
    from medivote.chain.genesis import Genesis

    with BlockStore(tmp_path, Genesis.load(genesis_file), verify="full") as store:
        assert store.height == len(chain)
        store.verify_all()
    assert SigningKey  # (no signing key was used above)
