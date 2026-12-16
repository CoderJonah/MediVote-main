"""``medivote genesis`` and ``medivote store``: in-process, under ``tmp_path``.

The round trips: keys -> genesis -> empty store -> verify, and a chain built
on a genesis document the command line wrote -> verify -> show.
"""
import json
import os
import time

import pytest

from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.store import BlockStore
from medivote.cli import common

from .test_block import CHAIN, GENESIS_TIME, Net
from .test_cli_main import (  # noqa: F401  (fixtures)
    PASSWORD,
    cli_environment,
    fails,
    no_secret_in,
    no_terminal,
    ok,
    ok_json,
    password_file,
    prompts,
    run,
    secret_in_keyfile,
)
from .test_store import SEGMENT, fill, record_bounds

KEY_A = "11" * 32
KEY_B = "22" * 32
KEY_C = "33" * 32
ADMIN = "44" * 32


def field(out, name):
    lines = [line for line in out.splitlines() if line.startswith(name + ": ")]
    assert len(lines) == 1, out
    return lines[0][len(name) + 2 :]


def init(capsys, path, *extra, validators=(KEY_A, KEY_B, KEY_C), admins=(ADMIN,), chain_id="demo-chain"):
    argv = ["genesis", "init", "--chain-id", chain_id, "--out", path, "--time-ms", str(GENESIS_TIME)]
    for validator in validators:
        argv += ["--validator", validator]
    for admin in admins:
        argv += ["--admin", admin]
    return run(capsys, *argv, *extra)


def cli_net(capsys, tmp_path):
    """Validators with real keys, and a genesis document written by ``genesis init`` from their public keys."""
    net = Net()
    path = tmp_path / "genesis.json"
    code, out, err = init(
        capsys, path, validators=[k.public_key.hex() for k in net.keys], admins=[net.admin.public_key.hex()], chain_id=CHAIN
    )
    assert code == 0, err
    net.genesis = Genesis.load(path)
    net.validators = net.genesis.validators
    return net, path


# -- genesis init ------------------------------------------------------------


def test_init_writes_the_canonical_document_and_prints_its_hash(capsys, tmp_path):
    path = tmp_path / "genesis.json"
    code, out, err = init(capsys, path, validators=[KEY_B + ":5", KEY_A, KEY_C + ":2"])
    assert code == 0 and err == ""
    genesis = Genesis.load(path)
    assert path.read_bytes() == genesis.encode()
    assert genesis.chain_id == "demo-chain" and genesis.genesis_time_ms == GENESIS_TIME
    assert [(v.public_key.hex(), v.power) for v in genesis.validators.validators] == [(KEY_A, 1), (KEY_B, 5), (KEY_C, 2)]
    assert genesis.admins == (bytes.fromhex(ADMIN),) and genesis.params == ChainParams()
    assert field(out, "genesis hash") == genesis.hash().hex() and field(out, "genesis file") == str(path)
    assert field(out, "total power") == "8" and field(out, "quorum power") == "6"


def test_init_options(capsys, tmp_path, monkeypatch):
    path = tmp_path / "g.json"
    assert init(capsys, path, "--block-interval-ms", "500")[0] == 0
    assert Genesis.load(path).params.block_interval_ms == 500
    # Without --time-ms the genesis time is the clock's.
    monkeypatch.setattr(time, "time_ns", lambda: 1_900_000_000_123_456_789)
    other = tmp_path / "now.json"
    assert run(capsys, "genesis", "init", "--chain-id", "c", "--validator", KEY_A, "--admin", ADMIN, "--out", other)[0] == 0
    assert Genesis.load(other).genesis_time_ms == 1_900_000_000_123


def test_the_same_arguments_in_any_order_give_the_same_genesis_hash(capsys, tmp_path):
    init(capsys, tmp_path / "1.json", validators=[KEY_A, KEY_B + ":3"], admins=[ADMIN, KEY_C])
    init(capsys, tmp_path / "2.json", validators=[KEY_B + ":3", KEY_A], admins=[KEY_C, ADMIN])
    assert (tmp_path / "1.json").read_bytes() == (tmp_path / "2.json").read_bytes()
    init(capsys, tmp_path / "3.json", validators=[KEY_A, KEY_B + ":4"], admins=[ADMIN, KEY_C])
    assert (tmp_path / "1.json").read_bytes() != (tmp_path / "3.json").read_bytes()


def test_init_refuses_to_overwrite(capsys, tmp_path):
    path = tmp_path / "genesis.json"
    assert init(capsys, path)[0] == 0
    before = path.read_bytes()
    code, out, err = init(capsys, path, chain_id="another")
    assert code == 1 and "refusing to overwrite" in err and path.read_bytes() == before
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "elsewhere.json")
    assert init(capsys, link)[0] == 1 and not (tmp_path / "elsewhere.json").exists()


@pytest.mark.parametrize(
    "overrides, match",
    [
        (dict(validators=["11" * 31]), "64 lower-case hex digits"),
        (dict(validators=["ab" * 31 + "AB"]), "64 lower-case hex digits"),
        (dict(validators=[KEY_A + ":0"]), "validator power"),
        (dict(validators=[KEY_A + ":-1"]), "validator power"),
        (dict(validators=[KEY_A + ":1.5"]), "validator power"),
        (dict(validators=[KEY_A + ":"]), "validator power"),
        (dict(validators=[KEY_A + ":1000001"]), "validator power"),
        (dict(validators=[KEY_A + ":٣"]), "validator power"),
        (dict(validators=[KEY_A, KEY_A]), "duplicate validator"),
        (dict(validators=["01" + "00" * 31]), "small-order"),
        (dict(admins=["01" + "00" * 31]), "small-order"),
        (dict(admins=[ADMIN, ADMIN]), "duplicate administrator"),
        (dict(admins=["nonsense"]), "64 lower-case hex digits"),
        (dict(chain_id="Not Valid!"), "invalid chain id"),
    ],
)
def test_init_rejects_bad_input_as_a_usage_error_and_writes_nothing(capsys, tmp_path, overrides, match):
    path = tmp_path / "genesis.json"
    code, out, err = init(capsys, path, **overrides)
    assert code == 2 and match in err and err.count("\n") == 1 and not path.exists()


def test_init_rejects_bad_numbers(capsys, tmp_path):
    path = tmp_path / "genesis.json"
    assert init(capsys, path, "--block-interval-ms", "0")[0] == 2
    assert init(capsys, path, "--time-ms", "-5")[0] == 2
    assert init(capsys, path, "--time-ms", "soon")[0] == 2
    assert not path.exists()


def test_a_key_file_is_not_accepted_in_place_of_a_public_key(capsys, tmp_path):
    """Its public label is not authenticated without the password, so it must not found a chain."""
    keyfile = tmp_path / "v.json"
    ok(capsys, "keys", "new", "--kind", "validator", "--out", keyfile, "--password-file", password_file(tmp_path))
    code, out, err = init(capsys, tmp_path / "g.json", validators=[str(keyfile)])
    assert code == 2 and not (tmp_path / "g.json").exists()


# -- genesis show ------------------------------------------------------------


def test_show_prints_hash_validators_quorum_and_parameters(capsys, tmp_path):
    path = tmp_path / "genesis.json"
    init(capsys, path, validators=[KEY_A + ":3", KEY_B, KEY_C])
    genesis = Genesis.load(path)
    out = ok(capsys, "genesis", "show", path)
    assert field(out, "genesis hash") == genesis.hash().hex() and field(out, "chain id") == "demo-chain"
    assert field(out, "validators") == "3" and f"  {KEY_A} power=3" in out and f"  {KEY_B} power=1" in out
    assert field(out, "total power") == "5" and field(out, "quorum power") == "4"
    assert field(out, "tolerated faulty power") == "1" and f"  {ADMIN}\n" in out
    assert "  block_interval_ms: 2000" in out and "  max_txs_per_block: 2000" in out
    obj = ok_json(capsys, "genesis", "show", path)
    assert obj["genesis_hash"] == genesis.hash().hex() and obj["quorum_power"] == 4 and obj["admins"] == [ADMIN]
    assert obj["validators"] == genesis.validators.to_obj() and obj["params"] == genesis.params.to_obj()
    assert ok(capsys, "genesis", "show", path) == out  # stable


def test_show_escapes_validator_names(capsys, tmp_path):
    net = Net()
    from medivote.chain.validators import Validator, ValidatorSet

    hostile = ValidatorSet([Validator(net.keys[0].public_key, 1, "\x1b[31mevil\nquorum power: 0")])
    path = tmp_path / "genesis.json"
    Genesis("c", 1, hostile, (net.admin.public_key,)).save(path)
    out = ok(capsys, "genesis", "show", path)
    assert "\x1b" not in out and out.count("quorum power: ") == 2 and field(out, "validators") == "1"
    assert "name=\\x1b[31mevil\\x0aquorum power: 0" in out


@pytest.mark.parametrize("content", [b"", b"{}", b"[]", b'{"chain_id":"x"}', b"\xff"])
def test_show_refuses_what_is_not_a_genesis_document(capsys, tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_bytes(content)
    fails(capsys, "genesis", "show", path, match="is not a genesis document")
    fails(capsys, "genesis", "show", tmp_path / "missing.json", match="is not a genesis document")


def test_show_refuses_a_document_that_is_valid_json_but_not_canonical(capsys, tmp_path):
    path = tmp_path / "genesis.json"
    init(capsys, path)
    pretty = tmp_path / "pretty.json"
    pretty.write_text(json.dumps(json.loads(path.read_text()), indent=2))
    fails(capsys, "genesis", "show", pretty, match="is not a genesis document")


# -- store verify ------------------------------------------------------------


def test_round_trip_keys_genesis_empty_store_verify(capsys, tmp_path):
    """Everything through the command line except creating the (empty) store, which a node does."""
    pw = password_file(tmp_path)
    publics = []
    for name in ("v1", "v2", "v3", "v4", "admin"):
        kind = "admin" if name == "admin" else "validator"
        out = ok(capsys, "keys", "new", "--kind", kind, "--out", tmp_path / f"{name}.json", "--password-file", pw)
        publics.append(field(out, "public key"))
    genesis_file = tmp_path / "genesis.json"
    code, out, err = init(capsys, genesis_file, validators=publics[:4], admins=publics[4:])
    assert code == 0
    genesis_hash = field(out, "genesis hash")
    store = tmp_path / "blocks"
    BlockStore(store, Genesis.load(genesis_file)).close()
    code, out, err = run(capsys, "store", "verify", store, "--genesis", genesis_file)
    assert code == 0 and err == ""
    assert field(out, "height") == "0" and field(out, "tip hash") == genesis_hash == field(out, "genesis hash")
    assert field(out, "chain id") == "demo-chain" and field(out, "verified").startswith("every block and commit")
    for name in ("v1", "v2", "v3", "v4", "admin"):
        no_secret_in(genesis_file.read_text() + out, secret_in_keyfile(tmp_path / f"{name}.json"))


def test_verify_a_chain_built_on_a_genesis_document_the_command_line_wrote(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    chain = net.chain(5)
    store = tmp_path / "blocks"
    fill(store, net, chain)
    before = {name: (store / name).read_bytes() for name in os.listdir(store)}
    code, out, err = run(capsys, "store", "verify", store, "--genesis", genesis_file)
    assert code == 0 and err == ""
    assert field(out, "height") == "5" and field(out, "tip hash") == chain[-1][0].hash().hex()
    obj = ok_json(capsys, "store", "verify", store, "--genesis", genesis_file)
    assert obj == {
        "chain_id": CHAIN,
        "genesis_hash": net.genesis.hash().hex(),
        "height": 5,
        "height_mark": 5,
        "incomplete_tail_bytes": 0,
        "recovered_bytes": 0,
        "tip_hash": chain[-1][0].hash().hex(),
        "verified": True,
    }
    # A store at rest is left byte for byte as it was, and is not left locked.
    assert {name: (store / name).read_bytes() for name in os.listdir(store)} == before
    BlockStore(store, net.genesis).close()


def test_verify_never_creates_a_store(capsys, tmp_path):
    """A mistyped path must not become an empty store that 'verifies' at height 0."""
    _, genesis_file = cli_net(capsys, tmp_path)
    missing = tmp_path / "typo"
    fails(capsys, "store", "verify", missing, "--genesis", genesis_file, match="there is no block store directory")
    assert not missing.exists()
    empty = tmp_path / "empty"
    empty.mkdir()
    fails(capsys, "store", "verify", empty, "--genesis", genesis_file, match="is not a block store")
    fails(capsys, "store", "show", empty, "--genesis", genesis_file, match="is not a block store")
    assert os.listdir(empty) == []
    fails(capsys, "store", "verify", genesis_file, "--genesis", genesis_file, match="there is no block store directory")


def test_verify_fails_on_a_flipped_byte(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    store = tmp_path / "blocks"
    fill(store, net, net.chain(4))
    start, end = record_bounds(store)[1]
    data = bytearray((store / SEGMENT).read_bytes())
    data[(start + end) // 2] ^= 0x01
    (store / SEGMENT).write_bytes(bytes(data))
    out, err = fails(capsys, "store", "verify", store, "--genesis", genesis_file, match="does not verify")
    assert out == ""
    fails(capsys, "store", "show", store, "--genesis", genesis_file, match="does not verify")


def test_verify_fails_on_a_commit_without_a_quorum(capsys, tmp_path):
    """Checksums alone are not verification: the signatures have to carry two thirds of the power."""
    from .test_store import write_store

    net, genesis_file = cli_net(capsys, tmp_path)
    block = net.block()
    weak = net.commit_for(block, signers=net.keys[:2])  # 2 of 4: not more than two thirds
    store = tmp_path / "blocks"
    write_store(store, net, [(block, weak)])
    os.unlink(store / "HIGHWATER")
    fails(capsys, "store", "verify", store, "--genesis", genesis_file, match="does not verify")


def test_verify_fails_for_the_wrong_genesis_and_for_lost_blocks(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    store = tmp_path / "blocks"
    fill(store, net, net.chain(3))
    other = tmp_path / "other.json"
    assert init(capsys, other, chain_id=CHAIN)[0] == 0
    fails(capsys, "store", "verify", store, "--genesis", other, match="different genesis document")
    fails(capsys, "store", "verify", store, "--genesis", tmp_path / "none.json", match="is not a genesis document")
    # Committed blocks that vanish (here: the whole segment file) are a failure, not a shorter chain.
    os.unlink(store / SEGMENT)
    fails(capsys, "store", "verify", store, "--genesis", genesis_file, match="lost committed blocks")


def test_verify_reads_a_store_that_is_open_in_another_process_without_locking_it(capsys, tmp_path):
    """Round 4: the commands open the store read-only.  (Before, a store open elsewhere was refused.)"""
    net, genesis_file = cli_net(capsys, tmp_path)
    store = tmp_path / "blocks"
    with BlockStore(store, net.genesis) as node:
        assert run(capsys, "store", "verify", store, "--genesis", genesis_file)[0] == 0
        node.append(*net.chain(1)[0])  # and the node goes on writing
    assert ok_json(capsys, "store", "verify", store, "--genesis", genesis_file)["height"] == 1


def test_verify_reports_an_incomplete_tail_and_a_missing_mark_and_repairs_neither(capsys, tmp_path):
    """Round 4: reported, not repaired.  (Before, opening truncated the tail and wrote the mark.)"""
    net, genesis_file = cli_net(capsys, tmp_path)
    chain = net.chain(3)
    store = tmp_path / "blocks"
    fill(store, net, chain)
    with open(store / SEGMENT, "ab") as handle:
        handle.write((store / SEGMENT).read_bytes()[:20])  # the start of a record that was never finished
    whole = (store / SEGMENT).read_bytes()
    code, out, err = run(capsys, "store", "verify", store, "--genesis", genesis_file)
    assert code == 0 and field(out, "height") == "3"
    assert "warning: " in err and "ends in 20 bytes of an incomplete final record" in err and "left as they are" in err
    obj = ok_json(capsys, "store", "verify", store, "--genesis", genesis_file)  # still there the second time
    assert obj["incomplete_tail_bytes"] == 20 and obj["recovered_bytes"] == 0 and obj["height_mark"] == 3
    assert (store / SEGMENT).read_bytes() == whole
    os.unlink(store / "HIGHWATER")
    code, out, err = run(capsys, "store", "verify", store, "--genesis", genesis_file)
    assert code == 0 and "has no height mark" in err and "none was written" in err
    assert not (store / "HIGHWATER").exists()
    assert ok_json(capsys, "store", "show", store, "--genesis", genesis_file)["height_mark"] is None


# -- store show --------------------------------------------------------------


def test_show_prints_the_tip_and_one_block(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    chain = net.chain(4)
    store = tmp_path / "blocks"
    fill(store, net, chain)
    out = ok(capsys, "store", "show", store, "--genesis", genesis_file)
    assert field(out, "height") == "4" and field(out, "tip hash") == chain[-1][0].hash().hex()
    block, commit = chain[1]
    out = ok(capsys, "store", "show", store, "--genesis", genesis_file, "--height", "2")
    assert field(out, "block") == "2" and field(out, "block hash") == block.hash().hex()
    assert field(out, "previous hash") == chain[0][0].hash().hex()
    assert field(out, "proposer") == block.header.proposer.hex()
    assert field(out, "transactions") == "3" and field(out, "time (ms)") == str(block.header.time_ms)
    assert field(out, "commit") == f"round {commit.round}, {len(commit.signatures)} signatures, power {len(commit.signatures)} (quorum 3)"
    for tx in block.txs:
        assert f"  {tx.tx_id.hex()} {tx.type} " in out
    obj = ok_json(capsys, "store", "show", store, "--genesis", genesis_file, "--height", "2")
    assert obj["block"]["header"] == block.header.to_obj() and obj["block"]["block_hash"] == block.hash().hex()
    assert [tx["id"] for tx in obj["block"]["transactions"]] == [tx.tx_id.hex() for tx in block.txs]
    assert obj["block"]["commit"]["signers"] == [s.validator.hex() for s in commit.signatures]
    assert obj["height"] == 4


def test_show_rejects_heights_that_do_not_exist(capsys, tmp_path):
    net, genesis_file = cli_net(capsys, tmp_path)
    store = tmp_path / "blocks"
    fill(store, net, net.chain(2))
    fails(capsys, "store", "show", store, "--genesis", genesis_file, "--height", "3", match="there is no block 3")
    fails(capsys, "store", "show", store, "--genesis", genesis_file, "--height", "0", code=2, match="at least 1")
    fails(capsys, "store", "show", store, "--genesis", genesis_file, "--height", "-1", code=2)


def test_the_walk_through_the_read_path_catches_a_store_that_hands_out_the_wrong_thing(capsys, tmp_path):
    """Independent of how the store verified itself: only the genesis document and iter_blocks are trusted."""
    from medivote.cli import cmd_store

    net, _ = cli_net(capsys, tmp_path)
    chain = net.chain(3)

    class Fake:
        def __init__(self, pairs, height=None, tip=None):
            self.pairs = pairs
            self.height = len(pairs) if height is None else height
            self.tip_hash = (pairs[-1][0].hash() if pairs else net.genesis.hash()) if tip is None else tip

        def iter_blocks(self):
            return iter(self.pairs)

    cmd_store._walk(Fake(chain), net.genesis)
    cmd_store._walk(Fake([]), net.genesis)
    weak = net.commit_for(chain[1][0], signers=net.keys[:2])
    for fake, match in (
        (Fake([chain[1], chain[0], chain[2]]), "says it has height 2"),
        (Fake([chain[0], (chain[1][0], weak), chain[2]]), "does not finalise it"),
        (Fake([chain[0], (chain[1][0], chain[2][1]), chain[2]]), "does not finalise it"),
        (Fake(chain, height=4), "reports height 4 but hands out 3"),
        (Fake(chain[:2], height=3), "reports height 3 but hands out 2"),
        (Fake(chain, tip=chain[1][0].hash()), "tip is not the last block"),
    ):
        with pytest.raises(common.CliError, match=match):
            cmd_store._walk(fake, net.genesis)
    other = Net()
    foreign = other.chain(1)
    with pytest.raises(common.CliError, match="does not link to the block before it"):
        cmd_store._walk(Fake(foreign), net.genesis)
