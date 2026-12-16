"""The data directory and the node configuration."""
import json
import os
import stat

import pytest

from medivote.chain.consensus import TimeoutConfig
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.errors import CryptoError, StorageError, ValidationError
from medivote.node.config import Limits, NodeConfig, PeerConfig, Timeouts
from medivote.node.layout import DataDir, check_private, create_data_dir, open_data_dir

from .test_chain_app import toy_key
from .test_node_support import Chain

KEY = toy_key("layout-node")
PEER = PeerConfig("10.0.0.7", 26656, toy_key("layout-peer").public_key)


@pytest.fixture(scope="module")
def chain():
    return Chain(n=1)


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


# -- configuration ------------------------------------------------------------------------------


def test_defaults_listen_on_loopback_only_and_dial_nobody():
    config = NodeConfig()
    assert (config.p2p_host, config.rpc_host) == ("127.0.0.1", "127.0.0.1")
    assert config.peers == () and config.rpc_cors_origin is None and config.rpc_static_dir is None
    assert NodeConfig.from_obj({}) == config
    assert NodeConfig.decode(b"{}") == config
    assert config.timeouts.consensus() == TimeoutConfig()


def test_config_round_trips_through_json_and_a_file(tmp_path):
    config = NodeConfig(
        p2p_host="0.0.0.0",
        p2p_port=26656,
        rpc_port=8080,
        rpc_cors_origin="https://vote.example",
        rpc_static_dir="/srv/web",
        peers=(PEER,),
        timeouts=Timeouts(propose_ms=500, gossip_interval_ms=50),
        limits=Limits(max_frame_bytes=4096, peer_queue=10),
    )
    assert NodeConfig.from_obj(config.to_obj()) == config
    assert NodeConfig.decode(config.encode()) == config
    assert json.loads(config.encode())["peers"] == [{"host": "10.0.0.7", "key": PEER.key.hex(), "port": 26656}]
    config.save(tmp_path / "config.json")
    assert NodeConfig.load(tmp_path / "config.json") == config
    with pytest.raises(StorageError):
        NodeConfig.load(tmp_path / "missing.json")


def test_config_decoding_is_strict():
    good = NodeConfig(peers=(PEER,)).to_obj()
    assert NodeConfig.from_obj(good).peers == (PEER,)

    def changed(section, key, value):
        out = json.loads(json.dumps(good))
        if section is None:
            out[key] = value
        else:
            out[section][key] = value
        return out

    peer = good["peers"][0]
    bad = [
        [],
        "x",
        None,
        changed(None, "unknown", 1),
        changed("p2p", "unknown", 1),
        changed("rpc", "unknown", 1),
        changed("timeouts", "unknown_ms", 1),
        changed("limits", "unknown", 1),
        changed(None, "p2p", []),
        changed(None, "peers", {}),
        changed(None, "peers", [peer, peer]),  # two peers with one key
        changed(None, "peers", [{**peer, "extra": 1}]),
        changed(None, "peers", [{"host": peer["host"], "port": peer["port"]}]),
        changed(None, "peers", [{**peer, "key": peer["key"].upper()}]),
        changed(None, "peers", [{**peer, "key": peer["key"][:-2]}]),
        changed(None, "peers", [{**peer, "key": "01" + "00" * 31}]),  # a small-order key
        changed(None, "peers", [{**peer, "port": 0}]),
        changed(None, "peers", [{**peer, "port": 65536}]),
        changed(None, "peers", [{**peer, "port": "26656"}]),
        changed(None, "peers", [{**peer, "host": ""}]),
        changed(None, "peers", [{**peer, "host": "a b"}]),
        changed(None, "peers", [{**peer, "host": 5}]),
        changed(None, "peers", [peer] * 300),
        changed("p2p", "port", True),
        changed("p2p", "port", -1),
        changed("p2p", "port", 70000),
        changed("p2p", "host", "http://x/"),
        changed("rpc", "host", None),
        changed("rpc", "port", "8080"),
        changed("rpc", "cors_origin", "vote.example"),
        changed("rpc", "cors_origin", "https://a.example https://b.example"),
        changed("rpc", "cors_origin", 1),
        changed("rpc", "static_dir", ""),
        changed("rpc", "static_dir", 5),
        changed("timeouts", "propose_ms", 0),
        changed("timeouts", "propose_ms", True),
        changed("timeouts", "propose_ms", "400"),
        changed("timeouts", "handshake_ms", 10**9),
        changed("timeouts", "reconnect_max_ms", 1),  # below the minimum
        changed("limits", "peer_queue", 0),
        changed("limits", "max_frame_bytes", 100),
        changed("limits", "max_frame_bytes", -1),
        changed("limits", "max_peers", False),
        changed("limits", "rpc_max_body_bytes", 0),
        changed("limits", "seen_messages", 1),
    ]
    for obj in bad:
        with pytest.raises(ValidationError):
            NodeConfig.from_obj(obj)
    for raw in (
        b"",
        b"{",
        b"[1]",
        b'{"p2p": {"port": 1.0}}',
        b'{"p2p": {"port": 1e3}}',
        b'{"p2p": {"port": NaN}}',
        b'{"p2p": {"port": 1}, "p2p": {"port": 2}}',
        b'{"p2p": {"port": 1, "port": 2}}',
        b"\xff",
        b" " * (300 * 1024),
    ):
        with pytest.raises(ValidationError):
            NodeConfig.decode(raw)
    assert NodeConfig.decode(b'{"rpc": {"cors_origin": "*"}, "limits": {"max_peers": 3}}').limits.max_peers == 3


def test_config_objects_refuse_bad_values_directly():
    for build in (
        lambda: PeerConfig("h", 1, b"short"),
        lambda: PeerConfig("h", 1, "ab" * 32),
        lambda: NodeConfig(peers="abc"),
        lambda: NodeConfig(peers=(object(),)),
        lambda: NodeConfig(timeouts=None),
        lambda: NodeConfig(limits={}),
        lambda: Timeouts(delta_ms=1.5),
        lambda: Limits(snapshots_kept=0),
    ):
        with pytest.raises(ValidationError):
            build()


# -- the data directory ----------------------------------------------------------------------------


def test_create_makes_private_directories_and_a_private_key_file(tmp_path, chain):
    old = os.umask(0o022)  # a permissive umask must not leak into the modes
    try:
        layout = create_data_dir(
            tmp_path / "data", genesis=chain.genesis, config=NodeConfig(peers=(PEER,)), key=KEY,
            password="pw", scrypt_n=MIN_SCRYPT_N,
        )
    finally:
        os.umask(old)
    assert sorted(os.listdir(layout.root)) == ["blocks", "config.json", "genesis.json", "guard", "keys", "snapshots"]
    for directory in layout.directories():
        assert mode(directory) == 0o700, directory
    assert os.listdir(layout.keys_dir) == ["validator.json"] and mode(layout.key_path) == 0o600
    assert layout.load_genesis().hash() == chain.genesis.hash()
    assert layout.load_config().peers == (PEER,)
    assert layout.load_key("pw").public_key == KEY.public_key
    with open(layout.key_path) as handle:
        assert KEY.seed.hex() not in handle.read()
    with pytest.raises(CryptoError):
        layout.load_key("another password")
    with pytest.raises(StorageError):
        layout.save_key(KEY, "pw", scrypt_n=MIN_SCRYPT_N)  # never replaces a key

    opened = open_data_dir(tmp_path / "data")
    assert opened == layout and opened.has_key()
    assert isinstance(opened, DataDir)


def test_create_refuses_a_directory_that_is_in_use_and_inconsistent_arguments(tmp_path, chain):
    (tmp_path / "used").mkdir()
    (tmp_path / "used" / "something").write_text("x")
    (tmp_path / "file").write_text("x")
    for target in ("used", "file"):
        with pytest.raises(StorageError):
            create_data_dir(tmp_path / target, genesis=chain.genesis)
    with pytest.raises(StorageError):
        create_data_dir(tmp_path / "a", genesis=chain.genesis, key=KEY)  # a key without a password
    with pytest.raises(StorageError):
        create_data_dir(tmp_path / "b", genesis=chain.genesis, password="pw")
    with pytest.raises(StorageError):
        create_data_dir(tmp_path / "c", genesis="not a genesis")
    (tmp_path / "empty").mkdir(mode=0o755)
    layout = create_data_dir(tmp_path / "empty", genesis=chain.genesis)  # an empty directory is taken over
    assert mode(layout.root) == 0o700 and not layout.has_key()
    with pytest.raises(StorageError):
        layout.load_key("pw")


def test_open_refuses_anything_that_others_can_reach_or_that_is_not_what_it_should_be(tmp_path, chain):
    def fresh(name):
        return create_data_dir(tmp_path / name, genesis=chain.genesis, key=KEY, password="pw", scrypt_n=MIN_SCRYPT_N)

    layout = fresh("a")
    for directory in layout.directories():
        for loose in (0o750, 0o705, 0o770, 0o701):
            os.chmod(directory, loose)
            with pytest.raises(StorageError, match="accessible to other users"):
                open_data_dir(layout.root)
            os.chmod(directory, 0o700)
    for loose in (0o640, 0o604, 0o660):
        os.chmod(layout.key_path, loose)
        with pytest.raises(StorageError, match="accessible to other users"):
            open_data_dir(layout.root)
        with pytest.raises(StorageError, match="accessible to other users"):
            layout.load_key("pw")
        os.chmod(layout.key_path, 0o600)
    open_data_dir(layout.root)

    layout = fresh("b")
    os.rename(layout.key_path, layout.key_path + ".real")
    os.symlink(layout.key_path + ".real", layout.key_path)
    with pytest.raises(StorageError, match="not a regular file"):
        open_data_dir(layout.root)

    layout = fresh("c")
    os.rmdir(layout.guard_dir)
    with pytest.raises(StorageError):
        open_data_dir(layout.root)
    os.symlink(layout.snapshots_dir, layout.guard_dir)
    with pytest.raises(StorageError, match="not a directory"):
        open_data_dir(layout.root)

    for name, missing in (("d", "genesis.json"), ("e", "config.json")):
        layout = fresh(name)
        os.unlink(os.path.join(layout.root, missing))
        with pytest.raises(StorageError, match="missing"):
            open_data_dir(layout.root)
    with pytest.raises(StorageError):
        open_data_dir(tmp_path / "nowhere")
    with pytest.raises(StorageError):
        check_private(str(tmp_path / "nowhere"), directory=True)


def test_a_key_file_of_another_kind_or_with_a_wrong_label_is_refused(tmp_path, chain):
    from medivote.crypto import keystore

    layout = create_data_dir(tmp_path / "a", genesis=chain.genesis)
    other = keystore.encrypt_key(KEY.seed, "pw", kind="medivote/voter", public=KEY.public_key.hex(), scrypt_n=MIN_SCRYPT_N)
    keystore.save_keyfile(layout.key_path, other)
    with pytest.raises(CryptoError, match="does not hold a node key"):
        layout.load_key("pw")
    layout = create_data_dir(tmp_path / "b", genesis=chain.genesis)
    wrong = keystore.encrypt_key(KEY.seed, "pw", kind="medivote/node/ed25519", public="ab" * 32, scrypt_n=MIN_SCRYPT_N)
    keystore.save_keyfile(layout.key_path, wrong)
    with pytest.raises(CryptoError, match="does not match"):
        layout.load_key("pw")
