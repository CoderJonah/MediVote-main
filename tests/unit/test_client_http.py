"""The HTTP client: honest answers from a real node, and everything a hostile node can send instead.

The first part of this file is shared material (``Net``: validator nodes
with the election handlers on loopback, run on a background thread so that
the synchronous client can talk to them; ``Scripted``: a server that answers
exactly what a test tells it to).  The other tests of the client, the actors
and the election commands import it from here.
"""
import asyncio
import hashlib
import json
import socket
import threading
import time

import pytest

from medivote import election
from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.validators import Validator, ValidatorSet
from medivote.client import http as client_http
from medivote.client.http import (
    ClientError,
    NodeClient,
    NodeError,
    NotFound,
    ProofError,
    ProtocolError,
    TransportError,
    TxNotIncluded,
    TxRefused,
    VerifiedState,
    election_id_hex,
    parse_node_url,
)
from medivote.codec import canonical_bytes
from medivote.crypto.group import N, base_mul
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.crypto.sigs import SigningKey
from medivote.election import queries, txs
from medivote.errors import MediVoteError, ValidationError
from medivote.node.config import Limits, NodeConfig, PeerConfig, Timeouts
from medivote.node.layout import create_data_dir
from medivote.node.routes import install_routes
from medivote.node.service import Node
from medivote.protocol.election import ElectionConfig, TrusteeInfo

from .test_election_support import World

LOOPBACK = "127.0.0.1"
PASSWORD = "correct horse"
FAST = Timeouts(
    propose_ms=600,
    prevote_ms=300,
    precommit_ms=300,
    delta_ms=150,
    handshake_ms=3000,
    gossip_interval_ms=100,
    status_interval_ms=200,
    block_request_ms=1000,
    reconnect_min_ms=50,
    reconnect_max_ms=400,
    rpc_request_ms=5000,
)


def key(label):
    """The same signing key for the same label in every run."""
    return SigningKey(hashlib.sha256(b"medivote-actors-test:" + label.encode()).digest())


def scalar(label):
    """The same non-zero scalar for the same label in every run."""
    return int.from_bytes(hashlib.sha256(b"medivote-actors-scalar:" + label.encode()).digest(), "big") % (N - 1) + 1


class Clock:
    """The machine's clock plus an offset every node of a ``Net`` shares.

    Elections open and close by block time.  A test moves all nodes' clocks
    forward together instead of sleeping until the opening time.
    """

    def __init__(self):
        self.offset = 0

    def __call__(self):
        return time.time_ns() // 1_000_000 + self.offset

    def advance_to(self, time_ms):
        self.offset += max(0, time_ms - self())


class Net:
    """``n`` validator nodes of one chain, election handlers and routes installed, on loopback.

    The nodes run on an event loop in a background thread; every method here
    is called from the test's own thread.  Node ``i`` dials the nodes that
    were running when its data directory was made.
    """

    def __init__(self, root, n=4, label="net", interval_ms=60, max_block_cost=None):
        self.root = root
        self.clock = Clock()
        self.chain_id = "actors-" + label
        self.keys = sorted((key(f"{label}-validator-{i}") for i in range(n)), key=lambda k: k.public_key)
        self.admin = key(label + "-admin")
        self.validators = ValidatorSet([Validator(k.public_key, 1, f"v{i}") for i, k in enumerate(self.keys)])
        self.genesis = Genesis(
            self.chain_id,
            self.clock() - 1000,
            self.validators,
            (self.admin.public_key,),
            ChainParams(block_interval_ms=interval_ms, max_block_cost=max_block_cost),
        )
        self.genesis_path = str(root / "genesis.json")
        self.genesis.save(self.genesis_path)
        self.nodes = {}
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def _run(self, coroutine, timeout=60):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout)

    def directory(self, i):
        return self.root / f"node-{i}"

    def start(self, i):
        async def go():
            if not self.directory(i).exists():
                peers = tuple(PeerConfig(LOOPBACK, node.p2p_port, node.public_key) for node in self.nodes.values())
                create_data_dir(
                    self.directory(i),
                    genesis=self.genesis,
                    config=NodeConfig(peers=peers, timeouts=FAST, limits=Limits()),
                    key=self.keys[i],
                    password=PASSWORD,
                    scrypt_n=MIN_SCRYPT_N,
                )
            node = Node(self.directory(i), password=PASSWORD, install_handlers=election.install, clock_ms=self.clock)
            install_routes(node)
            await node.start()
            self.nodes[i] = node

        self._run(go())
        return self

    def start_all(self):
        for i in range(len(self.keys)):
            self.start(i)
        return self

    def stop(self, i):
        node = self.nodes.pop(i)
        self._run(node.stop())

    def close(self):
        for i in list(self.nodes):
            self.stop(i)
        self._run(asyncio.sleep(0.05))
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)
        self.loop.close()

    def port(self, i):
        node = self.nodes[i]
        return self._run(_value(lambda: node.rpc_port))

    def url(self, i):
        return f"http://{LOOPBACK}:{self.port(i)}"

    def client(self, i=0, **kwargs):
        kwargs.setdefault("genesis", self.genesis)
        return NodeClient(LOOPBACK, self.port(i), **kwargs)

    def failures(self):
        return {i: node.failure for i, node in self.nodes.items() if node.failure is not None}

    def wait_height(self, height, nodes=None, timeout=30.0):
        chosen = list(self.nodes) if nodes is None else nodes
        deadline = time.monotonic() + timeout
        while not all(self.client(i).status().height >= height for i in chosen):
            assert time.monotonic() < deadline, f"timed out waiting for height {height}"
            time.sleep(0.02)


async def _value(function):
    return function()


def small_config(net, *, label="e", mode="encrypted_ranking", rule=None, trustees=1, threshold=1, opens_in=3_600_000):
    """A small election definition for ``net``'s chain, with keys anyone can recompute from the label."""
    now = net.clock()
    if rule is None:
        rule = "condorcet_irv" if mode == "encrypted_ranking" else "schulze"
    return ElectionConfig(
        chain_id=net.chain_id,
        title="Election " + label,
        candidates=("Ada", "Bo", "Cy", "Di"),
        ballot_mode=mode,
        tally_rule=rule,
        allow_truncation=mode == "encrypted_ranking",
        opens_at_ms=now + opens_in,
        closes_at_ms=now + 2 * opens_in,
        registrar=key(label + "-registrar").public_key,
        trustees=tuple(
            TrusteeInfo(f"Trustee {i}", key(f"{label}-trustee-{i}").public_key, base_mul(scalar(f"{label}-transport-{i}")))
            for i in range(1, trustees + 1)
        ),
        threshold=threshold,
        ring_size=4,
        nonce=hashlib.sha256(label.encode()).digest()[:16],
    )


class Scripted:
    """A server on loopback that answers each request with what ``answer(method, target, body)`` returns.

    ``answer`` returns raw bytes (sent as they are), or ``(status, obj)``
    (sent as canonical JSON with the headers the node sends), or ``None``
    (accept the request and never answer).
    """

    def __init__(self, answer):
        self.answer = answer
        self.requests = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind((LOOPBACK, 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.open = []
        self.closing = False
        self.sock.settimeout(0.1)  # so that the thread sees ``closing`` and ends: no thread outlives its test
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.closing:
            try:
                connection, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                connection.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head, _, body = data.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, target, _ = lines[0].split(" ")
                length = 0
                for line in lines[1:]:
                    name, _, value = line.partition(":")
                    if name.lower() == "content-length":
                        length = int(value)
                while len(body) < length:
                    body += connection.recv(65536)
                self.requests.append((method, target, body))
                answer = self.answer(method, target, body)
                if answer is None:
                    self.open.append(connection)
                    continue
                if isinstance(answer, tuple):
                    answer = http_bytes(*answer)
                connection.sendall(answer)
            except (OSError, ValueError):
                pass
            finally:
                if connection not in self.open:
                    connection.close()

    def client(self, **kwargs):
        kwargs.setdefault("timeout_s", 5.0)
        return NodeClient(LOOPBACK, self.port, **kwargs)

    def close(self):
        self.closing = True
        self.thread.join(10)
        assert not self.thread.is_alive(), "a scripted server's thread did not end"
        self.sock.close()
        for connection in self.open:
            connection.close()


def http_bytes(status, obj, *, headers=None, body=None):
    payload = canonical_bytes(obj) if body is None else body
    lines = [f"HTTP/1.1 {status} X", "Content-Type: application/json", f"Content-Length: {len(payload)}", "Connection: close"]
    if headers is not None:
        lines = [f"HTTP/1.1 {status} X", *headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + payload


@pytest.fixture
def scripted():
    servers = []

    def make(answer):
        server = Scripted(answer if callable(answer) else (lambda method, target, body: answer))
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


def raw(port, target):
    """The decoded JSON a node really answers, fetched without the client under test."""
    import http.client

    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=10)
    try:
        connection.request("GET", target)
        return json.loads(connection.getresponse().read())
    finally:
        connection.close()


@pytest.fixture(scope="module")
def one(tmp_path_factory):
    """One validator, a few blocks, one election created through the client."""
    net = Net(tmp_path_factory.mktemp("one"), n=1, label="one").start(0)
    try:
        config = small_config(net)
        client = net.client()
        net.created = client.submit_and_wait(txs.election_create(config, net.admin))
        net.config = config
        yield net
    finally:
        net.close()


# -- the honest path ----------------------------------------------------------------------


def test_status_is_compared_with_the_genesis_document(one):
    status = one.client().status()
    assert status.chain_id == one.chain_id and status.height >= 1
    assert status.genesis_hash == one.genesis.hash() and status.validators_hash == one.genesis.validators_hash
    other = Genesis("another-chain", one.genesis.genesis_time_ms, one.validators, (one.admin.public_key,))
    with pytest.raises(ProtocolError, match="another chain"):
        one.client(genesis=other).status()
    assert one.client(genesis=None).status().chain_id == one.chain_id  # nothing to compare with


def test_a_block_is_verified_against_the_validators_and_cached(one):
    client = one.client()
    block = client.verified_block(1)
    assert block.header.height == 1 and block.header.chain_id == one.chain_id
    assert client.verified_block(1) is block
    plain, commit = client.block(1)
    assert plain.hash() == block.hash() and commit.block_hash == block.hash()
    with pytest.raises(NotFound):
        client.verified_block(client.status().height + 1000)
    with pytest.raises(ProofError, match="without the genesis"):
        one.client(genesis=None).verified_block(1)
    for bad in (0, -1, True, "1", 10**16):
        with pytest.raises(ValidationError):
            client.block(bad)


def test_a_transaction_is_submitted_found_and_verified_and_repeating_is_safe(one):
    client = one.client()
    created = one.created
    assert created.verified and created.height >= 1
    tx = txs.election_create(one.config, one.admin)
    again = client.submit_and_wait(tx)  # "already in a block" is looked up, not an error
    assert (again.height, again.index, again.tx_id) == (created.height, created.index, tx.tx_id)
    assert client.find_tx(tx.tx_id).tx == tx
    assert client.find_tx(bytes(32)) is None
    assert client.wait_for_tx(tx.tx_id).height == created.height
    unverified = one.client(genesis=None).find_tx(tx.tx_id)
    assert unverified.height == created.height and not unverified.verified


def test_a_refused_transaction_carries_the_chains_reason(one):
    client = one.client()
    stranger = txs.election_create(small_config(one, label="stranger"), key("nobody"))
    with pytest.raises(TxRefused, match="only an administrator may create an election") as caught:
        client.submit(stranger)
    assert caught.value.status == 400 and caught.value.code == "invalid_tx"
    with pytest.raises(TxRefused):
        client.submit_and_wait(stranger)
    with pytest.raises(ValidationError):
        client.submit("not a transaction")


def test_waiting_ends_at_the_deadline_in_blocks_and_in_seconds(one):
    client = one.client()
    with pytest.raises(TxNotIncluded, match="within 1 blocks"):
        client.wait_for_tx(b"\x01" * 32, max_blocks=1, timeout_s=30)
    started = time.monotonic()
    with pytest.raises(TxNotIncluded, match="in time"):
        client.wait_for_tx(b"\x02" * 32, max_blocks=10**6, timeout_s=0.2)
    assert time.monotonic() - started < 5
    for bad in ({"max_blocks": 0}, {"timeout_s": 0}, {"max_blocks": True}):
        with pytest.raises(ValidationError):
            client.wait_for_tx(b"\x01" * 32, **bad)


def test_a_present_state_key_is_verified_and_an_absent_one_is_the_nodes_word(one):
    client = one.client()
    eid = one.config.election_id
    answer = client.verified_state(f"election/{eid.hex()}/config")
    assert answer.present and answer.verified and answer.value == one.config.to_obj()
    assert client.verified_block(answer.height).header.state_root == answer.state_root
    absent = client.verified_state(f"election/{eid.hex()}/key")
    assert not absent.present and not absent.verified and absent.value is None
    plain = one.client(genesis=None).state(f"election/{eid.hex()}/config")
    assert plain.present and not plain.verified and plain.value == one.config.to_obj()
    with pytest.raises(ProofError):
        one.client(genesis=None).verified_state("a")
    for bad in ("", "x" * 257, "café", 5, None):
        with pytest.raises(ValidationError):
            client.state(bad)
    odd = client.state("a key/with spaces?&#=%")  # quoted on the way out, absent on the chain
    assert not odd.present


def test_the_typed_getters_work_over_a_verified_view(one):
    view = one.client().verified_view()
    eid = one.config.election_id
    assert isinstance(view, VerifiedState)
    assert queries.get_config(view, eid) == one.config
    assert queries.get_meta(view, eid)["status"] == "setup"
    assert queries.get_election_key(view, eid) is None
    assert queries.get_dkg_transcript(view, eid).commitments == ()
    assert view.last_height >= one.created.height
    assert view.has(f"election/{eid.hex()}/meta") and not view.has("nothing/here")
    with pytest.raises(ValidationError, match="cannot be listed"):
        view.iter_prefix("election/")
    with pytest.raises(ProofError):
        VerifiedState(one.client(genesis=None))
    with pytest.raises(ValidationError):
        VerifiedState("client")


def test_every_election_view_answers_with_its_documented_shape(one):
    client = one.client()
    eid = one.config.election_id
    rows = client.elections()
    assert rows.height >= one.created.height and [row["election_id"] for row in rows.data] == [eid.hex()]
    overview = client.election(eid)
    assert overview.data["config"] == one.config.to_obj() and overview.data["status"] == "setup"
    assert client.election(eid.hex()).data["election_id"] == eid.hex()
    assert client.ceremony(eid).data["threshold"] == 1
    assert client.roll(eid).data["keys"] == [] and client.roll(eid, keys=False).data["count"] == 0
    assert client.ballots(eid).data["ballots"] == [] and client.ballots(eid, 0, 5).data["count"] == 0
    assert client.decryption(eid, 0, 1).data["batches"] == []
    assert client.positions(eid).data["items"] == []
    assert client.result(eid).data["result"] is None
    with pytest.raises(NotFound, match="no such ring"):
        client.ring(eid, 0)
    for call in (client.election, client.ceremony, client.roll, client.ballots, client.decryption, client.positions, client.result):
        with pytest.raises(NotFound, match="no such election"):
            call(b"\x07" * 32)
        for bad in ("abc", b"short", "A" * 64, None):
            with pytest.raises(ValidationError):
                call(bad)
    for bad in ((-1, 5), (0, 0), (0, 513), (10**8, 1), (True, 1)):
        with pytest.raises(ValidationError):
            client.ballots(eid, *bad)
    with pytest.raises(ValidationError):
        client.ring(eid, -1)


def test_the_key_sets_the_client_insists_on_are_the_ones_the_views_have():
    world = World(n_trustees=2, threshold=2, n_voters=3).setup().open().vote([(0, 1), (1,), (2, 0)]).close().decrypt()
    state, eid, now = world.state, world.eid, world.now
    assert set(queries.elections_json(state, now)[0]) == client_http.ELECTION_ROW_KEYS
    assert set(queries.election_json(state, eid, now)) == client_http.ELECTION_KEYS
    assert set(queries.ceremony_json(state, eid)) == client_http.CEREMONY_KEYS
    assert set(queries.roll_json(state, eid)) == client_http.ROLL_KEYS
    assert set(queries.ring_json(state, eid, 0)) == client_http.RING_KEYS
    assert set(queries.ballots_json(state, eid)) == client_http.BALLOTS_KEYS
    assert set(queries.decryption_json(state, eid)) == client_http.DECRYPTION_KEYS
    assert set(queries.decryption_positions_json(state, eid)) == client_http.POSITIONS_KEYS
    assert set(queries.result_json(state, eid)) == client_http.RESULT_KEYS


# -- addresses ------------------------------------------------------------------------------


def test_a_node_address_is_http_host_and_port_and_nothing_else():
    assert parse_node_url("http://127.0.0.1:8080") == ("127.0.0.1", 8080)
    assert parse_node_url("http://localhost:1/") == ("localhost", 1)
    assert parse_node_url("http://[::1]:26657") == ("::1", 26657)
    assert NodeClient.from_url("http://node.example:80").host == "node.example"
    for bad in (
        "https://127.0.0.1:8080",
        "ftp://127.0.0.1:21",
        "127.0.0.1:8080",
        "http://127.0.0.1",
        "http://user:secret@127.0.0.1:80",
        "http://user@127.0.0.1:80",
        "http://127.0.0.1:80/v1/status",
        "http://127.0.0.1:80?x=1",
        "http://127.0.0.1:80/#f",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:port",
        "http://:80",
        "http://127.0.0.1:80\r\nHost: evil",
        "",
        None,
        b"http://127.0.0.1:80",
    ):
        with pytest.raises(ValidationError):
            parse_node_url(bad)


def test_the_constructor_refuses_what_is_not_a_host_a_port_or_a_limit():
    for host in ("", "a b", "ex ample.org", "host\r\nX: y", "h/../x", "café.example", 7, "-x", "[::1"):
        with pytest.raises(ValidationError):
            NodeClient(host, 80)
    for port in (0, 65536, -1, True, "80"):
        with pytest.raises(ValidationError):
            NodeClient(LOOPBACK, port)
    for kwargs in ({"timeout_s": 0}, {"timeout_s": True}, {"timeout_s": 10**6}, {"max_response_bytes": 10}, {"genesis": "g"}):
        with pytest.raises(ValidationError):
            NodeClient(LOOPBACK, 80, **kwargs)
    assert election_id_hex(b"\x01" * 32) == "01" * 32 and election_id_hex("ab" * 32) == "ab" * 32


# -- what a hostile or broken node can send ---------------------------------------------------

STATUS = {"chain_id": "c", "genesis_hash": "00" * 32, "height": 3, "time_ms": 5, "tip_hash": "11" * 32, "validators_hash": "22" * 32}


def test_a_well_formed_status_from_a_scripted_node_is_accepted(scripted):
    assert scripted((200, STATUS)).client().status().height == 3


def test_a_redirect_is_never_followed(scripted):
    target = scripted((200, STATUS))
    for status in (301, 302, 303, 307, 308):
        redirect = http_bytes(status, {}, headers=[f"Location: http://{LOOPBACK}:{target.port}/v1/status", "Content-Length: 2", "Content-Type: application/json"])
        with pytest.raises(ProtocolError, match="redirect"):
            scripted(redirect).client().status()
    assert target.requests == []


@pytest.mark.parametrize(
    "answer, match",
    [
        (http_bytes(200, STATUS, headers=["Content-Type: application/json"]), "Content-Length"),
        (http_bytes(200, STATUS, headers=["Content-Type: application/json", "Content-Length: abc"]), "Content-Length"),
        (http_bytes(200, STATUS, headers=["Content-Type: application/json", "Content-Length: 99999999999"]), "larger than"),
        (http_bytes(200, STATUS, headers=["Content-Type: application/json", "Content-Length: 5000"]), "shorter than"),
        (http_bytes(200, STATUS, headers=["Content-Type: text/html", f"Content-Length: {len(canonical_bytes(STATUS))}"]), "not application/json"),
        (http_bytes(200, STATUS, headers=[f"Content-Length: {len(canonical_bytes(STATUS))}"]), "not application/json"),
        (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "transfer encoding"),
        (http_bytes(200, None, body=b'{"height": 3}'), "not canonical JSON"),
        (http_bytes(200, None, body=b'{"height":3.5}'), "not canonical JSON"),
        (http_bytes(200, None, body=b'{"a":1,"a":2}'), "not canonical JSON"),
        (http_bytes(200, None, body=b"<html>hello</html>"), "not canonical JSON"),
        (http_bytes(200, None, body=b"\xff\xfe"), "not canonical JSON"),
        (http_bytes(200, None, body=b"[" * 5000 + b"]" * 5000), "not canonical JSON"),
        ((200, {**STATUS, "extra": 1}), "documented keys"),
        ((200, {k: v for k, v in STATUS.items() if k != "height"}), "documented keys"),
        ((200, [STATUS]), "documented keys"),
        ((200, {**STATUS, "height": True}), "malformed"),
        ((200, {**STATUS, "height": -1}), "malformed"),
        ((200, {**STATUS, "height": "3"}), "malformed"),
        ((200, {**STATUS, "chain_id": 5}), "malformed"),
        ((200, {**STATUS, "tip_hash": "AA" * 32}), "hex"),
        ((200, {**STATUS, "tip_hash": "11" * 31}), "hex"),
        ((200, {**STATUS, "genesis_hash": None}), "hex"),
        ((500, {"oops": 1}), "documented keys"),
        ((500, {"error": {"code": "x"}}), "documented keys"),
        ((500, {"error": {"code": 5, "message": "m"}}), "malformed"),
        ((500, {"error": {"code": "bad\ncode", "message": "m"}}), "malformed"),
        ((500, {"error": {"code": "x", "message": ["m"]}}), "malformed"),
        ((204, {"error": {"code": "x", "message": "m"}}), "does not use"),
        ((201, STATUS), "does not use"),
    ],
)
def test_an_answer_the_api_does_not_allow_is_refused(scripted, answer, match):
    with pytest.raises((ProtocolError, TransportError), match=match):
        scripted(answer).client().status()


def test_an_answer_over_the_size_limit_is_refused_before_it_is_read(scripted):
    big = {**STATUS, "chain_id": "c" * 5000}
    with pytest.raises(ProtocolError, match="larger than 2048 bytes"):
        scripted((200, big)).client(max_response_bytes=2048).status()
    assert scripted((200, big)).client(max_response_bytes=8192).status().chain_id == "c" * 5000


def test_the_nodes_own_error_is_reported_with_its_code_and_a_cleaned_message(scripted):
    with pytest.raises(NodeError, match="bad_key") as caught:
        scripted((400, {"error": {"code": "bad_key", "message": "line one\nline two \x1b[31m" + "x" * 2000}})).client().status()
    assert caught.value.status == 400 and "\n" not in caught.value.message and "\x1b" not in caught.value.message
    assert len(caught.value.message) <= 512
    assert isinstance(caught.value, ClientError) and isinstance(caught.value, MediVoteError)


def test_a_node_that_never_answers_or_is_not_there_is_a_transport_error(scripted):
    started = time.monotonic()
    with pytest.raises(TransportError, match="in time"):
        scripted(lambda method, target, body: None).client(timeout_s=0.3).status()
    assert time.monotonic() - started < 5
    closed = socket.socket()
    closed.bind((LOOPBACK, 0))
    port = closed.getsockname()[1]
    closed.close()
    with pytest.raises(TransportError, match="could not talk"):
        NodeClient(LOOPBACK, port, timeout_s=2).status()


def test_a_body_that_stalls_half_way_ends_at_the_time_limit(scripted):
    payload = canonical_bytes(STATUS)
    head = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
    server = scripted(lambda method, target, body: None)  # the connection stays open, nothing is sent

    def feed():  # ... except, by hand, the head and the first ten bytes of the body
        deadline = time.monotonic() + 3
        while not server.open and time.monotonic() < deadline:
            time.sleep(0.01)
        if server.open:
            server.open[0].sendall(head + payload[:10])

    thread = threading.Thread(target=feed, daemon=True)
    thread.start()
    started = time.monotonic()
    with pytest.raises(TransportError, match="in time"):
        server.client(timeout_s=0.4).status()
    assert time.monotonic() - started < 5
    thread.join(5)


def test_a_busy_node_is_asked_again_a_bounded_number_of_times(scripted):
    calls = []
    waits = []

    def answer(method, target, body):
        calls.append(target)
        if len(calls) < 3:
            return http_bytes(503, {"error": {"code": "busy", "message": "try again shortly"}}, headers=["Content-Type: application/json", "Content-Length: 55", "Retry-After: 7"])
        return (200, STATUS)

    busy = canonical_bytes({"error": {"code": "busy", "message": "try again shortly"}})
    assert len(busy) == 55
    assert scripted(answer).client(sleep=waits.append).status().height == 3
    assert len(calls) == 3 and waits == [client_http.MAX_RETRY_WAIT_S] * 2  # Retry-After, capped

    forever = scripted((503, {"error": {"code": "mempool_full", "message": "no room"}}))
    waits.clear()
    with pytest.raises(NodeError, match="mempool_full") as caught:
        forever.client(sleep=waits.append).status()
    assert caught.value.status == 503
    assert len(forever.requests) == client_http.MAX_BUSY_RETRIES + 1 and len(waits) == client_http.MAX_BUSY_RETRIES


def test_an_acknowledgement_for_another_transaction_is_refused(one, scripted):
    tx = txs.election_create(small_config(one, label="ack"), one.admin)
    wrong = {"content_id": tx.content_id.hex(), "tx_id": "ab" * 32}
    with pytest.raises(ProtocolError, match="another transaction"):
        scripted((200, wrong)).client().submit(tx)
    wrong = {"content_id": "cd" * 32, "tx_id": tx.tx_id.hex()}
    with pytest.raises(ProtocolError, match="another transaction"):
        scripted((200, wrong)).client().submit(tx)
    right = {"content_id": tx.content_id.hex(), "tx_id": tx.tx_id.hex()}
    server = scripted((200, right))
    assert server.client().submit(tx) == tx.tx_id
    method, target, body = server.requests[0]
    assert (method, target) == ("POST", "/v1/txs") and json.loads(body) == {"tx": tx.encode().hex()}


def replay(one, scripted, changes, genesis=True):
    """A scripted node that answers like ``one``'s node does now, except for ``changes`` (target -> answer)."""
    port = one.port(0)

    def answer(method, target, body):
        if target in changes:
            return (200, changes[target])
        real = raw(port, target)
        return (404 if "error" in real else 200, real)

    return scripted(answer).client(genesis=one.genesis if genesis else None)


def test_a_block_whose_commit_or_body_is_not_the_validators_is_refused(one, scripted):
    port = one.port(0)
    height = one.created.height
    real = raw(port, f"/v1/blocks/{height}")
    assert replay(one, scripted, {}).verified_block(height).header.height == height

    commit = json.loads(bytes.fromhex(real["commit"]))
    no_signatures = dict(commit, signatures=[])
    forged = dict(commit, signatures=[{"signature": "00" * 64, "validator": commit["signatures"][0]["validator"]}])
    other = raw(port, f"/v1/blocks/{height + 1}")
    for bad_commit in (canonical_bytes(no_signatures).hex(), canonical_bytes(forged).hex(), other["commit"]):
        client = replay(one, scripted, {f"/v1/blocks/{height}": dict(real, commit=bad_commit)})
        with pytest.raises(ProofError, match="quorum"):
            client.verified_block(height)
        assert client.block(height)[0].header.height == height  # undecided without the check

    block = json.loads(bytes.fromhex(real["block"]))
    emptied = dict(block, txs=[])  # the header still promises the transaction
    client = replay(one, scripted, {f"/v1/blocks/{height}": dict(real, block=canonical_bytes(emptied).hex())})
    with pytest.raises(ProofError, match="not a block of this chain"):
        client.verified_block(height)

    with pytest.raises(ProtocolError, match="another height"):
        replay(one, scripted, {f"/v1/blocks/{height}": other}).verified_block(height)
    with pytest.raises(ProtocolError, match="does not decode"):
        replay(one, scripted, {f"/v1/blocks/{height}": dict(real, block="zz")}).verified_block(height)
    with pytest.raises(ProtocolError, match="does not decode"):
        replay(one, scripted, {f"/v1/blocks/{height}": dict(real, commit="7b7d")}).verified_block(height)
    with pytest.raises(ProtocolError, match="documented keys"):
        replay(one, scripted, {f"/v1/blocks/{height}": dict(real, more=1)}).verified_block(height)

    strangers = ValidatorSet([Validator(key("stranger-validator").public_key, 1, "s")])
    elsewhere = Genesis(one.chain_id, one.genesis.genesis_time_ms, strangers, (one.admin.public_key,), one.genesis.params)
    with pytest.raises(ProofError):
        NodeClient(LOOPBACK, port, genesis=elsewhere).verified_block(height)


def test_a_state_answer_that_the_validators_did_not_sign_is_refused(one, scripted):
    port = one.port(0)
    eid = one.config.election_id
    state_key = f"election/{eid.hex()}/config"
    target = "/v1/state?key=" + state_key.replace("/", "%2F")
    real = raw(port, target)
    assert replay(one, scripted, {target: real}).verified_state(state_key).verified

    lie = dict(one.config.to_obj(), title="Another election")
    with pytest.raises(ProtocolError, match="another key or value"):
        replay(one, scripted, {target: dict(real, value=lie)}).verified_state(state_key)

    consistent = dict(real, value=lie, proof=dict(real["proof"], value=canonical_bytes(lie).hex()))
    with pytest.raises(ProofError, match="state root"):
        replay(one, scripted, {target: consistent}).verified_state(state_key)
    assert replay(one, scripted, {target: consistent}, genesis=False).state(state_key).value == lie  # only the proof tells

    with pytest.raises(ProofError, match="state root"):
        replay(one, scripted, {target: dict(real, state_root="00" * 32)}).verified_state(state_key)
    earlier = dict(real, height=one.created.height - 1) if one.created.height > 1 else None
    if earlier is not None:  # a true proof, pinned to a block whose state did not hold the key yet
        with pytest.raises(ProofError, match="state root"):
            replay(one, scripted, {target: earlier}).verified_state(state_key)
    with pytest.raises(ProofError, match="no header"):
        replay(one, scripted, {target: dict(real, height=0)}).verified_state(state_key)
    with pytest.raises(ProtocolError, match="without its proof"):
        replay(one, scripted, {target: dict(real, proof=None)}).verified_state(state_key)
    with pytest.raises(ProtocolError, match="another key"):
        replay(one, scripted, {target: dict(real, key="election/other")}).verified_state(state_key)
    with pytest.raises(ProtocolError, match="another key or value"):
        replay(one, scripted, {target: dict(real, proof=dict(real["proof"], key="election/other"))}).verified_state(state_key)
    with pytest.raises(ProtocolError, match="malformed"):
        replay(one, scripted, {target: dict(real, proof={"index": 0})}).verified_state(state_key)
    with pytest.raises(ProtocolError, match="documented keys"):
        replay(one, scripted, {target: dict(real, extra=1)}).verified_state(state_key)
    with pytest.raises(ProofError):  # the getters over a verified view inherit all of it
        queries.get_config(replay(one, scripted, {target: consistent}).verified_view(), eid)


def test_a_transaction_that_is_not_where_the_node_says_is_refused(one, scripted):
    port = one.port(0)
    tx_id = one.created.tx_id
    target = f"/v1/txs/{tx_id.hex()}"
    real = raw(port, target)
    assert replay(one, scripted, {}).find_tx(tx_id).verified
    with pytest.raises(ProofError, match="not where the node says"):
        replay(one, scripted, {target: dict(real, index=real["index"] + 1)}).find_tx(tx_id)
    elsewhere = one.created.height + 1
    with pytest.raises(ProofError, match="not where the node says"):
        replay(one, scripted, {target: dict(real, height=elsewhere)}).find_tx(tx_id)
    assert replay(one, scripted, {target: dict(real, height=elsewhere)}, genesis=False).find_tx(tx_id).height == elsewhere
    other = txs.election_create(small_config(one, label="other"), one.admin)
    with pytest.raises(ProtocolError, match="another transaction"):
        replay(one, scripted, {target: dict(real, tx=other.encode().hex())}).find_tx(tx_id)
    with pytest.raises(ProtocolError, match="does not decode"):
        replay(one, scripted, {target: dict(real, tx="00")}).find_tx(tx_id)
    with pytest.raises(ProtocolError, match="malformed"):
        replay(one, scripted, {target: dict(real, height=0)}).find_tx(tx_id)
    for bad in (b"short", "ab" * 32, None):
        with pytest.raises(ValidationError):
            one.client().find_tx(bad)


def test_a_view_with_another_shape_or_about_another_election_is_refused(one, scripted):
    port = one.port(0)
    eid = one.config.election_id.hex()
    real = raw(port, f"/v1/elections/{eid}")
    target = f"/v1/elections/{eid}"
    assert replay(one, scripted, {}).election(eid).data == real["data"]
    extra = dict(real, data=dict(real["data"], surprise=1))
    with pytest.raises(ProtocolError, match="documented keys"):
        replay(one, scripted, {target: extra}).election(eid)
    missing = dict(real, data={k: v for k, v in real["data"].items() if k != "config"})
    with pytest.raises(ProtocolError, match="documented keys"):
        replay(one, scripted, {target: missing}).election(eid)
    with pytest.raises(ProtocolError, match="another election"):
        replay(one, scripted, {target: dict(real, data=dict(real["data"], election_id="ab" * 32))}).election(eid)
    with pytest.raises(ProtocolError, match="documented keys"):
        replay(one, scripted, {target: dict(real, proof="none")}).election(eid)
    with pytest.raises(ProtocolError, match="height"):
        replay(one, scripted, {target: dict(real, height="7")}).election(eid)
    with pytest.raises(ProtocolError, match="not a list"):
        replay(one, scripted, {"/v1/elections": {"data": {}, "height": 1}}).elections()
    with pytest.raises(ProtocolError, match="documented keys"):
        replay(one, scripted, {"/v1/elections": {"data": [{"election_id": eid}], "height": 1}}).elections()


def test_a_transaction_that_is_still_pending_can_be_sent_again(one, tmp_path):
    """A program that stopped after sending, before the block: it sends the same bytes again and waits."""
    # Pending for certain: one validator of four makes no block, so what it took stays in its mempool.
    lonely = Net(tmp_path, n=4, label="lonely").start(0)
    try:
        client = lonely.client()
        waiting = txs.election_create(small_config(lonely, label="pending"), lonely.admin)
        first = client.submit(waiting)
        assert first == waiting.tx_id
        for _ in range(3):
            assert client.submit(waiting) == first  # taken again without a word
        assert client.find_tx(first) is None
        with pytest.raises(TxNotIncluded):
            client.submit_and_wait(waiting, timeout_s=0.3, poll_s=0.05)
    finally:
        lonely.close()

    # On a chain that makes a block every 60 ms the second sending finds the transaction in the mempool
    # or, now and then, in a block already.  ``submit`` then says so ("already in a block", as its
    # documentation has it) and nothing else; ``submit_and_wait`` gives the place either way.
    client = one.client()
    tx = txs.election_create(small_config(one, label="pending"), one.admin)
    first = client.submit(tx)
    try:
        assert client.submit(tx) == first
    except TxRefused as refused:
        assert "already in a block" in str(refused)
    where = client.submit_and_wait(tx)
    assert where.tx_id == first and where.verified
    assert client.submit_and_wait(tx) == where
    with pytest.raises(TxRefused, match="already in a block"):  # in a block for certain now
        client.submit(tx)
    assert client.submit_and_wait(tx) == where
