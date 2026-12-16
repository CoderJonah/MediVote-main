"""The four roles of an election, driven against one real node over HTTP.

``Cast`` (everyone of one election, each with a client of its own) and
``wait_time`` are shared with the four-node test and the command tests.
"""
import fcntl
import http.client
import json
import os
import stat
import time

import pytest

from medivote.client.http import ClientError, NodeClient, ProofError, ProtocolError, TransportError, TxRefused
from medivote.codec import canonical_bytes
from medivote.crypto import keystore
from medivote.crypto.group import base_mul
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.election import actors, queries, schema, txs
from medivote.election.actors import (
    Administrator,
    Registrar,
    Step,
    Trustee,
    Voter,
    VoteCheck,
    ranking_from_names,
    verified_result,
)
from medivote.errors import CryptoError, MediVoteError, StorageError, ValidationError
from medivote.protocol.dkg import DkgShares, TrusteeSession
from medivote.protocol.voter import VoterKey, cast_ballot
from medivote.tally import tally
from medivote.tally.pairwise import pairwise_matrix

from .test_client_http import LOOPBACK, Net, key, raw, scalar, scripted, small_config  # noqa: F401

STATE_PASSWORD = "the trustee's own password"
RANKINGS = ((0, 1, 2, 3), (1, 0, 2, 3), (0, 2, 1, 3), (2, 0, 1, 3), (0, 1, 3, 2), (3, 0, 1, 2), (1, 2, 0, 3), (0, 3, 2, 1))


def wait_time(net, time_ms, timeout=30.0):
    """Move every node's clock to ``time_ms`` and wait until each has a block at or after it."""
    net.clock.advance_to(time_ms)
    deadline = time.monotonic() + timeout
    while not all(net.client(i).status().time_ms >= time_ms for i in list(net.nodes)):
        assert time.monotonic() < deadline, "timed out waiting for the chain's time"
        time.sleep(0.02)


class Cast:
    """Everyone of one election on ``net``.  ``node_of(who)`` says which node each one talks to.

    Every call of ``trustee(i)`` builds a new object from the state file:
    each step a trustee takes here is taken after a restart.
    """

    def __init__(self, net, root, *, label, mode="encrypted_ranking", trustees=3, threshold=2, voters=6, node_of=None):
        self.net = net
        self.root = root
        self.label = label
        self.config = small_config(net, label=label, mode=mode, trustees=trustees, threshold=threshold)
        self.eid = self.config.election_id
        self.voter_keys = [VoterKey(scalar(f"{label}-voter-{i}")) for i in range(voters)]
        self.node_of = node_of if node_of is not None else (lambda who: sorted(net.nodes)[0])

    def client(self, who="reader", **kwargs):
        return self.net.client(self.node_of(who), **kwargs)

    def admin(self):
        return Administrator(self.client("admin"), self.net.admin)

    def registrar(self):
        return Registrar(self.client("registrar"), key(self.label + "-registrar"))

    def state_path(self, i):
        return self.root / f"{self.label}-trustee-{i}.json"

    def trustee(self, i, client=None):
        return Trustee(
            client if client is not None else self.client(f"trustee-{i}"),
            key(f"{self.label}-trustee-{i}"),
            scalar(f"{self.label}-transport-{i}"),
            self.state_path(i),
            STATE_PASSWORD,
            scrypt_n=MIN_SCRYPT_N,
        )

    def voter(self, i, client=None):
        return Voter(client if client is not None else self.client(f"voter-{i}"), self.voter_keys[i])

    def view(self):
        return self.client().verified_view()

    def meta(self):
        return queries.get_meta(self.view(), self.eid)

    def run_trustees(self, until, rounds=12, who=None):
        indices = who if who is not None else range(1, len(self.config.trustees) + 1)
        for _ in range(rounds):
            for i in indices:
                self.trustee(i).run(self.eid)
            if until(self.meta()):
                return
        raise AssertionError("the trustees did not get there")

    def wait_meta(self, until, timeout=30.0):
        deadline = time.monotonic() + timeout
        while not until(self.meta()):
            assert time.monotonic() < deadline, "timed out waiting for the election to move"
            time.sleep(0.02)

    def create(self):
        return self.admin().create(self.config)

    def ceremony(self):
        self.run_trustees(lambda meta: meta["dkg_complete"])

    def entries(self):
        return [voter.registration(self.eid) for voter in self.voter_keys]

    def enrol(self):
        registrar = self.registrar()
        registrar.add(self.eid, self.entries())
        return registrar.seal(self.eid, expected_count=len(self.voter_keys))

    def ring_seed(self):
        self.run_trustees(lambda meta: meta["ring_seed"] is not None)

    def setup(self):
        self.create()
        self.ceremony()
        self.enrol()
        self.ring_seed()
        return self

    def open(self):
        wait_time(self.net, self.config.opens_at_ms)

    def close(self):
        wait_time(self.net, self.config.closes_at_ms)
        self.wait_meta(lambda meta: meta["status"] != schema.STATUS_SETUP)

    def decrypt(self, who):
        steps = [self.trustee(i).decrypt(self.eid) for i in who]
        self.wait_meta(lambda meta: meta["status"] in (schema.STATUS_TALLIED, schema.STATUS_FAILED))
        return steps

    def expected(self, rankings, result):
        """The tally computed directly from the rankings, in the shape the chain stores."""
        seed = bytes.fromhex(result["tie_seed"])
        n = len(self.config.candidates)
        if self.config.ballot_mode == "encrypted_ranking":
            return tally(self.config.tally_rule, n, rankings=list(rankings), tie_seed=seed).to_obj()
        return tally(self.config.tally_rule, n, pairwise=pairwise_matrix(list(rankings), n), tie_seed=seed).to_obj()


@pytest.fixture(scope="module")
def net(tmp_path_factory):
    net = Net(tmp_path_factory.mktemp("actors"), n=1, label="actors").start(0)
    try:
        yield net
    finally:
        assert net.failures() == {}
        net.close()


def read_state_file(path, password=STATE_PASSWORD):
    kind, plain = keystore.decrypt_key(keystore.load_keyfile(path), password)
    return kind, json.loads(plain)


# -- the whole thing, once --------------------------------------------------------------


def test_a_whole_election_runs_through_the_actors_and_every_step_is_safe_to_repeat(net, tmp_path):
    cast = Cast(net, tmp_path, label="whole", voters=6)
    eid = cast.eid
    admin = cast.admin()
    assert admin.next_step(cast.config).action == "election_create"
    created = admin.create(cast.config)
    assert created.sent and created.done and created.height >= 1 and len(created.tx_id) == 32
    again = admin.create(cast.config)
    assert not again.sent and again.done and again.action == "nothing"
    assert admin.next_step(cast.config).done

    # The ceremony, one step at a time, every step by a freshly started program.
    assert cast.trustee(1).next_step(eid).action == "dkg_precommit"
    assert not cast.state_path(1).exists()  # asking changes nothing
    first = cast.trustee(1).step(eid)
    assert first.sent and first.action == "dkg_precommit"
    waiting = cast.trustee(1).step(eid)
    assert waiting.waiting and not waiting.sent and "1 of 3" in waiting.detail
    seen = [first.action]
    for _ in range(12):
        for i in (1, 2, 3):
            seen += [step.action for step in cast.trustee(i).run(eid) if step.sent]
        if cast.meta()["dkg_complete"]:
            break
    assert seen.count("dkg_precommit") == seen.count("dkg_commit") == seen.count("dkg_shares") == seen.count("dkg_ready") == 3
    assert "dkg_complaint" not in seen
    assert cast.trustee(2).step(eid).waiting  # the roll is the registrar's

    # The roll.
    registrar = cast.registrar()
    entries = cast.entries()
    assert registrar.next_step(eid, entries).action == "roll_add"
    added = registrar.add(eid, entries[:4] + entries[:2])
    assert added.sent and "4 key" in added.detail
    assert registrar.add(eid, entries).sent  # only the two that are missing
    assert cast.meta()["roll_count"] == 6
    nothing = registrar.add(eid, entries)
    assert not nothing.sent and nothing.action == "nothing"
    with pytest.raises(ValidationError, match="not the 7 expected"):
        registrar.seal(eid, expected_count=7)
    assert registrar.next_step(eid, entries).action == "roll_seal"
    with pytest.raises(ValidationError, match="no rings yet"):
        cast.voter(0).cast(eid, RANKINGS[0])
    assert registrar.seal(eid, expected_count=6).sent
    assert not registrar.seal(eid).sent and registrar.next_step(eid).done
    stranger = VoterKey(scalar("whole-stranger"))
    with pytest.raises(ValidationError, match="sealed"):
        registrar.add(eid, [stranger.registration(eid)])

    # The ring seed: the threshold is two, the third trustee has nothing left to send.
    assert cast.trustee(1).next_step(eid).action == "ring_seed_share"
    assert cast.trustee(1).step(eid).sent
    assert cast.trustee(1).step(eid).waiting
    assert cast.trustee(3).step(eid).sent
    late = cast.trustee(2).step(eid)
    assert late.waiting and not late.sent and cast.meta()["ring_seed"] is not None

    # Voting: not before the opening time, once per key, only from the roll.
    voter = cast.voter(0)
    index, members, count = voter.find_ring(eid)
    assert cast.voter_keys[0].public in members and 0 <= index < count
    assert voter.next_step(eid).action == "ballot_cast"
    with pytest.raises(TxRefused, match="open"):
        voter.cast(eid, RANKINGS[0])
    assert voter.check(eid) == VoteCheck(False, None, None, "setup", False, None, None, None, None)
    cast.open()
    cast_step = voter.cast(eid, RANKINGS[0])
    assert cast_step.sent and cast_step.done
    second = voter.cast(eid, RANKINGS[1])  # another ranking: a key still votes once
    assert not second.sent and "already" in second.detail and voter.next_step(eid).done
    with pytest.raises(TxRefused):  # and the chain says the same to a second ballot made by hand
        cast.client().submit(txs.ballot_cast(net.chain_id, voter.build_ballot(eid, RANKINGS[1])))
    with pytest.raises(ValidationError, match="not on the voter roll"):
        Voter(cast.client(), stranger).cast(eid, RANKINGS[0])
    cast_rankings = list(RANKINGS[:4]) + [()]  # the fifth voter ranks nobody: a blank ballot, which this election allows
    for i in range(1, 5):
        assert cast.voter(i).cast(eid, cast_rankings[i]).sent
    during = voter.check(eid)
    assert during.on_chain and during.ballot_index == 0 and during.tx_id == cast_step.tx_id
    assert during.status == "setup" and not during.result_published and during.included_in_result is None
    assert cast.trustee(1).step(eid).waiting and cast.trustee(1).decrypt(eid).waiting  # nothing to decrypt while it is open

    # Closing is by time; then two of the three trustees decrypt.
    cast.close()
    with pytest.raises(ValidationError, match="closed"):
        cast.voter(5).cast(eid, RANKINGS[5])
    assert cast.voter(5).next_step(eid).done
    assert cast.trustee(3).next_step(eid).action == "decrypt_share"
    shared = cast.trustee(3).step(eid)
    assert shared.sent and "6 position" in shared.detail  # five ballots and the tie-break base
    assert cast.trustee(3).step(eid).waiting
    assert cast.meta()["status"] == "closed"
    assert cast.decrypt([1])[0].sent
    assert cast.trustee(2).step(eid).done and cast.trustee(2).decrypt(eid).done

    status, result, failure = verified_result(cast.client(), eid)
    assert status == "tallied" and failure is None
    assert result["ballots"] == 5 and result["spoiled"] == 0
    assert result["tally"] == cast.expected(cast_rankings, result)
    for i in range(5):
        check = cast.voter(i).check(eid, expected=cast_rankings[i])
        assert check.on_chain and check.included_in_result and check.ballots_in_result == 5
        assert check.result_published and check.spoiled is False and check.matches is True
    assert cast.voter(0).check(eid, expected=RANKINGS[1]).matches is False
    absent = cast.voter(5).check(eid)
    assert not absent.on_chain and absent.result_published and absent.included_in_result is None
    assert set(Step("r", "a", "d").to_obj()) == {"action", "detail", "done", "height", "role", "sent", "tx_id", "waiting"}
    assert during.to_obj()["tx_id"] == cast_step.tx_id.hex()


def test_a_pairwise_election_counts_the_same_ballots_without_opening_any(net, tmp_path):
    cast = Cast(net, tmp_path, label="pairs", mode="pairwise", trustees=2, threshold=2, voters=3).setup()
    cast.open()
    for i in range(3):
        assert cast.voter(i).cast(cast.eid, RANKINGS[i]).sent
    with pytest.raises(ValidationError):  # this mode takes complete rankings only
        cast.voter(0).build_ballot(cast.eid, (0, 1))
    cast.close()
    cast.decrypt([1, 2])
    status, result, _ = verified_result(cast.client(), cast.eid)
    assert status == "tallied" and result["ballots"] == 3
    assert result["tally"] == cast.expected(RANKINGS[:3], result)
    check = cast.voter(1).check(cast.eid, expected=RANKINGS[1])
    assert check.on_chain and check.included_in_result and check.spoiled is None and check.matches is None


# -- a trustee's secrets ------------------------------------------------------------------


def test_the_state_file_is_encrypted_private_and_tied_to_its_election_and_seat(net, tmp_path):
    cast = Cast(net, tmp_path, label="file", trustees=2, threshold=2, voters=2)
    cast.create()
    assert cast.trustee(1).step(cast.eid).sent
    path = cast.state_path(1)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    kind, record = read_state_file(path)
    assert kind == actors.TRUSTEE_STATE_KIND and set(record) == {"election_id", "index", "session", "shares", "version"}
    assert record["election_id"] == cast.eid.hex() and record["index"] == 1 and record["shares"] is None
    text = path.read_text()
    assert record["session"] not in text and record["session"][:64] not in text
    assert json.loads(text)["kind"] == actors.TRUSTEE_STATE_KIND

    wrong = Trustee(cast.client(), key("file-trustee-1"), scalar("file-transport-1"), path, "not the password", scrypt_n=MIN_SCRYPT_N)
    with pytest.raises(CryptoError) as caught:
        wrong.step(cast.eid)
    assert "not the password" not in str(caught.value) and record["session"][:32] not in str(caught.value)

    # The same file in another seat, and in another election.
    other_seat = Trustee(cast.client(), key("file-trustee-2"), scalar("file-transport-2"), path, STATE_PASSWORD, scrypt_n=MIN_SCRYPT_N)
    with pytest.raises(ValidationError, match="another trustee seat"):
        other_seat.step(cast.eid)
    twin = Cast(net, tmp_path, label="file", trustees=2, threshold=2, voters=3)  # the same keys, another roll size...
    twin.config = small_config(net, label="file", trustees=2, threshold=2, opens_in=3_700_000)  # ...and another definition
    twin.eid = twin.config.election_id
    twin.create()
    with pytest.raises(ValidationError, match="another election"):
        twin.trustee(1).step(twin.eid)

    # A key file is not a state file, and a file that is no key file at all is an error, not "no file".
    key_file = tmp_path / "a-key.json"
    keystore.save_keyfile(key_file, keystore.encrypt_key(b"\x01" * 32, STATE_PASSWORD, kind="trustee-sign", scrypt_n=MIN_SCRYPT_N))
    with pytest.raises(ValidationError, match="not a trustee state file"):
        Trustee(cast.client(), key("file-trustee-2"), scalar("file-transport-2"), key_file, STATE_PASSWORD, scrypt_n=MIN_SCRYPT_N).step(cast.eid)
    junk = tmp_path / "junk.json"
    junk.write_text("{}")
    with pytest.raises(MediVoteError):
        Trustee(cast.client(), key("file-trustee-2"), scalar("file-transport-2"), junk, STATE_PASSWORD, scrypt_n=MIN_SCRYPT_N).step(cast.eid)
    assert cast.view().get(schema.k_dkg_hash(cast.eid, 2)) is None  # none of this published anything

    # A file whose stored shares message is another dealer's is not sent in this trustee's name.
    keys = [trustee.transport_key for trustee in cast.config.trustees]
    foreign = TrusteeSession(cast.eid, 2, keys, 2, scalar("file-transport-2")).shares().to_obj()
    mixed = tmp_path / "mixed.json"
    plain = canonical_bytes(dict(record, shares=foreign))
    keystore.save_keyfile(mixed, keystore.encrypt_key(plain, STATE_PASSWORD, kind=actors.TRUSTEE_STATE_KIND, scrypt_n=MIN_SCRYPT_N))
    with pytest.raises(ValidationError, match="not this trustee's"):
        Trustee(cast.client(), key("file-trustee-1"), scalar("file-transport-1"), mixed, STATE_PASSWORD, scrypt_n=MIN_SCRYPT_N).step(cast.eid)
    for change in ({"version": 2}, {"session": "zz"}, {"extra": 1}):
        keystore.save_keyfile(
            mixed,
            keystore.encrypt_key(canonical_bytes(dict(record, **change)), STATE_PASSWORD, kind=actors.TRUSTEE_STATE_KIND, scrypt_n=MIN_SCRYPT_N),
            overwrite=True,
        )
        with pytest.raises(ValidationError, match="not in a format"):
            Trustee(cast.client(), key("file-trustee-1"), scalar("file-transport-1"), mixed, STATE_PASSWORD, scrypt_n=MIN_SCRYPT_N).step(cast.eid)
    assert "secret" not in repr(cast.trustee(1)).lower() and STATE_PASSWORD not in repr(cast.trustee(1))


def test_a_trustee_never_publishes_a_second_commitment(net, tmp_path):
    cast = Cast(net, tmp_path, label="twice", trustees=2, threshold=2, voters=2)
    cast.create()
    assert cast.trustee(1).step(cast.eid).action == "dkg_precommit"
    assert cast.trustee(2).step(cast.eid).action == "dkg_precommit"
    path = cast.state_path(1)
    kept = path.read_bytes()
    on_chain = cast.view().get(schema.k_dkg_hash(cast.eid, 1))

    path.unlink()  # the file is lost: no new polynomial, nothing sent
    with pytest.raises(ValidationError, match="state file is missing"):
        cast.trustee(1).step(cast.eid)
    with pytest.raises(ValidationError, match="state file is missing"):
        cast.trustee(1).next_step(cast.eid)
    assert not path.exists()

    # A state file with another polynomial (made as a new trustee would make it).
    keys = [trustee.transport_key for trustee in cast.config.trustees]
    other = TrusteeSession(cast.eid, 2, keys, 1, scalar("twice-transport-1"))
    record = {"election_id": cast.eid.hex(), "index": 1, "session": other.export_secret().hex(), "shares": None, "version": 1}
    forged = keystore.encrypt_key(canonical_bytes(record), STATE_PASSWORD, kind=actors.TRUSTEE_STATE_KIND, scrypt_n=MIN_SCRYPT_N)
    keystore.save_keyfile(path, forged)
    with pytest.raises(ValidationError, match="refusing to publish a second commitment"):
        cast.trustee(1).step(cast.eid)
    assert cast.view().get(schema.k_dkg_commit(cast.eid, 1)) is None
    assert cast.view().get(schema.k_dkg_hash(cast.eid, 1)) == on_chain

    path.write_bytes(kept)  # with its own file back, it goes on
    assert cast.trustee(1).step(cast.eid).action == "dkg_commit"
    assert cast.view().get(schema.k_dkg_commit(cast.eid, 1)) == read_session(cast, 1).commitment.to_obj()


def read_session(cast, i):
    _, record = read_state_file(cast.state_path(i))
    keys = [trustee.transport_key for trustee in cast.config.trustees]
    return TrusteeSession.restore(
        cast.eid, cast.config.threshold, keys, i, scalar(f"{cast.label}-transport-{i}"), bytes.fromhex(record["session"])
    )


class Flaky(NodeClient):
    """A client whose node becomes unreachable for submissions when ``down`` is set."""

    down = False

    def submit(self, tx):
        if self.down:
            raise TransportError("the node is not there")
        return super().submit(tx)


def test_a_trustee_that_stops_between_saving_and_sending_sends_the_same_shares_again(net, tmp_path):
    cast = Cast(net, tmp_path, label="crash", trustees=2, threshold=2, voters=2)
    cast.create()
    for _ in range(2):  # both hashes, then trustee 1's commitment
        cast.trustee(1).step(cast.eid)
        cast.trustee(2).step(cast.eid)
    assert cast.meta()["dkg_commits"] == 2 and read_state_file(cast.state_path(1))[1]["shares"] is None

    flaky = Flaky(LOOPBACK, net.port(0), genesis=net.genesis)
    flaky.down = True
    with pytest.raises(TransportError):
        cast.trustee(1, client=flaky).step(cast.eid)  # made the shares, saved them, could not send
    saved = read_state_file(cast.state_path(1))[1]["shares"]
    assert saved is not None and cast.view().get(schema.k_dkg_shares(cast.eid, 1)) is None
    with pytest.raises(TransportError):
        cast.trustee(1, client=flaky).step(cast.eid)
    assert read_state_file(cast.state_path(1))[1]["shares"] == saved  # not sealed again

    sent = cast.trustee(1).step(cast.eid)  # the restarted program sends what the file holds
    assert sent.action == "dkg_shares" and sent.sent
    assert cast.view().get(schema.k_dkg_shares(cast.eid, 1)) == saved
    assert DkgShares.from_obj(saved).dealer == 1

    # ...and the ceremony ends well, with the final share in the file only after it was checked.
    cast.ceremony()
    session = read_session(cast, 1)
    assert base_mul(session.final_share()) == queries.get_verification_keys(cast.view(), cast.eid)[0]
    assert read_state_file(cast.state_path(1))[1]["shares"] == saved


def test_a_dealer_whose_shares_do_not_match_its_commitment_gets_a_complaint(net, tmp_path):
    cast = Cast(net, tmp_path, label="cheat", trustees=2, threshold=2, voters=2)
    cast.create()
    eid, chain_id = cast.eid, net.chain_id
    keys = [trustee.transport_key for trustee in cast.config.trustees]
    committed = TrusteeSession(eid, 2, keys, 2, scalar("cheat-transport-2"))
    dealt = TrusteeSession(eid, 2, keys, 2, scalar("cheat-transport-2"))  # another polynomial
    cheat, client = key("cheat-trustee-2"), cast.client()
    assert cast.trustee(1).step(eid).sent
    client.submit_and_wait(txs.dkg_precommit(chain_id, eid, committed.commit_hash, cheat))
    assert cast.trustee(1).step(eid).action == "dkg_commit"
    client.submit_and_wait(txs.dkg_commit(chain_id, eid, committed.commitment, committed.commit_salt, cheat))
    assert cast.trustee(1).step(eid).action == "dkg_shares"
    try:
        client.submit_and_wait(txs.dkg_shares(chain_id, eid, dealt.shares(), cheat))
    except TxRefused:
        pytest.skip("the chain itself refuses shares that do not match the commitment")
    assert cast.trustee(1).next_step(eid).action == "dkg_ready"  # it has to look first
    step = cast.trustee(1).step(eid)
    assert step.action == "dkg_complaint" and step.sent and step.done and "trustee 2" in step.detail
    meta = cast.meta()
    assert meta["status"] == "failed" and not meta["dkg_complete"]
    assert cast.trustee(1).step(eid).done
    status, result, failure = verified_result(cast.client(), eid)
    assert status == "failed" and result is None and isinstance(failure, dict)


# -- who may do what ----------------------------------------------------------------------


def test_wrong_keys_and_wrong_clients_are_refused_before_anything_is_sent(net, tmp_path):
    cast = Cast(net, tmp_path, label="keys", trustees=2, threshold=2, voters=2)
    with pytest.raises(ValidationError, match="genesis"):
        Administrator(net.client(genesis=None), net.admin)
    with pytest.raises(ValidationError, match="not an administrator"):
        Administrator(cast.client(), key("keys-registrar"))
    with pytest.raises(ValidationError, match="no such election"):
        cast.registrar().seal(cast.eid)
    elsewhere = small_config(net, label="keys")
    elsewhere = type(elsewhere)(**{**elsewhere.__dict__, "chain_id": "another-chain"})
    with pytest.raises(ValidationError, match="another chain"):
        cast.admin().create(elsewhere)
    cast.create()
    with pytest.raises(ValidationError, match="not the registrar"):
        Registrar(cast.client(), net.admin).add(cast.eid, cast.entries())
    with pytest.raises(ValidationError, match="not a trustee"):
        Trustee(cast.client(), net.admin, scalar("keys-transport-1"), tmp_path / "x.json", STATE_PASSWORD).step(cast.eid)
    with pytest.raises(ValidationError, match="transport key"):
        Trustee(cast.client(), key("keys-trustee-1"), scalar("keys-transport-2"), tmp_path / "x.json", STATE_PASSWORD).step(cast.eid)
    assert not (tmp_path / "x.json").exists()
    with pytest.raises(ValidationError, match="password"):
        Trustee(cast.client(), key("keys-trustee-1"), scalar("keys-transport-1"), tmp_path / "x.json", "")
    with pytest.raises(ValidationError):
        Voter(cast.client(), key("keys-trustee-1"))
    with pytest.raises(ValidationError):
        cast.trustee(1).step(b"\x00" * 5)
    meta = cast.meta()
    assert meta["dkg_hashes"] == 0 and meta["roll_count"] == 0


def test_the_registrar_checks_every_entry_itself(net, tmp_path):
    cast = Cast(net, tmp_path, label="roll", trustees=1, threshold=1, voters=3)
    other = Cast(net, tmp_path, label="roll-other", trustees=1, threshold=1, voters=3)
    cast.create()
    registrar = cast.registrar()
    entries = cast.entries()
    with pytest.raises(ValidationError, match="entry 2: the proof of possession"):
        registrar.add(cast.eid, [entries[0], cast.voter_keys[1].registration(other.eid)])
    with pytest.raises(ValidationError, match="entry 1 is not a roll entry"):
        registrar.add(cast.eid, [entries[0].public])
    assert cast.meta()["roll_count"] == 0
    assert registrar.add(cast.eid, entries[:1]).sent
    with pytest.raises(ValidationError, match="at least 2"):
        registrar.seal(cast.eid)
    assert registrar.add(cast.eid, entries).sent and cast.meta()["roll_count"] == 3
    assert not cast.meta()["roll_sealed"]


def test_a_ranking_is_given_by_candidate_names(net):
    config = small_config(net, label="names")
    assert ranking_from_names(config, ["Cy", "Ada", "Di", "Bo"]) == (2, 0, 3, 1)
    assert ranking_from_names(config, ["Bo"]) == (1,) and ranking_from_names(config, []) == ()
    for bad, match in ((["Cy", "Eve"], "not a candidate"), (["Cy", "Cy"], "twice"), ("Cy", "list"), ([3], "not a candidate")):
        with pytest.raises(ValidationError, match=match) as caught:
            ranking_from_names(config, bad)
        assert "Eve" not in str(caught.value)


# -- a node that lies ---------------------------------------------------------------------


def state_target(state_key):
    return "/v1/state?key=" + state_key.replace("/", "%2F")


def lying(net, scripted, changes):
    """A client of a node in the middle: it passes everything on to ``net``'s node, except ``changes`` (target -> answer)."""
    port = net.port(0)

    def answer(method, target, body):
        if target in changes:
            return (200, changes[target])
        connection = http.client.HTTPConnection(LOOPBACK, port, timeout=10)
        try:
            connection.request(method, target, body=body if body else None)
            response = connection.getresponse()
            return (response.status, json.loads(response.read()))
        finally:
            connection.close()

    return scripted(answer).client(genesis=net.genesis)


def test_a_lying_node_cannot_make_a_trustee_or_a_voter_act_on_forged_state(net, tmp_path, scripted):
    cast = Cast(net, tmp_path, label="lies", trustees=2, threshold=2, voters=3)
    cast.create()
    cast.ceremony()
    cast.enrol()
    eid = cast.eid

    # The ring seed is made for the roll the chain sealed, not for the one a node names.
    target = state_target(schema.k_meta(eid))
    real = raw(net.port(0), target)
    lie = dict(real["value"], roll_digest="ab" * 32)
    for forged in (dict(real, value=lie), dict(real, value=lie, proof=dict(real["proof"], value=canonical_bytes(lie).hex()))):
        with pytest.raises((ProofError, ProtocolError)):
            cast.trustee(1, client=lying(net, scripted, {target: forged})).step(eid)
    assert cast.meta()["ring_seed_shares"] == 0
    assert cast.trustee(1, client=lying(net, scripted, {})).step(eid).sent  # the same route, told the truth
    cast.ring_seed()

    # A voter seals the ranking to the election's key, not to one a node hands it.
    cast.open()
    target = state_target(schema.k_key(eid))
    real = raw(net.port(0), target)
    lie = cast.voter_keys[2].public.to_hex()  # a key somebody else knows the secret of
    forged = dict(real, value=lie, proof=dict(real["proof"], value=canonical_bytes(lie).hex()))
    with pytest.raises(ClientError):
        cast.voter(0, client=lying(net, scripted, {target: forged})).cast(eid, RANKINGS[0])
    assert cast.meta()["ballots"] == 0

    # Decryption bases are read from a state at or after the closing block only.
    assert cast.voter(0, client=lying(net, scripted, {})).cast(eid, RANKINGS[0]).sent
    cast.close()
    closed = cast.meta()
    bases = state_target(schema.k_bases(eid, 0))
    real = raw(net.port(0), bases)
    assert closed["status"] == "closed" and real["height"] >= closed["closed_height"]
    other = [cast.voter_keys[1].public.to_hex()] * len(real["value"])  # points a node would like decrypted
    forged = dict(real, value=other, proof=dict(real["proof"], value=canonical_bytes(other).hex()))
    rewind = dict(real, height=closed["closed_height"] - 1)
    for change in (forged, rewind):
        with pytest.raises(ClientError):
            cast.trustee(1, client=lying(net, scripted, {bases: change})).decrypt(eid)
    assert cast.meta()["combined"] == 0 and cast.view().get(schema.k_cover(eid, 1, 0)) is None

    class Watched(NodeClient):
        """Records from which height on each verified view may answer."""

        floors = []

        def verified_view(self, *, min_height=0):
            self.floors.append(min_height)
            return super().verified_view(min_height=min_height)

    assert cast.trustee(1, client=Watched(LOOPBACK, net.port(0), genesis=net.genesis)).decrypt(eid).sent
    assert closed["closed_height"] in Watched.floors  # the bases were read from the closing block's state or a later one
    cast.decrypt([1, 2])
    assert verified_result(cast.client(), eid)[0] == "tallied"


def test_reads_older_than_the_closing_block_are_refused(net):
    client = net.client()
    height = client.status().height
    view = client.verified_view(min_height=height + 1000)
    with pytest.raises(ProofError, match="older than height"):
        view.get("election/none")
    with pytest.raises(ValidationError):
        client.verified_view(min_height=-1)
    assert client.verified_view(min_height=1).get("election/none") is None


def test_two_programs_of_one_trustee_cannot_act_at_once(net, tmp_path):
    cast = Cast(net, tmp_path, label="lock", trustees=2, threshold=2, voters=2)
    cast.create()
    assert cast.trustee(1).step(cast.eid).sent
    lock = os.open(str(cast.state_path(1)) + ".lock", os.O_RDWR)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)  # the other program, in the middle of a step
        assert cast.trustee(2).step(cast.eid).sent  # (another trustee is not held up)
        with pytest.raises(ValidationError, match="another program is using"):
            cast.trustee(1).step(cast.eid)
        assert cast.trustee(1).next_step(cast.eid).action == "dkg_commit"  # looking is allowed
        assert cast.view().get(schema.k_dkg_commit(cast.eid, 1)) is None
    finally:
        os.close(lock)
    assert cast.trustee(1).step(cast.eid).action == "dkg_commit"
    assert stat.S_IMODE(os.stat(str(cast.state_path(1)) + ".lock").st_mode) == 0o600


def test_a_missing_or_unreadable_state_file_is_never_overwritten(net, tmp_path):
    cast = Cast(net, tmp_path, label="keep", trustees=2, threshold=2, voters=2)
    cast.create()
    path = cast.state_path(1)
    path.write_text("not a key file")
    with pytest.raises((StorageError, MediVoteError)):
        cast.trustee(1).step(cast.eid)
    assert path.read_text() == "not a key file"
    assert cast.view().get(schema.k_dkg_hash(cast.eid, 1)) is None
