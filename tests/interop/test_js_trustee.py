"""A trustee run by the JavaScript code among trustees run by the Python code.

``web/js/medivote/trustee.mjs`` is what the trustee pages of the website use.
Here one JavaScript trustee and two Python trustees make an election key
together, make a ring seed and open ballots, each side judging the other's
messages, and the state a trustee keeps is read by both.  Also: what the
JavaScript trustee does with a bad share, and with a box made for another slot.

Skipped when ``node`` is not on the PATH.  The only process started is
``node`` with a fixed argument list and no shell.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from typing import Any

import pytest

from medivote.crypto import kem
from medivote.crypto.group import N, Point, base_mul, random_scalar, scalar_to_bytes, scalar_to_hex
from medivote.crypto.threshold import DkgCommitment, PartialDecryption
from medivote.crypto.sigs import SigningKey
from medivote.election import actors
from medivote.errors import ValidationError
from medivote.protocol import beacon, decryption, dkg
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from tests.interop import ROOT

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

EID, DIGEST = bytes(range(32)), bytes(range(100, 132))
THRESHOLD, FIRST = 2, 7
Json = dict[str, Any]


def peer(kind: str, **job: Any) -> Json:
    assert NODE is not None
    done = subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [NODE, "web/tests/trustee_peer.mjs"], cwd=ROOT, input=json.dumps({"kind": kind, **job}), capture_output=True, text=True, timeout=60, check=False
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    answer: Json = json.loads(done.stdout)
    return answer


class Table:
    """Trustee 2 is JavaScript; 1 and 3 are Python."""

    def __init__(self) -> None:
        self.secrets = [random_scalar() for _ in range(3)]
        self.keys = [base_mul(secret) for secret in self.secrets]
        self.python = {i: dkg.TrusteeSession(EID, THRESHOLD, self.keys, i, self.secrets[i - 1]) for i in (1, 3)}
        self.seat = {
            "election_id": EID.hex(), "threshold": THRESHOLD, "index": 2,
            "transport_keys": [key.to_hex() for key in self.keys], "transport_secret": scalar_to_hex(self.secrets[1]),
        }  # fmt: skip
        self.start = peer("start", **self.seat)
        self.commitments = [self.python[1].commitment, DkgCommitment.from_obj(self.start["commitment"]), self.python[3].commitment]
        self.shares = [self.python[1].shares(), dkg.DkgShares.from_obj(self.start["shares"]), self.python[3].shares()]
        self.bases = [base_mul(random_scalar()) for _ in range(5)]

    def finish(self, messages: list[Json] | None = None, blob: str | None = None) -> Json:
        return peer(
            "finish", **self.seat, blob=blob or self.start["blob"], digest=DIGEST.hex(), first=FIRST, bases=[base.to_hex() for base in self.bases],
            commitments=[item.to_obj() for item in self.commitments], messages=messages or [item.to_obj() for item in self.shares],
        )  # fmt: skip


@pytest.fixture(scope="module")
def table() -> Table:
    return Table()


@pytest.fixture(scope="module")
def end(table: Table) -> Json:
    return table.finish()


def test_the_first_messages_are_ones_the_chain_takes(table: Table) -> None:
    start = table.start
    commitment = table.commitments[1]
    assert dkg.verify_commitment_opening(EID, bytes.fromhex(start["hash"]), commitment, bytes.fromhex(start["salt"]))
    assert dkg.verify_commitment_msg(EID, THRESHOLD, 3, commitment)
    assert dkg.verify_shares_msg(EID, table.keys, table.shares[1])
    # Restored from its own state it is the same trustee, and it prints no secret.
    assert (start["blob"], start["hash"]) == (start["again"], start["hash_again"])
    assert start["blob"][82:146] not in start["printed"]


def test_the_state_is_the_one_python_reads_and_writes(table: Table, end: Json) -> None:
    seat = (EID, THRESHOLD, table.keys, 2, table.secrets[1])
    session = dkg.TrusteeSession.restore(*seat, bytes.fromhex(table.start["blob"]))
    assert session.commit_hash.hex() == table.start["hash"] and session.commit_salt.hex() == table.start["salt"]
    assert session.receive(table.commitments, table.shares) == []
    assert session.export_secret().hex() == end["blob"]  # with the final share: the same bytes from both
    assert table.finish(blob=session.export_secret().hex())["blob"] == end["blob"]


def test_both_sides_make_the_same_keys_and_take_each_others_work(table: Table, end: Json) -> None:
    for session in table.python.values():
        assert session.receive(table.commitments, table.shares) == []
    election_key, keys = dkg.ceremony_result(THRESHOLD, 3, table.commitments, election_id=EID)
    assert end["election_key"] == election_key.to_hex() and end["verification_keys"] == [key.to_hex() for key in keys]
    ready, seed = PartialDecryption.from_obj(end["ready"]), PartialDecryption.from_obj(end["seed"])
    batch = decryption.DecryptionBatch.from_obj(end["batch"])
    assert beacon.verify_ready_proof(EID, keys, ready)
    assert beacon.verify_ring_seed_share(EID, DIGEST, keys, seed)
    assert batch.first_position == FIRST and decryption.verify_batch(EID, keys[1], table.bases, batch)
    assert not decryption.verify_batch(EID, keys[0], table.bases, batch)

    one = table.python[1]
    seeds = [one.ring_seed_share(DIGEST), seed]
    batches = [decryption.make_batch(EID, 1, one.final_share(), FIRST, table.bases), batch]
    judged = {
        "digest": DIGEST.hex(), "verification_keys": [key.to_hex() for key in keys], "bases": [base.to_hex() for base in table.bases],
        "messages": [item.to_obj() for item in table.shares], "ready": [one.ready_proof().to_obj(), end["ready"]],
        "seeds": [item.to_obj() for item in seeds], "batches": [item.to_obj() for item in batches],
    }  # fmt: skip
    seen = peer("judge", **table.seat, **judged)
    assert seen["shares"] == [True] * 3 and seen["ready"] == seen["seeds"] == seen["batches"] == [True, True]
    assert seen["seed"] == beacon.ring_seed(EID, DIGEST, THRESHOLD, keys, seeds)[0].hex()
    combined = decryption.combine(THRESHOLD, {1: batches[0].points, 2: batches[1].points})
    assert seen["combined"] == [point.to_hex() for point in combined]

    # Any change is noticed: a swapped point, another trustee's name, a proof for something else.
    spoiled = copy.deepcopy(judged)
    points = spoiled["batches"][1]["points"]
    points[0], points[1] = points[1], points[0]
    spoiled["batches"].append({**judged["batches"][0], "trustee": 3})
    spoiled["ready"][1]["index"] = 1
    spoiled["seeds"][1]["proof"] = spoiled["ready"][0]["proof"]
    spoiled["messages"][0]["boxes"].reverse()
    spoiled["batches"].reverse()  # so that two unusable ones are not combined
    spoiled["batches"] = [judged["batches"][0], judged["batches"][1], *spoiled["batches"][:2]]
    seen = peer("judge", **table.seat, **spoiled)
    assert seen["batches"] == [True, True, False, False]
    assert (seen["ready"], seen["seeds"], seen["shares"]) == ([True, False], [True, False], [False, True, True])


def test_a_bad_share_is_reported_so_that_anyone_can_see_who_cheated(table: Table) -> None:
    context = dkg.share_context(EID, 3, 2)
    for wrong in (scalar_to_bytes(random_scalar()), N.to_bytes(32, "big")):
        boxes = list(table.shares[2].boxes)
        boxes[1] = kem.seal(table.keys[1], wrong, context)  # trustee 3's box for trustee 2
        bad = dkg.DkgShares(dealer=3, boxes=tuple(boxes))
        assert dkg.verify_shares_msg(EID, table.keys, bad)  # nobody else can see it
        answer = table.finish(messages=[table.shares[0].to_obj(), table.shares[1].to_obj(), bad.to_obj()])
        assert not answer["has_share"] and len(answer["complaints"]) == 1
        complaint = dkg.DkgComplaint.from_obj(answer["complaints"][0])
        assert (complaint.complainer, complaint.dealer) == (2, 3)
        assert dkg.judge_complaint(EID, THRESHOLD, table.keys, table.commitments[2], bad, complaint) == dkg.VERDICT_DEALER


def test_a_box_made_for_another_slot_is_never_opened(table: Table) -> None:
    shares = table.shares[2]
    copied = dkg.DkgShares(dealer=3, boxes=(shares.boxes[0], shares.boxes[0]))
    answer = table.finish(messages=[table.shares[0].to_obj(), table.shares[1].to_obj(), copied.to_obj()])
    assert "failed verification" in answer["refused"] and not answer["has_share"] and "complaints" not in answer
    # Nor does it go on with a transcript that is not complete.
    assert "refused" in table.finish(messages=[table.shares[0].to_obj(), table.shares[1].to_obj()])


def test_a_state_of_another_seat_or_election_is_refused(table: Table) -> None:
    assert NODE is not None
    for change in ({"election_id": bytes(32).hex()}, {"blob": table.start["blob"][:-2] + "01"}, {"blob": "00" + table.start["blob"][2:]}):
        job = {"kind": "finish", **table.seat, "blob": table.start["blob"], "digest": DIGEST.hex(), "first": 0, "bases": [], "commitments": [], "messages": [], **change}
        done = subprocess.run([NODE, "web/tests/trustee_peer.mjs"], cwd=ROOT, input=json.dumps(job), capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
        assert done.returncode != 0 and "Error" in done.stderr


def test_the_election_key_opens_what_was_sealed_to_it(table: Table, end: Json) -> None:
    """End to end: a box sealed to the joint key, opened with one JavaScript and one Python share."""
    key = Point.from_hex(end["election_key"])
    box = kem.seal(key, b"a ranking", b"ballot")
    one = table.python[1]
    assert one.receive(table.commitments, table.shares) == []
    mine = decryption.make_batch(EID, 1, one.final_share(), 0, [box.ephemeral])
    table_bases, table.bases = table.bases, [box.ephemeral]
    try:
        theirs = decryption.DecryptionBatch.from_obj(table.finish()["batch"])
    finally:
        table.bases = table_bases
    (shared,) = decryption.combine(THRESHOLD, {1: mine.points, 2: theirs.points})
    assert kem.open_with_shared_point(key, shared, box, b"ballot") == b"a ranking"


def test_the_pages_cut_the_opening_as_the_command_does() -> None:
    """Every trustee's batches must cover the same positions, whichever program made them."""
    registrar, admin = SigningKey.generate(), random_scalar()
    grid = [(2, 1, 1), (3, 2, 4), (8, 5, 9), (32, 32, 17), (32, 17, 64)]
    configs = [
        ElectionConfig(
            chain_id="cut", title="Cut", candidates=tuple(f"c{i}" for i in range(max(2, candidates))), ballot_mode=mode, tally_rule="ranked_pairs",
            allow_truncation=False, opens_at_ms=1, closes_at_ms=2, registrar=registrar.public_key,
            trustees=tuple(TrusteeInfo(f"t{i}", SigningKey.generate().public_key, base_mul((admin + i) % N)) for i in range(n)),
            threshold=t, ring_size=4, nonce=bytes(16),
        )  # fmt: skip
        for n, t, candidates in grid
        for mode in ("encrypted_ranking", "pairwise")
        if mode == "encrypted_ranking" or candidates <= 10
    ]
    limits = (60, 500, 2000, 100000)
    covers = ["0" * 512, "0" * 100 + "1" * 7 + "0" * 200]
    seen = peer("cut", configs=[config.to_obj() for config in configs], limits=limits, covers=covers, sizes=[1, 7, 64, 100, 512])
    for config, row in zip(configs, seen["sizes"], strict=True):
        for limit, size in zip(limits, row, strict=True):
            try:
                assert size == actors.decrypt_batch_size(config, limit)
            except ValidationError:
                assert size is None
    for size, pieces in zip([1, 7, 64, 100, 512], seen["pieces"], strict=True):
        assert [tuple(piece) for piece in pieces] == actors._cut([(0, 512), (512, 100), (619, 200)], size)
