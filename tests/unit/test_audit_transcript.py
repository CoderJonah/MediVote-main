"""The election transcript as a file: round trips, strict decoding, tampering with every field."""

from __future__ import annotations

import copy
from dataclasses import replace
from typing import Any

import pytest

from medivote.audit import (
    TRANSCRIPT_VERSION,
    AnnouncedResult,
    ElectionTranscript,
    audit_election,
)
from medivote.audit import transcript as transcript_module
from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto.group import Point
from medivote.errors import ValidationError

from .test_audit_election import PAIRWISE, RANKED, Built, build, built, pairwise, ranked
from .test_audit_election import audit_election  # noqa: F811  (asks for records without a ring seed)

BOTH = pytest.mark.parametrize("mode", [RANKED, PAIRWISE])


@BOTH
def test_round_trip(mode: str) -> None:
    transcript = built(mode).transcript
    obj = transcript.to_obj()
    assert set(obj) == {
        "ballot_digest",
        "ballots",
        "decryption_batches",
        "dkg_commitments",
        "dkg_complaints",
        "dkg_shares",
        "election",
        "election_key",
        "result",
        "roll",
        "roll_digest",
        "verification_keys",
        "version",
    }
    assert obj["version"] == TRANSCRIPT_VERSION == 1
    assert obj["ballot_digest"] == transcript.ballot_digest.hex()  # type: ignore[union-attr]
    assert obj["roll_digest"] == transcript.roll_digest.hex()  # type: ignore[union-attr]
    assert obj["election_key"] == built(mode).election_key.to_hex()
    assert len(obj["verification_keys"]) == 3
    assert ElectionTranscript.from_obj(obj) == transcript
    data = transcript.encode()
    assert data == canonical_bytes(obj)
    decoded = ElectionTranscript.decode(data)
    assert decoded == transcript and decoded.encode() == data
    # What comes back from a file audits exactly like the original.
    report = audit_election(decoded)
    assert report.ok and report.recomputed == transcript.result


@BOTH
def test_round_trip_without_result_and_shares(mode: str) -> None:
    transcript = replace(built(mode).transcript, result=None, decryption_batches=(), ballots=())
    obj = transcript.to_obj()
    assert obj["result"] is None and obj["ballots"] == [] and obj["decryption_batches"] == []
    assert ElectionTranscript.decode(transcript.encode()) == transcript


def test_recorded_keys_and_digests_are_optional_and_strict() -> None:
    b = ranked()
    bare = replace(
        b.transcript, election_key=None, verification_keys=None, roll_digest=None, ballot_digest=None
    )
    obj = bare.to_obj()
    for key in ("election_key", "verification_keys", "roll_digest", "ballot_digest"):
        assert obj[key] is None
    assert ElectionTranscript.decode(bare.encode()) == bare
    # A transcript that records no key still audits (against the recomputed key),
    # but one without the digests cannot be called verified.
    assert audit_election(replace(b.transcript, election_key=None, verification_keys=None)).ok
    assert audit_election(bare).verdict == "incomplete"

    good = b.transcript.to_obj()
    point = good["election_key"]
    for key, values in {
        "roll_digest": ("", "ab" * 31, "ab" * 33, "AB" * 32, "zz" * 32, 5, ["ab" * 32], True),
        "ballot_digest": ("", "ab" * 31, "ab" * 33, "AB" * 32, "zz" * 32, 5, b"\x00" * 32),
        "election_key": ("", point[:-2], point.upper(), "04" + point[2:], "00" * 33, 7, [point]),
        "verification_keys": (
            "keys", point, [point, 7], [point.upper()], ["00" * 33], [[point]], [point] * 256,
        ),
    }.items():
        for value in values:
            with pytest.raises(ValidationError):
                ElectionTranscript.from_obj({**good, key: value})

    # Hand-built: what cannot be encoded is refused by to_obj.
    hostile: list[Any] = [
        replace(b.transcript, roll_digest=b"short"),
        replace(b.transcript, ballot_digest="ab" * 32),
        replace(b.transcript, election_key=Point.infinity()),
        replace(b.transcript, election_key="key"),
        replace(b.transcript, verification_keys=[b.election_key]),
        replace(b.transcript, verification_keys=(b.election_key, None)),
        replace(b.transcript, verification_keys=(b.election_key,) * 256),
    ]
    for transcript in hostile:
        with pytest.raises(ValidationError):
            transcript.to_obj()
        with pytest.raises(ValidationError):
            transcript.encode()
    # The audit reports on them all the same (test_audit_election has every kind of junk).
    for transcript in hostile[::3]:
        assert not audit_election(transcript).ok


def test_result_from_the_chain_s_result_object() -> None:
    b = ranked()
    result = b.transcript.result
    assert result is not None
    # The shape the chain stores: the six compared fields among others.
    stored = {
        **result.to_obj(),
        "condorcet_winner": 1,
        "counted": 5,
        "irv_winner": 0,
        "mode": "encrypted_ranking",
        "note": None,
        "tally": {"anything": ["the", "chain", "adds"]},
        "winners_differ": True,
    }
    assert AnnouncedResult.from_chain_result(stored) == result
    empty = {**stored, "ballots": 0, "tie_seed": None, "winner": None}
    assert AnnouncedResult.from_chain_result(empty).tie_seed is None
    for junk in (None, [], "result", {k: v for k, v in stored.items() if k != "winner"}):
        with pytest.raises(ValidationError):
            AnnouncedResult.from_chain_result(junk)
    for key, value in (("ballots", "5"), ("tie_seed", "zz"), ("winner", True), ("pairwise", 7)):
        with pytest.raises(ValidationError):
            AnnouncedResult.from_chain_result({**stored, key: value})


def test_round_trip_with_a_complaint() -> None:
    from medivote.protocol.dkg import make_complaint

    b = ranked()
    complaint = make_complaint(
        b.election_id, 2, 1, b.transport_secrets[1], b.transcript.dkg_shares[0].boxes[0]
    )
    transcript = replace(b.transcript, dkg_complaints=(complaint,))
    decoded = ElectionTranscript.decode(transcript.encode())
    assert decoded == transcript and decoded.dkg_complaints == (complaint,)


def test_announced_result_round_trip_and_strictness() -> None:
    result = ranked().transcript.result
    assert result is not None
    obj = result.to_obj()
    assert obj == {
        "ballots": 5,
        "pairwise": [[0, 2, 3], [3, 0, 3], [2, 2, 0]],
        "rule": "condorcet_irv",
        "spoiled": 0,
        "tie_seed": result.tie_seed.hex(),  # type: ignore[union-attr]
        "winner": 1,
    }
    assert AnnouncedResult.from_obj(obj) == result
    seedless = replace(result, tie_seed=None)  # what an election without ballots announces
    assert seedless.to_obj()["tie_seed"] is None
    assert AnnouncedResult.from_obj(seedless.to_obj()) == seedless
    nobody = replace(result, winner=None)
    assert AnnouncedResult.from_obj(nobody.to_obj()) == nobody

    def bad(**changes: Any) -> None:
        changed = {**obj, **changes}
        with pytest.raises(ValidationError):
            AnnouncedResult.from_obj(changed)

    for value in (True, -1, 64, "1", 1.0, [1]):
        bad(winner=value)
    for key in ("ballots", "spoiled"):
        for value in (True, -1, 2**40 + 1, "5", None, 5.0):
            bad(**{key: value})
    for value in (None, 5, "", "x" * 33, ["irv"]):
        bad(rule=value)
    for value in (5, "zz", "AB", "abc", "00" * 65, b"\x00", False, [], ["00"]):
        bad(tie_seed=value)
    for value in (
        None,
        "matrix",
        [[0, 1], "row"],
        [[0, True], [1, 0]],
        [[0, -1], [1, 0]],
        [[0, 2**40 + 1], [1, 0]],
        [[0, 1.0], [1, 0]],
        [[0] * 65],
        [[0]] * 65,
        ((0, 1), (1, 0)),
    ):
        bad(pairwise=value)
    for junk in (None, [], "result", {**obj, "extra": 1}, {k: v for k, v in obj.items() if k != "rule"}):
        with pytest.raises(ValidationError):
            AnnouncedResult.from_obj(junk)


def test_announced_result_that_cannot_be_encoded() -> None:
    result = ranked().transcript.result
    assert result is not None
    hostile: list[Any] = [
        replace(result, winner=True),
        replace(result, winner=64),
        replace(result, ballots=-1),
        replace(result, spoiled="0"),
        replace(result, rule=""),
        replace(result, tie_seed="00"),
        replace(result, tie_seed=bytes(65)),
        replace(result, pairwise=[[0]]),
        replace(result, pairwise=((0, True),)),
        replace(result, pairwise=((0,),) * 65),
    ]
    for item in hostile:
        with pytest.raises(ValidationError):
            item.to_obj()


@BOTH
def test_from_obj_is_strict_about_the_envelope(mode: str) -> None:
    obj = built(mode).transcript.to_obj()

    def bad(change: Any) -> None:
        changed = copy.deepcopy(obj)
        change(changed)
        with pytest.raises(ValidationError):
            ElectionTranscript.from_obj(changed)

    bad(lambda o: o.update(extra=1))
    for key in list(obj):
        bad(lambda o, key=key: o.pop(key))
    for version in (0, 2, True, "1", None, 1.0):
        bad(lambda o, version=version: o.update(version=version))
    for key in ("ballots", "decryption_batches", "dkg_commitments", "dkg_complaints", "dkg_shares", "roll"):
        for value in (None, {}, "list", 5, [None], ["x"], [{}], [5]):
            bad(lambda o, key=key, value=value: o.update({key: value}))
    for value in ({}, [], "result", 5, True):
        bad(lambda o, value=value: o.update(result=value))
    for value in (None, {}, [], "election"):
        bad(lambda o, value=value: o.update(election=value))
    for junk in (None, [], "transcript", 5, canonical_bytes(obj)):
        with pytest.raises(ValidationError):
            ElectionTranscript.from_obj(junk)


@BOTH
def test_from_obj_is_strict_about_every_item(mode: str) -> None:
    obj = built(mode).transcript.to_obj()

    def bad(change: Any) -> None:
        changed = copy.deepcopy(obj)
        change(changed)
        with pytest.raises(ValidationError):
            ElectionTranscript.from_obj(changed)

    # One extra key, one missing key and one mistyped value in an item of each list.
    for key in ("ballots", "decryption_batches", "dkg_commitments", "dkg_shares", "roll"):
        bad(lambda o, key=key: o[key][0].update(extra=1))
        first_field = sorted(obj[key][0])[0]
        bad(lambda o, key=key, f=first_field: o[key][0].pop(f))
        bad(lambda o, key=key, f=first_field: o[key][0].update({f: None}))
    bad(lambda o: o["election"].update(threshold=0))  # decodes but breaks a rule
    bad(lambda o: o["election"].update(extra=1))
    bad(lambda o: o["roll"][0].update(public="02" + "00" * 32))  # not on the curve
    bad(lambda o: o["roll"][0].update(public=o["roll"][0]["public"].upper()))
    bad(lambda o: o["dkg_commitments"][0].update(index=0))
    bad(lambda o: o["dkg_commitments"][0].update(index=True))
    bad(lambda o: o["dkg_shares"][0].update(dealer=256))
    bad(lambda o: o["decryption_batches"][0].update(trustee=0))
    bad(lambda o: o["decryption_batches"][0].update(first_position=-1))
    bad(lambda o: o["decryption_batches"][0].update(points=[]))
    bad(lambda o: o["ballots"][0].update(ring_index=True))
    # A ballot must name the transcript's own election to be decodable at all.
    bad(lambda o: o["ballots"][0].update(election_id="11" * 32))


def test_list_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    obj = ranked().transcript.to_obj()
    monkeypatch.setattr(transcript_module, "MAX_TRANSCRIPT_ITEMS", 4)
    with pytest.raises(ValidationError, match="roll must be a list of at most 4"):
        ElectionTranscript.from_obj(obj)  # five roll entries
    monkeypatch.setattr(transcript_module, "MAX_TRANSCRIPT_ITEMS", 5)
    assert ElectionTranscript.from_obj(obj) == ranked().transcript
    too_many = copy.deepcopy(obj)
    too_many["dkg_commitments"] = too_many["dkg_commitments"] * 86  # 258 > 255
    with pytest.raises(ValidationError, match="dkg_commitments"):
        ElectionTranscript.from_obj(too_many)


def test_decode_is_strict_about_the_bytes() -> None:
    transcript = ranked().transcript
    data = transcript.encode()
    for junk in (b"", b"{}", b"null", data + b" ", b" " + data, data[:-1], data.replace(b'":', b'": ', 1)):
        with pytest.raises(ValidationError):
            ElectionTranscript.decode(junk)
    with pytest.raises(ValidationError):
        ElectionTranscript.decode(data, max_bytes=len(data) - 1)
    assert ElectionTranscript.decode(data, max_bytes=len(data)) == transcript
    not_bytes: Any = data.decode()
    with pytest.raises(ValidationError):
        ElectionTranscript.decode(not_bytes)


def test_decoding_verifies_nothing() -> None:
    # A transcript full of lies decodes; saying so is the audit's job.
    b = ranked()
    result = b.transcript.result
    assert result is not None
    lying = replace(
        b.transcript,
        dkg_commitments=b.transcript.dkg_commitments[:1] * 2,
        ballots=b.transcript.ballots[:1] * 2,
        roll=b.transcript.roll[:1] * 3,
        result=replace(result, winner=0, pairwise=((1,),), rule="no-such-rule"),
    )
    decoded = ElectionTranscript.decode(lying.encode())
    assert decoded == lying
    assert not audit_election(decoded).ok


def test_to_obj_refuses_what_it_cannot_encode() -> None:
    b = ranked()
    other = pairwise()
    hostile: list[Any] = [
        replace(b.transcript, election=None),
        replace(b.transcript, election=replace(b.config, threshold=0)),
        replace(b.transcript, ballots=list(b.transcript.ballots)),
        replace(b.transcript, ballots=(None,)),
        replace(b.transcript, ballots=other.transcript.ballots),  # the other mode's ballots
        replace(b.transcript, ballots=(replace(b.transcript.ballots[0], election_id=bytes(32)),)),
        replace(b.transcript, roll=(None,)),
        replace(b.transcript, roll=None),
        replace(b.transcript, dkg_commitments=b.transcript.dkg_shares),
        replace(b.transcript, dkg_shares=("x",)),
        replace(b.transcript, dkg_complaints=(5,)),
        replace(b.transcript, decryption_batches=b.transcript.ballots),
        replace(b.transcript, result="winner"),
        replace(
            b.transcript,
            decryption_batches=(replace(b.transcript.decryption_batches[0], proof=None),),
        ),
        replace(
            b.transcript,
            dkg_commitments=(replace(b.transcript.dkg_commitments[0], coefficients=None),),
        ),
        replace(b.transcript, dkg_shares=(replace(b.transcript.dkg_shares[0], boxes=5),)),
        replace(b.transcript, result=replace(b.transcript.result, winner=True)),  # type: ignore[arg-type]
        replace(
            b.transcript,
            decryption_batches=(
                replace(b.transcript.decryption_batches[0], points=(Point.infinity(),)),
            ),
        ),
    ]
    for item in hostile:
        with pytest.raises(ValidationError):
            item.to_obj()
        with pytest.raises(ValidationError):
            item.encode()


def _mutations(obj: Any, path: tuple[Any, ...] = ()) -> list[tuple[tuple[Any, ...], Any]]:
    """One changed value for every leaf of an encoded transcript (first item of each list only)."""
    found: list[tuple[tuple[Any, ...], Any]] = []
    if isinstance(obj, dict):
        for key in sorted(obj):
            found += _mutations(obj[key], path + (key,))
    elif isinstance(obj, list):
        if obj:
            found += _mutations(obj[0], path + (0,))
    elif isinstance(obj, bool):
        found.append((path, not obj))
    elif isinstance(obj, int):
        found.append((path, obj + 1))
    elif isinstance(obj, str):
        if obj and all(ch in "0123456789abcdef" for ch in obj) and len(obj) % 2 == 0:
            flipped = "1" if obj[-1] != "1" else "2"
            found.append((path, obj[:-1] + flipped))
        else:
            found.append((path, obj + "x"))
    return found


def _apply(obj: Any, path: tuple[Any, ...], value: Any) -> Any:
    changed = copy.deepcopy(obj)
    target = changed
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = value
    return changed


def tampering_is_never_verified(b: Built, skip_from: int = 0, step: int = 1) -> int:
    obj = b.transcript.to_obj()
    mutations = _mutations(obj)
    assert len(mutations) > 30
    checked = 0
    for path, value in mutations[skip_from::step]:
        changed = _apply(obj, path, value)
        assert changed != obj
        try:
            decoded = ElectionTranscript.from_obj(changed)
        except ValidationError:
            checked += 1
            continue
        report = audit_election(decoded)
        assert not report.ok, (path, report.summary())
        assert report.verdict == "failed", (path, report.summary())
        checked += 1
    return checked


def test_tampering_with_any_field_of_the_file_is_never_verified_sample() -> None:
    # Every third leaf here; the slow test below covers every leaf in both modes.
    assert tampering_is_never_verified(ranked(), step=3) > 10
    assert tampering_is_never_verified(pairwise(), step=7) > 5


@pytest.mark.slow
@BOTH
def test_tampering_with_any_field_of_the_file_is_never_verified(mode: str) -> None:
    assert tampering_is_never_verified(built(mode)) > 30


@pytest.mark.slow
def test_a_larger_election_round_trips_and_verifies() -> None:
    import itertools

    perms = list(itertools.permutations(range(4)))
    votes = [perms[(5 * i) % len(perms)] for i in range(40)]
    b = build(
        RANKED,
        votes,
        candidates=("A", "B", "C", "D"),
        ring_size=8,
        allow_truncation=True,
        n_trustees=5,
        threshold=3,
        deciding=(2, 4, 5),
        extra_voters=3,
    )
    decoded = ElectionTranscript.decode(b.transcript.encode())
    report = audit_election(decoded)
    assert report.ok, report.summary()
    assert report.recomputed is not None and report.recomputed.ballots == 40
    assert canonical_loads(canonical_bytes(report.to_obj())) == report.to_obj()


# -- version 2: the commit-then-reveal ceremony and the ring seed ---------------------------


def _seeded(mode: str = RANKED) -> ElectionTranscript:
    from medivote.protocol import beacon

    transcript = built(mode).transcript
    election_id = transcript.election.election_id
    return replace(
        transcript,
        dkg_hashes=((1, bytes([1]) * 32), (2, bytes([2]) * 32)),
        dkg_salts=((2, bytes([3]) * 32),),
        ready_proofs=(beacon.ready_proof(election_id, 1, 5),),
        ring_seed_shares=(beacon.ring_seed_share(election_id, bytes(32), 2, 7),),
    )


def test_a_record_without_the_new_fields_is_still_version_1_byte_for_byte() -> None:
    transcript = built(RANKED).transcript
    assert not transcript.seeded and transcript.to_obj()["version"] == 1
    assert not transcript_module._SEEDED_KEYS & set(transcript.to_obj())


@BOTH
def test_version_2_round_trip(mode: str) -> None:
    transcript = _seeded(mode)
    assert transcript.seeded
    obj = transcript.to_obj()
    assert obj["version"] == transcript_module.TRANSCRIPT_VERSION_SEEDED == 2
    assert set(obj) == set(built(mode).transcript.to_obj()) | {"dkg_hashes", "dkg_salts", "ready_proofs", "ring_seed_shares"}
    assert obj["dkg_hashes"] == [[1, "01" * 32], [2, "02" * 32]] and obj["dkg_salts"] == [[2, "03" * 32]]
    assert set(obj["ready_proofs"][0]) == set(obj["ring_seed_shares"][0]) == {"index", "point", "proof"}
    assert ElectionTranscript.from_obj(obj) == transcript
    assert ElectionTranscript.decode(transcript.encode()) == transcript


def test_the_new_fields_come_all_four_or_not_at_all() -> None:
    transcript = _seeded()
    for name in ("dkg_hashes", "dkg_salts", "ready_proofs", "ring_seed_shares"):
        with pytest.raises(ValidationError):
            replace(transcript, **{name: None}).to_obj()
        obj = transcript.to_obj()
        del obj[name]
        with pytest.raises(ValidationError):
            ElectionTranscript.from_obj(obj)
        old = built(RANKED).transcript.to_obj()
        old[name] = transcript.to_obj()[name]
        with pytest.raises(ValidationError):  # a version 1 record has exactly the version 1 keys
            ElectionTranscript.from_obj(old)
    empty = replace(transcript, dkg_hashes=(), dkg_salts=(), ready_proofs=(), ring_seed_shares=())
    assert empty.seeded and ElectionTranscript.from_obj(empty.to_obj()) == empty


@pytest.mark.parametrize(
    "name, bad",
    [
        ("dkg_hashes", {}),
        ("dkg_hashes", [[1]]),
        ("dkg_hashes", [[0, "01" * 32]]),
        ("dkg_hashes", [[True, "01" * 32]]),
        ("dkg_hashes", [[1, "01" * 31]]),
        ("dkg_hashes", [[1, "ZZ" * 32]]),
        ("dkg_hashes", [[1, "AB" * 32]]),
        ("dkg_salts", [["1", "01" * 32]]),
        ("dkg_salts", [[1, 5]]),
        ("ready_proofs", [{}]),
        ("ready_proofs", "x"),
        ("ready_proofs", [{"index": 1, "point": "00", "proof": {}}]),
        ("ring_seed_shares", [None]),
        ("ring_seed_shares", [{"index": 1, "point": "02" + "00" * 32, "proof": {}, "extra": 1}]),
    ],
)
def test_version_2_is_strict_about_the_new_fields(name: str, bad: Any) -> None:
    obj = _seeded().to_obj()
    obj[name] = bad
    with pytest.raises(ValidationError):
        ElectionTranscript.from_obj(obj)


def test_what_cannot_be_encoded_in_the_new_fields_is_refused() -> None:
    transcript = _seeded()
    for name, bad in (
        ("dkg_hashes", [(1, bytes(32))]),
        ("dkg_hashes", ((1, bytes(31)),)),
        ("dkg_salts", ((0, bytes(32)),)),
        ("dkg_salts", ((True, bytes(32)),)),
        ("ready_proofs", ("x",)),
        ("ring_seed_shares", [transcript.ring_seed_shares[0]]),  # type: ignore[index]
    ):
        with pytest.raises(ValidationError):
            replace(transcript, **{name: bad}).to_obj()


def test_other_versions_are_refused() -> None:
    for version in (0, 3, True, "2", None):
        obj = _seeded().to_obj()
        obj["version"] = version
        with pytest.raises(ValidationError):
            ElectionTranscript.from_obj(obj)
