"""Voter keys: generation, the roll entry, the key image, key files, and casting."""

from __future__ import annotations

import dataclasses
import json
import os
import stat
from typing import Any

import pytest

from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto import elgamal, kem, keystore
from medivote.crypto import ring as lsag
from medivote.crypto.group import N, Point, base_mul, hash_to_scalar, scalar_to_bytes
from medivote.crypto.sigs import SigningKey
from medivote.errors import CryptoError, StorageError, ValidationError
from medivote.protocol.ballot import RankedBallot, open_ranked_ballot, verify_ranked_ballot
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.pairwise import PairwiseBallot, ranking_bits, verify_pairwise_ballot
from medivote.protocol.roll import RollEntry, assign_rings, ring_of, verify_possession
from medivote.protocol.voter import KEY_KIND, VoterKey, cast_ballot

FAST = keystore.MIN_SCRYPT_N  # scrypt cost for tests
PASSWORD = "correct horse battery staple"


def make_config(**changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "test-chain",
        "title": "Voter test election",
        "candidates": ("Ada", "Grace", "Linus"),
        "ballot_mode": "encrypted_ranking",
        "tally_rule": "condorcet_irv",
        "allow_truncation": False,
        "opens_at_ms": 1000,
        "closes_at_ms": 2000,
        "registrar": SigningKey(bytes([1]) * 32).public_key,
        "trustees": (
            TrusteeInfo(
                name="trustee-1",
                sign_key=SigningKey(bytes([2]) * 32).public_key,
                transport_key=base_mul(hash_to_scalar("test/voter/transport", b"1")),
            ),
        ),
        "threshold": 1,
        "ring_size": 3,
        "nonce": bytes(16),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


RANKED = make_config()
PAIRWISE = make_config(ballot_mode="pairwise", tally_rule="schulze")
EID = RANKED.election_id
OTHER_EID = PAIRWISE.election_id

ELECTION_SECRET = hash_to_scalar("test/voter/election-key", b"1")
ELECTION_KEY = base_mul(ELECTION_SECRET)

VOTERS = [VoterKey(hash_to_scalar("test/voter/key", bytes([i]))) for i in range(6)]
ALICE = VOTERS[0]
ROLL = [voter.public for voter in VOTERS]


def secret_spellings(key: VoterKey) -> list[str]:
    """Every way the secret might be written out."""
    raw = scalar_to_bytes(key.secret)
    return [str(key.secret), raw.hex(), raw.hex().upper(), hex(key.secret), repr(raw), f"{key.secret:x}"]


# -- the key ---------------------------------------------------------------------------------------


def test_generate_makes_fresh_keys():
    keys = [VoterKey.generate() for _ in range(8)]
    assert len({key.secret for key in keys}) == 8
    for key in keys:
        assert type(key.secret) is int and 1 <= key.secret < N
        assert key.public == base_mul(key.secret) and not key.public.is_infinity
        assert isinstance(key.public, Point)


def test_generate_uses_the_operating_system_generator(monkeypatch):
    """The secret comes from ``secrets`` (through ``group.random_scalar``), not from ``random``."""
    import random
    import secrets

    from medivote.crypto import group

    drawn: list[int] = []
    real = secrets.randbelow

    def spy(bound: int) -> int:
        value = real(bound)
        drawn.append(value)
        return value

    monkeypatch.setattr(group.secrets, "randbelow", spy)
    monkeypatch.setattr(random, "getrandbits", lambda *a, **k: pytest.fail("random was used"))
    monkeypatch.setattr(random, "randrange", lambda *a, **k: pytest.fail("random was used"))
    key = VoterKey.generate()
    assert drawn, "random_scalar did not draw from secrets"
    assert key.secret in drawn or key.secret - 1 in drawn


@pytest.mark.parametrize("secret", [0, N, N + 1, -1, 2**256, True, False, None, "5", 5.0, b"\x05", [5]])
def test_key_rejects_what_is_not_a_secret_scalar(secret):
    with pytest.raises(CryptoError):
        VoterKey(secret)
    with pytest.raises(CryptoError):
        VoterKey(secret=secret)


def test_key_accepts_the_whole_range():
    assert VoterKey(1).public == base_mul(1)
    assert VoterKey(N - 1).public == -base_mul(1)


def test_key_is_frozen_and_compares_by_secret():
    key = VoterKey(ALICE.secret)
    assert key == ALICE and hash(key) == hash(ALICE)
    assert key != VOTERS[1]
    with pytest.raises(dataclasses.FrozenInstanceError):
        key.secret = 5  # type: ignore[misc]


def test_repr_never_shows_the_secret():
    for key in (ALICE, VoterKey(5), VoterKey(N - 1), VoterKey.generate()):
        public = key.public.to_hex()
        texts = [
            repr(key),
            str(key),
            f"{key}",
            f"{key!r}",
            "%s" % (key,),
            "%r" % (key,),
            format(key),
            repr([key]),
            repr({"voter": key}),
            repr((key,)),
        ]
        for text in texts:
            assert public in text
            for spelling in secret_spellings(key):
                if len(spelling) < 8:
                    continue  # "5" appears in any hex string; long spellings cannot by accident
                assert spelling not in text
        assert repr(key) == f"VoterKey(public={public})"
    # The field itself is excluded from any generated repr.
    (field,) = dataclasses.fields(VoterKey)
    assert field.name == "secret" and field.repr is False


def test_errors_do_not_show_the_secret(tmp_path):
    """Messages raised on the way to a ballot or a key file never quote the key."""
    messages = []
    stranger = VoterKey(hash_to_scalar("test/voter/key", b"stranger"))
    rings = assign_rings(EID, ROLL, RANKED.ring_size)
    with pytest.raises(ValidationError) as caught:
        cast_ballot(RANKED, ELECTION_KEY, rings, stranger, (0, 1, 2))
    messages.append(str(caught.value))
    with pytest.raises(CryptoError) as crypto:
        stranger.save(tmp_path / "k.json", "", scrypt_n=FAST)
    messages.append(str(crypto.value))
    with pytest.raises(ValidationError) as bad_id:
        stranger.registration(b"short")
    messages.append(str(bad_id.value))
    for message in messages:
        for spelling in secret_spellings(stranger):
            assert spelling not in message


# -- registration and key image ------------------------------------------------------------------------


def test_registration_is_a_roll_entry_for_this_election():
    entry = ALICE.registration(EID)
    assert isinstance(entry, RollEntry) and entry.public == ALICE.public
    assert verify_possession(entry.public, entry.proof, EID) is True
    assert verify_possession(entry.public, entry.proof, OTHER_EID) is False
    assert verify_possession(VOTERS[1].public, entry.proof, EID) is False
    decoded = RollEntry.from_obj(canonical_loads(canonical_bytes(entry.to_obj())))
    assert decoded == entry and verify_possession(decoded.public, decoded.proof, EID)
    # The entry carries nothing of the secret.
    encoded = canonical_bytes(entry.to_obj()).decode()
    for spelling in secret_spellings(ALICE):
        assert spelling not in encoded


@pytest.mark.parametrize("election_id", [b"", EID[:31], EID + b"\x00", EID.hex(), None, 5, bytearray(EID)])
def test_registration_and_key_image_need_an_election_id(election_id):
    with pytest.raises(ValidationError):
        ALICE.registration(election_id)
    with pytest.raises(ValidationError):
        ALICE.key_image(election_id)


def test_key_image_is_the_ring_signature_nullifier():
    image = ALICE.key_image(EID)
    assert image == lsag.key_image(ALICE.secret, EID)
    assert image == ALICE.key_image(EID), "deterministic"
    assert image != ALICE.key_image(OTHER_EID), "unlinkable across elections"
    assert image != ALICE.public and not image.is_infinity
    assert len({voter.key_image(EID) for voter in VOTERS}) == len(VOTERS)


# -- key files ---------------------------------------------------------------------------------------------


def test_save_and_load_round_trip(tmp_path):
    path = tmp_path / "voter.json"
    ALICE.save(path, PASSWORD, scrypt_n=FAST)
    loaded = VoterKey.load(path, PASSWORD)
    assert loaded == ALICE and loaded.public == ALICE.public
    assert VoterKey.load(str(path), PASSWORD) == ALICE, "a path given as a string"
    assert loaded.key_image(EID) == ALICE.key_image(EID)
    for key in (VoterKey(1), VoterKey(N - 1)):
        edge = tmp_path / f"edge-{key.secret % 7}.json"
        key.save(edge, PASSWORD, scrypt_n=FAST)
        assert VoterKey.load(edge, PASSWORD) == key


def test_key_file_is_encrypted_labelled_and_private(tmp_path):
    path = tmp_path / "voter.json"
    ALICE.save(path, PASSWORD, scrypt_n=FAST)
    data = path.read_bytes()
    obj = canonical_loads(data)
    assert canonical_bytes(obj) == data, "canonical JSON"
    assert obj["kind"] == KEY_KIND == "voter"
    assert obj["public"] == ALICE.public.to_hex()
    assert obj["kdf"] == "scrypt" and obj["cipher"] == "aes-256-gcm" and obj["n"] == FAST
    assert len(bytes.fromhex(obj["ct"])) == 32 + keystore.TAG_BYTES
    text = data.decode()
    for spelling in secret_spellings(ALICE):
        assert spelling not in text
    assert PASSWORD not in text
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [entry.name for entry in tmp_path.iterdir()] == ["voter.json"], "no temporary file left"
    # What is inside is the 32-byte scalar, under the label "voter".
    assert keystore.decrypt_key(obj, PASSWORD) == ("voter", scalar_to_bytes(ALICE.secret))


def test_default_key_file_uses_the_default_work_factor(tmp_path):
    path = tmp_path / "voter.json"
    ALICE.save(path, PASSWORD)
    assert json.loads(path.read_text())["n"] == keystore.DEFAULT_SCRYPT_N == 2**15
    assert VoterKey.load(path, PASSWORD) == ALICE


def test_two_saves_of_one_key_share_nothing_secret(tmp_path):
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    ALICE.save(first, PASSWORD, scrypt_n=FAST)
    ALICE.save(second, PASSWORD, scrypt_n=FAST)
    a, b = json.loads(first.read_text()), json.loads(second.read_text())
    assert a["salt"] != b["salt"] and a["nonce"] != b["nonce"] and a["ct"] != b["ct"]
    assert a["public"] == b["public"]


def test_save_never_overwrites_unless_asked(tmp_path):
    path = tmp_path / "voter.json"
    ALICE.save(path, PASSWORD, scrypt_n=FAST)
    before = path.read_bytes()
    with pytest.raises(StorageError, match="refusing to overwrite"):
        VOTERS[1].save(path, PASSWORD, scrypt_n=FAST)
    with pytest.raises(StorageError):
        ALICE.save(path, PASSWORD, scrypt_n=FAST)
    assert path.read_bytes() == before and VoterKey.load(path, PASSWORD) == ALICE
    # A file that is not a key file at all is kept just the same.
    other = tmp_path / "notes.txt"
    other.write_text("keep me")
    with pytest.raises(StorageError):
        ALICE.save(other, PASSWORD, scrypt_n=FAST)
    assert other.read_text() == "keep me"
    VOTERS[1].save(path, PASSWORD, overwrite=True, scrypt_n=FAST)
    assert VoterKey.load(path, PASSWORD) == VOTERS[1]
    with pytest.raises(TypeError):
        ALICE.save(path, PASSWORD, True)  # type: ignore[misc]  # overwrite is keyword-only


def test_save_rejects_bad_arguments(tmp_path):
    for password in ("", None, b"bytes", 5):
        with pytest.raises(CryptoError):
            ALICE.save(tmp_path / "k.json", password, scrypt_n=FAST)  # type: ignore[arg-type]
    for scrypt_n in (0, 512, 1000, 2**21, True, "1024"):
        with pytest.raises(CryptoError):
            ALICE.save(tmp_path / "k.json", PASSWORD, scrypt_n=scrypt_n)  # type: ignore[arg-type]
    for path in ("", None, 5):
        with pytest.raises(StorageError):
            ALICE.save(path, PASSWORD, scrypt_n=FAST)  # type: ignore[arg-type]
    with pytest.raises(StorageError):
        ALICE.save(tmp_path / "no-such-directory" / "k.json", PASSWORD, scrypt_n=FAST)
    assert list(tmp_path.iterdir()) == []


def test_load_rejects_the_wrong_password(tmp_path):
    path = tmp_path / "voter.json"
    ALICE.save(path, PASSWORD, scrypt_n=FAST)
    for password in (PASSWORD + " ", PASSWORD.upper(), "x", PASSWORD[:-1]):
        with pytest.raises(CryptoError, match=keystore.DECRYPT_FAILED):
            VoterKey.load(path, password)
    for password in ("", None, 5):
        with pytest.raises(CryptoError):
            VoterKey.load(path, password)  # type: ignore[arg-type]


def test_load_rejects_missing_and_malformed_files(tmp_path):
    with pytest.raises(StorageError):
        VoterKey.load(tmp_path / "missing.json", PASSWORD)
    with pytest.raises(StorageError):
        VoterKey.load(tmp_path, PASSWORD)  # a directory
    for name, content in (
        ("empty.json", b""),
        ("text.json", b"not json"),
        ("list.json", b"[]"),
        ("plain.json", canonical_bytes({"secret": scalar_to_bytes(ALICE.secret).hex()})),
    ):
        path = tmp_path / name
        path.write_bytes(content)
        with pytest.raises((StorageError, CryptoError)):
            VoterKey.load(path, PASSWORD)


def test_load_detects_every_modified_field(tmp_path):
    path = tmp_path / "voter.json"
    ALICE.save(path, PASSWORD, scrypt_n=FAST)
    original = json.loads(path.read_text())
    other_hex = VOTERS[1].public.to_hex()

    def flip(text: str) -> str:
        return ("1" if text[0] != "1" else "2") + text[1:]

    changes: dict[str, Any] = {
        "ct": flip(original["ct"]),
        "nonce": flip(original["nonce"]),
        "salt": flip(original["salt"]),
        "public": other_hex,
        "kind": "validator",
        "n": FAST * 2,
    }
    for field, value in changes.items():
        target = tmp_path / f"changed-{field}.json"
        target.write_bytes(canonical_bytes({**original, field: value}))
        with pytest.raises(CryptoError, match=keystore.DECRYPT_FAILED):
            VoterKey.load(target, PASSWORD)
    # Truncating the ciphertext or dropping a field does not load either.
    for name, obj in (
        ("short.json", {**original, "ct": original["ct"][:-2]}),
        ("dropped.json", {k: v for k, v in original.items() if k != "public"}),
        ("extra.json", {**original, "secret": "00"}),
    ):
        target = tmp_path / name
        target.write_bytes(canonical_bytes(obj))
        with pytest.raises((StorageError, CryptoError)):
            VoterKey.load(target, PASSWORD)


def _write_keyfile(path: Any, secret: bytes, kind: str, public: str) -> None:
    obj = keystore.encrypt_key(secret, PASSWORD, kind=kind, public=public, scrypt_n=FAST)
    keystore.save_keyfile(path, obj)


def test_load_refuses_key_files_that_are_not_voter_keys(tmp_path):
    """Well-formed, correctly encrypted files, made with the right password, that hold something else."""
    raw = scalar_to_bytes(ALICE.secret)
    public = ALICE.public.to_hex()
    cases: dict[str, tuple[bytes, str, str, str]] = {
        "validator": (raw, "validator", public, "does not hold a voter key"),
        "trustee": (raw, "trustee", public, "does not hold a voter key"),
        "capitalised": (raw, "Voter", public, "does not hold a voter key"),
        "other-public": (raw, "voter", VOTERS[1].public.to_hex(), "does not match"),
        "no-public": (raw, "voter", "", "does not match"),
        "upper-public": (raw, "voter", public.upper(), "does not match"),
        "short": (raw[1:], "voter", public, "valid voter key"),
        "long": (b"\x00" + raw, "voter", public, "valid voter key"),
        "zero": (bytes(32), "voter", public, "valid voter key"),
        "order": (N.to_bytes(32, "big"), "voter", public, "valid voter key"),
        "all-ones": (b"\xff" * 32, "voter", public, "valid voter key"),
        "ed25519-seed": (bytes([7]) * 31, "voter", public, "valid voter key"),
    }
    for name, (secret, kind, label, message) in cases.items():
        path = tmp_path / f"{name}.json"
        _write_keyfile(path, secret, kind, label)
        with pytest.raises(CryptoError, match=message):
            VoterKey.load(path, PASSWORD)
    good = tmp_path / "good.json"
    _write_keyfile(good, raw, "voter", public)
    assert VoterKey.load(good, PASSWORD) == ALICE


# -- casting ---------------------------------------------------------------------------------------------------


def test_cast_ballot_picks_the_mode():
    ranked_rings = assign_rings(EID, ROLL, RANKED.ring_size)
    ranked = cast_ballot(RANKED, ELECTION_KEY, ranked_rings, ALICE, (2, 0, 1))
    assert type(ranked) is RankedBallot
    assert verify_ranked_ballot(RANKED, ELECTION_KEY, ranked_rings[ranked.ring_index], ranked) is True
    assert ranked.key_image == ALICE.key_image(EID)
    shared = kem.shared_point(ELECTION_SECRET, ranked.box)
    assert open_ranked_ballot(RANKED, ELECTION_KEY, ranked, shared) == (2, 0, 1)

    pairwise_rings = assign_rings(OTHER_EID, ROLL, PAIRWISE.ring_size)
    pairwise = cast_ballot(PAIRWISE, ELECTION_KEY, pairwise_rings, ALICE, [2, 0, 1])
    assert type(pairwise) is PairwiseBallot
    assert verify_pairwise_ballot(PAIRWISE, ELECTION_KEY, pairwise_rings[pairwise.ring_index], pairwise) is True
    assert pairwise.key_image == ALICE.key_image(OTHER_EID)
    bits = tuple(elgamal.decrypt(ELECTION_SECRET, ct, 1) for ct in pairwise.ciphertexts)
    assert bits == ranking_bits((2, 0, 1), 3)
    assert ranked.key_image != pairwise.key_image, "two elections, two unlinkable nullifiers"


def test_cast_ballot_rejects_bad_arguments():
    rings = assign_rings(EID, ROLL, RANKED.ring_size)
    for voter in (ALICE.secret, None, "voter", ALICE.public, scalar_to_bytes(ALICE.secret)):
        with pytest.raises(ValidationError, match="not a voter key"):
            cast_ballot(RANKED, ELECTION_KEY, rings, voter, (0, 1, 2))  # type: ignore[arg-type]
    for config in (None, "config", RANKED.to_obj()):
        with pytest.raises(ValidationError, match="not an election definition"):
            cast_ballot(config, ELECTION_KEY, rings, ALICE, (0, 1, 2))  # type: ignore[arg-type]
    for config in (
        make_config(ballot_mode="approval"),
        make_config(threshold=0),
        make_config(ballot_mode="pairwise"),  # condorcet_irv needs the rankings
    ):
        with pytest.raises(ValidationError):
            cast_ballot(config, ELECTION_KEY, rings, ALICE, (0, 1, 2))
    # What the mode's own function refuses is refused here too.
    for ranking in ((0, 1), (0, 1, 1), (0, 1, 3), None):
        with pytest.raises(ValidationError):
            cast_ballot(RANKED, ELECTION_KEY, rings, ALICE, ranking)  # type: ignore[arg-type]
    stranger = VoterKey(hash_to_scalar("test/voter/key", b"stranger"))
    with pytest.raises(ValidationError, match="not on the voter roll"):
        cast_ballot(RANKED, ELECTION_KEY, rings, stranger, (0, 1, 2))
    truncating = make_config(allow_truncation=True)
    truncated = cast_ballot(
        truncating, ELECTION_KEY, assign_rings(truncating.election_id, ROLL, 3), ALICE, (1,)
    )
    assert isinstance(truncated, RankedBallot)


@pytest.mark.parametrize("config", [RANKED, PAIRWISE], ids=["encrypted_ranking", "pairwise"])
def test_the_whole_life_of_a_voter_key(tmp_path, config):
    """Generate, store, register, get a ring, cast, and find one's own ballot again."""
    election_id = config.election_id
    voters = [VoterKey.generate() for _ in range(5)]
    me = voters[2]
    path = tmp_path / "me.json"
    me.save(path, PASSWORD, scrypt_n=FAST)

    # Registration: the registrar checks each proof of possession before enrolling a key.
    entries = [
        RollEntry.from_obj(canonical_loads(canonical_bytes(voter.registration(election_id).to_obj())))
        for voter in voters
    ]
    assert all(verify_possession(entry.public, entry.proof, election_id) for entry in entries)
    rings = assign_rings(election_id, [entry.public for entry in entries], config.ring_size)
    assert sorted(len(ring) for ring in rings) == [2, 3]

    # Voting day: the key comes back from disk.
    me = VoterKey.load(path, PASSWORD)
    casters = voters[:4] + [me]  # the last ballot is a second try by voters[2]: same image
    rankings = [(1, 2, 0)] * 4 + [(0, 2, 1)]
    ballots = [
        cast_ballot(config, ELECTION_KEY, rings, voter, ranking) for voter, ranking in zip(casters, rankings)
    ]
    decoded = [
        type(ballot).from_obj(canonical_loads(canonical_bytes(ballot.to_obj())), config) for ballot in ballots
    ]
    verify = verify_ranked_ballot if config is RANKED else verify_pairwise_ballot
    for voter, ballot in zip(casters, decoded):
        assert ballot.ring_index == ring_of(rings, voter.public)
        assert verify(config, ELECTION_KEY, rings[ballot.ring_index], ballot) is True  # type: ignore[arg-type]
        assert verify(config, ELECTION_KEY, rings[1 - ballot.ring_index], ballot) is False  # type: ignore[arg-type]

    # Afterwards the voter recognises their ballots; nobody else's key image matches.
    mine = [ballot for ballot in decoded if ballot.key_image == me.key_image(election_id)]
    assert mine == [decoded[2], decoded[4]]
    images = [ballot.key_image for ballot in decoded]
    assert len(set(images)) == 4 and images.count(me.key_image(election_id)) == 2
