"""The memory of verified decryption batches changes how long verification takes and nothing else.

``verify_batch`` remembers, by digest, every claim it has verified, so that a chain that verifies a
batch again each time the batch helps to decide a position pays for the proof once.  A wrong entry in
that memory would be a forged decryption, so these tests attack the memory itself: after a valid
batch is remembered, every other claim, however close, must still be refused.
"""

from __future__ import annotations

import threading
from dataclasses import replace

import pytest

from medivote.crypto.group import G, N, base_mul, hash_to_point
from medivote.crypto.sigma import SigmaProof
from medivote.protocol import decryption
from medivote.protocol.decryption import DecryptionBatch, make_batch, verify_batch

EID = bytes(range(32))
OTHER_EID = bytes(range(1, 33))
BASES = [hash_to_point("test/decryption-memory/base", bytes([k])) for k in range(5)]
SHARE = 0x1234567890ABCDEF1234567890ABCDEF
OTHER_SHARE = SHARE + 1
KEY = base_mul(SHARE)
OTHER_KEY = base_mul(OTHER_SHARE)


@pytest.fixture(autouse=True)
def empty_memory():
    decryption.forget_verified()
    yield
    decryption.forget_verified()


@pytest.fixture
def proofs(monkeypatch):
    """Count the expensive proof checks."""
    calls = []
    real = decryption._check_proof

    def counting(*args):
        calls.append(1)
        return real(*args)

    monkeypatch.setattr(decryption, "_check_proof", counting)
    return calls


def test_a_batch_is_proved_once_and_recognised_afterwards(proofs):
    batch = make_batch(EID, 2, SHARE, 3, BASES)
    assert verify_batch(EID, KEY, BASES, batch)
    assert len(proofs) == 1
    for _ in range(5):
        assert verify_batch(EID, KEY, BASES, batch)
        assert verify_batch(EID, KEY, tuple(BASES), DecryptionBatch.from_obj(batch.to_obj()))  # an equal copy
    assert len(proofs) == 1


def test_nothing_but_the_identical_claim_is_recognised(proofs):
    batch = make_batch(EID, 2, SHARE, 3, BASES)
    assert verify_batch(EID, KEY, BASES, batch)
    other = make_batch(EID, 2, OTHER_SHARE, 3, BASES)
    variants = {
        "another election": (OTHER_EID, KEY, BASES, batch),
        "a shorter election id": (EID[:31], KEY, BASES, batch),
        "another key": (EID, OTHER_KEY, BASES, batch),
        "another trustee": (EID, KEY, BASES, replace(batch, trustee=3)),
        "another offset": (EID, KEY, BASES, replace(batch, first_position=4)),
        "bases in another order": (EID, KEY, [BASES[1], BASES[0], *BASES[2:]], batch),
        "one other base": (EID, KEY, [*BASES[:4], G], batch),
        "points in another order": (EID, KEY, BASES, replace(batch, points=(batch.points[1], batch.points[0], *batch.points[2:]))),
        "one other point": (EID, KEY, BASES, replace(batch, points=(*batch.points[:4], other.points[4]))),
        "a shorter batch": (EID, KEY, BASES[:4], replace(batch, points=batch.points[:4])),
        "another response": (EID, KEY, BASES, replace(batch, proof=SigmaProof(batch.proof.c, (batch.proof.s + 1) % N))),
        "another challenge": (EID, KEY, BASES, replace(batch, proof=SigmaProof((batch.proof.c + 1) % N, batch.proof.s))),
        "another proof for the same points": (EID, KEY, BASES, replace(batch, proof=other.proof)),
    }
    for name, arguments in variants.items():
        before = len(proofs)
        assert not verify_batch(*arguments), name
        assert len(proofs) == before + 1, f"{name}: refused or accepted without checking the proof"
        assert not verify_batch(*arguments), f"{name}: a refusal must not be remembered as a success"
    assert verify_batch(EID, KEY, BASES, batch)  # and the real one is still recognised


def test_malformed_input_is_refused_before_the_memory_is_asked(proofs):
    batch = make_batch(EID, 2, SHARE, 3, BASES)
    assert verify_batch(EID, KEY, BASES, batch)
    assert not verify_batch(EID, KEY, BASES, batch.to_obj())  # not a batch at all
    assert not verify_batch(EID, KEY, BASES + [G], batch)  # one base too many
    assert not verify_batch(EID, KEY, BASES, replace(batch, proof=SigmaProof(True, batch.proof.s)))
    assert not verify_batch(EID, KEY, BASES, replace(batch, proof=(batch.proof.c, batch.proof.s)))
    assert not verify_batch(EID, KEY, BASES, replace(batch, proof=SigmaProof(batch.proof.c + N, batch.proof.s)))
    assert len(proofs) == 1


def test_the_memory_is_bounded_and_forgetting_only_costs_time(proofs, monkeypatch):
    monkeypatch.setattr(decryption, "VERIFIED_MEMORY", 3)
    batches = [make_batch(EID, 2, SHARE, first, BASES[:2]) for first in range(5)]
    for batch in batches:
        assert verify_batch(EID, KEY, BASES[:2], batch)
    assert len(decryption._verified) == 3 and len(proofs) == 5
    assert verify_batch(EID, KEY, BASES[:2], batches[4]) and len(proofs) == 5  # still remembered
    assert verify_batch(EID, KEY, BASES[:2], batches[0]) and len(proofs) == 6  # forgotten: proved again
    assert len(decryption._verified) == 3


def test_a_claim_in_use_is_the_last_to_be_forgotten(proofs, monkeypatch):
    monkeypatch.setattr(decryption, "VERIFIED_MEMORY", 3)
    large = make_batch(EID, 1, SHARE, 0, BASES)
    assert verify_batch(EID, KEY, BASES, large)
    for first in range(20):  # many small batches, each followed by another look at the large one
        small = make_batch(EID, 2, OTHER_SHARE, first, BASES[:1])
        assert verify_batch(EID, OTHER_KEY, BASES[:1], small)
        assert verify_batch(EID, KEY, BASES, large)
    assert len(proofs) == 21  # the large batch was proved once


def test_forgetting_everything_changes_no_answer(proofs):
    good = make_batch(EID, 2, SHARE, 3, BASES)
    bad = replace(good, trustee=3)
    for _ in range(3):
        assert verify_batch(EID, KEY, BASES, good) and not verify_batch(EID, KEY, BASES, bad)
        decryption.forget_verified()
    assert len(proofs) == 6


def test_many_threads_verifying_at_once_agree(monkeypatch):
    monkeypatch.setattr(decryption, "VERIFIED_MEMORY", 4)
    batches = [make_batch(EID, 2, SHARE, first, BASES[:2]) for first in range(8)]
    wrong = [replace(batch, trustee=3) for batch in batches]
    failures = []

    def work():
        try:
            for _ in range(6):
                for batch, forged in zip(batches, wrong):
                    if not verify_batch(EID, KEY, BASES[:2], batch) or verify_batch(EID, KEY, BASES[:2], forged):
                        failures.append(batch.first_position)
        except BaseException as exc:
            failures.append(exc)

    threads = [threading.Thread(target=work, daemon=True) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert not any(thread.is_alive() for thread in threads)
    assert not failures
    assert len(decryption._verified) <= 4
