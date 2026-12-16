import pytest

from medivote.crypto.group import G, INFINITY, N, hash_to_point, random_scalar
from medivote.crypto.sigma import (
    SigmaProof,
    dleq_prove,
    dleq_verify,
    schnorr_prove,
    schnorr_verify,
)
from medivote.errors import CryptoError

H = hash_to_point("test/sigma")


def test_schnorr_accepts_honest_and_rejects_everything_else():
    x = random_scalar()
    y = G * x
    proof = schnorr_prove(x, b"ctx")
    assert schnorr_verify(y, proof, b"ctx")
    assert not schnorr_verify(y, proof, b"other")
    assert not schnorr_verify(G * random_scalar(), proof, b"ctx")
    assert not schnorr_verify(y, SigmaProof(proof.c, (proof.s + 1) % N), b"ctx")
    assert not schnorr_verify(y, SigmaProof((proof.c + 1) % N, proof.s), b"ctx")
    assert not schnorr_verify(y, proof, b"ctx", base=H)
    assert not schnorr_verify(INFINITY, proof, b"ctx")
    assert not schnorr_verify(y, SigmaProof(proof.c + N, proof.s), b"ctx")
    assert not schnorr_verify(y, SigmaProof(proof.c, -1), b"ctx")


def test_schnorr_other_base():
    x = random_scalar()
    proof = schnorr_prove(x, b"c", base=H)
    assert schnorr_verify(H * x, proof, b"c", base=H)
    assert not schnorr_verify(G * x, proof, b"c")


def test_schnorr_proofs_are_randomised():
    x = random_scalar()
    assert schnorr_prove(x, b"c") != schnorr_prove(x, b"c")


def test_prove_rejects_bad_witness():
    with pytest.raises(CryptoError):
        schnorr_prove(0, b"c")
    with pytest.raises(CryptoError):
        schnorr_prove(N, b"c")
    with pytest.raises(CryptoError):
        dleq_prove(0, G, H, b"c")
    with pytest.raises(CryptoError):
        dleq_prove(5, G, INFINITY, b"c")


def test_dleq_accepts_honest_and_rejects_everything_else():
    x = random_scalar()
    y1, y2 = G * x, H * x
    proof = dleq_prove(x, G, H, b"ctx")
    assert dleq_verify(G, y1, H, y2, proof, b"ctx")
    assert not dleq_verify(G, y1, H, y2, proof, b"ctx2")
    assert not dleq_verify(G, y1, H, H * (x + 1), proof, b"ctx")
    assert not dleq_verify(G, G * (x + 1), H, y2, proof, b"ctx")
    assert not dleq_verify(H, y1, G, y2, proof, b"ctx")
    assert not dleq_verify(G, y1, H, y2, SigmaProof(proof.c, (proof.s + 1) % N), b"ctx")
    assert not dleq_verify(G, y1, H, INFINITY, proof, b"ctx")


def test_dleq_cannot_prove_unequal_logs():
    x, z = random_scalar(), random_scalar()
    proof = dleq_prove(x, G, H, b"ctx")
    assert not dleq_verify(G, G * x, H, H * z, proof, b"ctx")


def test_proof_serialisation_roundtrip_and_strictness():
    proof = schnorr_prove(random_scalar(), b"c")
    assert SigmaProof.from_dict(proof.to_dict()) == proof
    for bad in [None, {}, {"c": "00"}, {**proof.to_dict(), "x": "1"},
                {"c": proof.to_dict()["c"].upper(), "s": proof.to_dict()["s"]},
                {"c": "ff" * 32, "s": proof.to_dict()["s"]}]:
        with pytest.raises(CryptoError):
            SigmaProof.from_dict(bad)


def test_bool_is_not_a_scalar_in_a_proof():
    from medivote.crypto.group import base_mul, random_scalar
    from medivote.crypto.sigma import SigmaProof, schnorr_prove, schnorr_verify

    x = random_scalar()
    proof = schnorr_prove(x, b"ctx")
    assert schnorr_verify(base_mul(x), proof, b"ctx")
    assert schnorr_verify(base_mul(x), SigmaProof(proof.c, True), b"ctx") is False  # type: ignore[arg-type]
    assert schnorr_verify(base_mul(x), SigmaProof(False, proof.s), b"ctx") is False  # type: ignore[arg-type]
