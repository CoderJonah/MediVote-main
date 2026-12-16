import hashlib
import hmac
import random
import secrets

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import kem
from medivote.crypto.group import G, INFINITY, N, Point, random_scalar
from medivote.crypto.kem import (
    MAX_PLAINTEXT_BYTES,
    SealedBox,
    open_box,
    open_with_shared_point,
    pad,
    seal,
    shared_point,
    unpad,
    verify_box,
)
from medivote.crypto.sigma import SigmaProof, dleq_prove, dleq_verify, schnorr_prove, schnorr_verify
from medivote.errors import CryptoError, InvalidPoint, InvalidProof

CTX = b"election-1/ballot/key-image-01"
MSG = b"ranking: 3,1,2"


def _keypair():
    k = random_scalar()
    return k, G * k


def _hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 (RFC 5869) for one 32-byte block, written out independently."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def _spec_key(shared: Point, ephemeral: Point, recipient: Point, context: bytes) -> bytes:
    salt = tagged_hash("medivote/kem/salt", ephemeral.to_bytes(), recipient.to_bytes(), context)
    return _hkdf(shared.to_bytes(), salt, b"medivote/kem/key")


def _spec_aad(ephemeral: Point, recipient: Point, context: bytes) -> bytes:
    return tagged_hash("medivote/kem/aad", ephemeral.to_bytes(), recipient.to_bytes(), context)


def _forge(recipient: Point, context: bytes, ciphertext: bytes, r: int | None = None) -> SealedBox:
    """A box from a dishonest sealer: the proof is genuine (they know r), the ciphertext is theirs."""
    r = r or random_scalar()
    return SealedBox(G * r, ciphertext, schnorr_prove(r, kem._pok_context(recipient, context, ciphertext)))


def _assert_rejected(secret: int, recipient: Point, box: SealedBox, context: bytes = CTX) -> None:
    assert verify_box(recipient, box, context) is False
    with pytest.raises(InvalidProof):
        open_box(secret, box, context)
    with pytest.raises(InvalidProof):
        open_with_shared_point(recipient, G * 7, box, context)


# -- honest path ---------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 1000])
def test_round_trip(size):
    k, K = _keypair()
    message = secrets.token_bytes(size)
    box = seal(K, message, CTX)
    assert isinstance(box.ciphertext, bytes) and len(box.ciphertext) == size + 16
    assert verify_box(K, box, CTX) is True
    assert open_box(k, box, CTX) == message


def test_open_via_secret_and_via_shared_point_agree():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    shared = shared_point(k, box)
    assert shared == box.ephemeral * k and not shared.is_infinity
    assert open_with_shared_point(K, shared, box, CTX) == open_box(k, box, CTX) == MSG


def test_sealing_is_randomised_and_hides_the_plaintext():
    _, K = _keypair()
    message = b"the same ballot " * 8
    a, b = seal(K, message, CTX), seal(K, message, CTX)
    assert a.ephemeral != b.ephemeral and a.ciphertext != b.ciphertext and a.proof != b.proof
    assert message[:16] not in a.ciphertext


def test_construction_matches_the_specification():
    """Decrypt with independently written HKDF / AES-GCM: pins salt, info, aad, nonce and proof binding."""
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    shared = box.ephemeral * k
    key = _spec_key(shared, box.ephemeral, K, CTX)
    assert AESGCM(key).decrypt(bytes(12), box.ciphertext, _spec_aad(box.ephemeral, K, CTX)) == MSG
    pok_context = tagged_hash("medivote/kem/pok", K.to_bytes(), CTX, box.ciphertext)
    assert schnorr_verify(box.ephemeral, box.proof, pok_context)
    # and the other direction: a box built from the specification alone opens
    r = random_scalar()
    R = G * r
    ct = AESGCM(_spec_key(K * r, R, K, CTX)).encrypt(bytes(12), MSG, _spec_aad(R, K, CTX))
    built = SealedBox(R, ct, schnorr_prove(r, tagged_hash("medivote/kem/pok", K.to_bytes(), CTX, ct)))
    assert verify_box(K, built, CTX) and open_box(k, built, CTX) == MSG


def test_threshold_style_opening_from_combined_shares():
    """Trustees holding additive shares of k each publish share * R; the sum opens the box."""
    a, b, c = random_scalar(), random_scalar(), random_scalar()
    K = G * ((a + b + c) % N)
    box = seal(K, MSG, CTX)
    assert verify_box(K, box, CTX)
    combined = shared_point(a, box) + shared_point(b, box) + shared_point(c, box)
    assert open_with_shared_point(K, combined, box, CTX) == MSG
    with pytest.raises(CryptoError):
        open_with_shared_point(K, shared_point(a, box) + shared_point(b, box), box, CTX)


def test_complaint_flow_reveals_shared_point_with_dleq_proof():
    """DKG complaint: the recipient reveals S with a DLEQ proof and anyone can open the box."""
    k, K = _keypair()
    honest = seal(K, b"\x01" * 32, b"dkg/dealer-2/recipient-5")
    S = shared_point(k, honest)
    proof = dleq_prove(k, G, honest.ephemeral, b"complaint")
    assert dleq_verify(G, K, honest.ephemeral, S, proof, b"complaint")
    assert open_with_shared_point(K, S, honest, b"dkg/dealer-2/recipient-5") == b"\x01" * 32

    # a dealer who knows r but encrypts garbage: the box verifies, and opening is a clean failure
    cheat = _forge(K, b"dkg/dealer-3/recipient-5", secrets.token_bytes(48))
    assert verify_box(K, cheat, b"dkg/dealer-3/recipient-5")
    with pytest.raises(CryptoError) as info:
        open_with_shared_point(K, shared_point(k, cheat), cheat, b"dkg/dealer-3/recipient-5")
    assert not isinstance(info.value, InvalidProof)
    with pytest.raises(CryptoError) as info:
        open_box(k, cheat, b"dkg/dealer-3/recipient-5")
    assert not isinstance(info.value, InvalidProof)


# -- wrong keys, contexts and recipients ------------------------------------------


def test_wrong_secret_fails():
    k, K = _keypair()
    other, _ = _keypair()
    box = seal(K, MSG, CTX)
    with pytest.raises(CryptoError):
        open_box(other, box, CTX)
    with pytest.raises(CryptoError):
        open_box((k + 1) % N, box, CTX)


def test_wrong_context_fails():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for context in (b"", CTX + b"\x00", CTX[:-1], b"election-2/ballot/key-image-01"):
        _assert_rejected(k, K, box, context)
        with pytest.raises(InvalidProof):
            open_with_shared_point(K, shared_point(k, box), box, context)


def test_wrong_recipient_fails():
    k, K = _keypair()
    k2, K2 = _keypair()
    box = seal(K, MSG, CTX)
    assert verify_box(K2, box, CTX) is False
    with pytest.raises(InvalidProof):
        open_with_shared_point(K2, shared_point(k, box), box, CTX)
    with pytest.raises(InvalidProof):
        open_with_shared_point(K2, shared_point(k2, box), box, CTX)
    with pytest.raises(InvalidProof):
        open_box(k2, box, CTX)


def test_wrong_shared_point_fails_authentication_not_verification():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for shared in (G * random_scalar(), -shared_point(k, box), box.ephemeral, K):
        with pytest.raises(CryptoError) as info:
            open_with_shared_point(K, shared, box, CTX)
        assert not isinstance(info.value, InvalidProof)
    for bad in (INFINITY, None, shared_point(k, box).to_bytes()):
        with pytest.raises(CryptoError):
            open_with_shared_point(K, bad, box, CTX)


# -- tampering -----------------------------------------------------------------


def test_tampered_ephemeral_fails():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for ephemeral in (G * random_scalar(), -box.ephemeral, box.ephemeral + G, K, G):
        _assert_rejected(k, K, SealedBox(ephemeral, box.ciphertext, box.proof))


def test_every_ciphertext_bit_flip_fails():
    k, K = _keypair()
    box = seal(K, b"abcd", CTX)
    assert len(box.ciphertext) == 20
    for index in range(len(box.ciphertext)):
        for bit in range(8):
            flipped = bytearray(box.ciphertext)
            flipped[index] ^= 1 << bit
            assert verify_box(K, SealedBox(box.ephemeral, bytes(flipped), box.proof), CTX) is False
    for index in (0, 3, 4, 19):  # data, last data byte, first and last tag byte
        flipped = bytearray(box.ciphertext)
        flipped[index] ^= 0x80
        _assert_rejected(k, K, SealedBox(box.ephemeral, bytes(flipped), box.proof))


def test_truncated_or_extended_ciphertext_fails():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for ciphertext in (box.ciphertext[:-1], box.ciphertext[1:], box.ciphertext + b"\x00", box.ciphertext[:16], b""):
        _assert_rejected(k, K, SealedBox(box.ephemeral, ciphertext, box.proof))


def test_tampered_proof_fails():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    c, s = box.proof.c, box.proof.s
    other = seal(K, MSG, CTX).proof
    for proof in (
        SigmaProof((c + 1) % N, s),
        SigmaProof(c, (s + 1) % N),
        SigmaProof(c ^ 1, s),
        SigmaProof(c, s ^ (1 << 255) if s ^ (1 << 255) < N else s ^ 2),
        SigmaProof(s, c),
        SigmaProof(c, (N - s) % N),
        SigmaProof(0, 0),
        other,
        schnorr_prove(k, kem._pok_context(K, CTX, box.ciphertext)),  # knows k, not r
    ):
        _assert_rejected(k, K, SealedBox(box.ephemeral, box.ciphertext, proof))
    assert open_box(k, box, CTX) == MSG  # the untouched box still opens


def test_box_copied_under_another_context_fails_verify_box():
    k, K = _keypair()
    box = seal(K, MSG, b"election-1/key-image-aa")
    assert verify_box(K, box, b"election-1/key-image-aa")
    copied = SealedBox.from_obj(box.to_obj())  # an attacker replays the same bytes for their own slot
    _assert_rejected(k, K, copied, b"election-1/key-image-bb")
    _assert_rejected(k, K, copied, b"election-2/key-image-aa")


def test_ciphertext_replaced_by_another_boxes_ciphertext_fails():
    k, K = _keypair()
    a, b = seal(K, b"first message!", CTX), seal(K, b"second message", CTX)
    assert len(a.ciphertext) == len(b.ciphertext)
    _assert_rejected(k, K, SealedBox(a.ephemeral, b.ciphertext, a.proof))
    _assert_rejected(k, K, SealedBox(a.ephemeral, b.ciphertext, b.proof))
    _assert_rejected(k, K, SealedBox(b.ephemeral, a.ciphertext, a.proof))
    _assert_rejected(k, K, SealedBox(a.ephemeral, a.ciphertext, b.proof))


def test_rewrapping_a_ciphertext_with_a_fresh_ephemeral_never_decrypts():
    """An attacker can prove knowledge of their own r' for someone else's ciphertext; it must not open."""
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    rewrapped = _forge(K, CTX, box.ciphertext)
    assert verify_box(K, rewrapped, CTX)  # publicly fine ...
    with pytest.raises(CryptoError) as info:  # ... but it authenticates under a different key
        open_box(k, rewrapped, CTX)
    assert not isinstance(info.value, InvalidProof)
    with pytest.raises(CryptoError):
        open_with_shared_point(K, shared_point(k, rewrapped), rewrapped, CTX)


def test_open_never_returns_data_that_fails_authentication():
    """Valid proofs over ciphertexts made with the wrong aad, nonce, salt context or key."""
    k, K = _keypair()
    r = random_scalar()
    R = G * r
    key = _spec_key(K * r, R, K, CTX)
    aad = _spec_aad(R, K, CTX)
    good = AESGCM(key).encrypt(bytes(12), MSG, aad)
    assert open_box(k, _forge(K, CTX, good, r), CTX) == MSG
    wrong = [
        AESGCM(key).encrypt(bytes(12), MSG, b""),  # no associated data
        AESGCM(key).encrypt(bytes(12), MSG, _spec_aad(R, K, b"other")),  # aad of another context
        AESGCM(key).encrypt(bytes(11) + b"\x01", MSG, aad),  # another nonce
        AESGCM(_spec_key(K * r, R, K, b"other")).encrypt(bytes(12), MSG, aad),  # key salted with another context
        AESGCM(_hkdf((K * r).to_bytes(), b"", b"medivote/kem/key")).encrypt(bytes(12), MSG, aad),  # unsalted key
        AESGCM(bytes(32)).encrypt(bytes(12), MSG, aad),
        good[:-16] + bytes(16),
        secrets.token_bytes(len(good)),
    ]
    for ciphertext in wrong:
        box = _forge(K, CTX, ciphertext, r)
        assert verify_box(K, box, CTX)
        with pytest.raises(CryptoError):
            open_box(k, box, CTX)
        with pytest.raises(CryptoError):
            open_with_shared_point(K, K * r, box, CTX)


# -- verify_box on hostile input ---------------------------------------------------


def test_verify_box_enforces_ciphertext_size_even_with_a_genuine_proof():
    _, K = _keypair()
    assert verify_box(K, _forge(K, CTX, bytes(16)), CTX)
    assert verify_box(K, _forge(K, CTX, bytes(15)), CTX) is False
    assert verify_box(K, _forge(K, CTX, b""), CTX) is False
    assert verify_box(K, _forge(K, CTX, bytes(MAX_PLAINTEXT_BYTES + 16)), CTX)
    assert verify_box(K, _forge(K, CTX, bytes(MAX_PLAINTEXT_BYTES + 17)), CTX) is False


def test_verify_box_returns_false_and_never_raises():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    c, s = box.proof.c, box.proof.s
    hostile_proofs = [
        SigmaProof(0, 0), SigmaProof(0, s), SigmaProof(c, 0), SigmaProof(N, s), SigmaProof(c, N),
        SigmaProof(c + N, s), SigmaProof(c, s + N), SigmaProof(-1, s), SigmaProof(c, -s), SigmaProof(2**300, 2**300),
        SigmaProof(True, s), SigmaProof(c, False), SigmaProof(None, s), SigmaProof(b"c", "s"),  # type: ignore[arg-type]
    ]
    for proof in hostile_proofs:
        assert verify_box(K, SealedBox(box.ephemeral, box.ciphertext, proof), CTX) is False
    assert verify_box(K, SealedBox(INFINITY, box.ciphertext, box.proof), CTX) is False
    assert verify_box(INFINITY, box, CTX) is False
    for bad_box in (None, box.to_obj(), (box.ephemeral, box.ciphertext, box.proof), b"box"):
        assert verify_box(K, bad_box, CTX) is False  # type: ignore[arg-type]
    for ephemeral in (None, box.ephemeral.to_bytes(), box.ephemeral.to_hex(), 5):
        assert verify_box(K, SealedBox(ephemeral, box.ciphertext, box.proof), CTX) is False  # type: ignore[arg-type]
    for ciphertext in (None, box.ciphertext.hex(), bytearray(box.ciphertext), [1, 2, 3]):
        assert verify_box(K, SealedBox(box.ephemeral, ciphertext, box.proof), CTX) is False  # type: ignore[arg-type]
    for proof in (None, (c, s), box.proof.to_dict()):
        assert verify_box(K, SealedBox(box.ephemeral, box.ciphertext, proof), CTX) is False  # type: ignore[arg-type]
    for recipient in (None, K.to_bytes(), K.to_hex(), k):
        assert verify_box(recipient, box, CTX) is False  # type: ignore[arg-type]
    for context in (None, "election", 5, [CTX]):
        assert verify_box(K, box, context) is False  # type: ignore[arg-type]
    assert verify_box(K, box, bytearray(CTX)) is True


def test_a_box_cannot_be_a_trivial_function_of_the_recipient_key():
    """Ephemeral points with a known relation to K but no known discrete log are useless."""
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for ephemeral in (K, -K, K + G):
        _assert_rejected(k, K, SealedBox(ephemeral, box.ciphertext, box.proof))


# -- argument checking ---------------------------------------------------------


def test_seal_rejects_bad_arguments():
    _, K = _keypair()
    for recipient in (INFINITY, None, K.to_bytes(), K.to_hex(), 5):
        with pytest.raises(CryptoError):
            seal(recipient, MSG, CTX)  # type: ignore[arg-type]
    for plaintext in (None, "text", 5, [1, 2]):
        with pytest.raises(CryptoError):
            seal(K, plaintext, CTX)  # type: ignore[arg-type]
    for context in (None, "ctx", 5):
        with pytest.raises(CryptoError):
            seal(K, MSG, context)  # type: ignore[arg-type]


def test_seal_accepts_bytearray_arguments():
    k, K = _keypair()
    box = seal(K, bytearray(MSG), bytearray(CTX))
    assert open_box(k, box, CTX) == MSG and open_box(k, box, bytearray(CTX)) == MSG


def test_secret_must_be_a_nonzero_scalar():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for bad in (0, N, N + k, -k, True, None, 1.0, str(k), k.to_bytes(32, "big")):
        with pytest.raises(CryptoError):
            open_box(bad, box, CTX)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            shared_point(bad, box)  # type: ignore[arg-type]
    assert shared_point(1, box) == box.ephemeral
    assert shared_point(N - 1, box) == -box.ephemeral


def test_shared_point_rejects_unusable_boxes():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for bad in (None, box.to_obj(), SealedBox(INFINITY, box.ciphertext, box.proof),
                SealedBox(box.ephemeral.to_bytes(), box.ciphertext, box.proof)):  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            shared_point(k, bad)  # type: ignore[arg-type]


def test_open_rejects_bad_box_and_context_types():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    for bad_box in (None, box.to_obj()):
        with pytest.raises(CryptoError):
            open_box(k, bad_box, CTX)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            open_with_shared_point(K, K, bad_box, CTX)  # type: ignore[arg-type]
    for bad_context in (None, "ctx"):
        with pytest.raises(CryptoError):
            open_box(k, box, bad_context)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            open_with_shared_point(K, shared_point(k, box), box, bad_context)  # type: ignore[arg-type]


# -- size limits ---------------------------------------------------------------


def test_plaintext_size_limit():
    k, K = _keypair()
    biggest = secrets.token_bytes(MAX_PLAINTEXT_BYTES)
    box = seal(K, biggest, CTX)
    assert len(box.ciphertext) == MAX_PLAINTEXT_BYTES + 16
    assert verify_box(K, box, CTX) and open_box(k, box, CTX) == biggest
    assert SealedBox.from_obj(box.to_obj()) == box
    with pytest.raises(CryptoError):
        seal(K, biggest + b"\x00", CTX)


def test_from_obj_enforces_ciphertext_size_limits():
    _, K = _keypair()
    box = seal(K, bytes(32), CTX)
    obj = box.to_obj()
    assert SealedBox.from_obj(obj, max_ciphertext_bytes=48) == box
    with pytest.raises(CryptoError):
        SealedBox.from_obj(obj, max_ciphertext_bytes=47)
    with pytest.raises(CryptoError):
        SealedBox.from_obj(obj, 16)
    too_big = {**obj, "ct": "00" * (MAX_PLAINTEXT_BYTES + 17)}
    with pytest.raises(CryptoError):
        SealedBox.from_obj(too_big)
    assert len(SealedBox.from_obj({**obj, "ct": "00" * (MAX_PLAINTEXT_BYTES + 16)}).ciphertext) == MAX_PLAINTEXT_BYTES + 16
    for bad_limit in (0, 15, -1, MAX_PLAINTEXT_BYTES + 17, True, None, 48.0, "48"):
        with pytest.raises(CryptoError):
            SealedBox.from_obj(obj, max_ciphertext_bytes=bad_limit)  # type: ignore[arg-type]


# -- encoding ------------------------------------------------------------------


def test_encode_decode_round_trip():
    k, K = _keypair()
    box = seal(K, MSG, CTX)
    obj = box.to_obj()
    assert set(obj) == {"ct", "ephemeral", "proof"} and set(obj["proof"]) == {"c", "s"}
    assert obj["ct"] == box.ciphertext.hex() and len(obj["ephemeral"]) == 66
    decoded = SealedBox.from_obj(canonical_loads(canonical_bytes(obj)))
    assert decoded == box and hash(decoded) == hash(box)
    assert decoded.to_obj() == obj
    assert verify_box(K, decoded, CTX) and open_box(k, decoded, CTX) == MSG


def test_from_obj_is_strict():
    _, K = _keypair()
    obj = seal(K, MSG, CTX).to_obj()
    proof = obj["proof"]
    bad_objects = [
        None, [], "box", 5, {},
        {k: v for k, v in obj.items() if k != "ct"},
        {k: v for k, v in obj.items() if k != "ephemeral"},
        {k: v for k, v in obj.items() if k != "proof"},
        {**obj, "extra": 1},
        {**obj, "ct": obj["ct"].upper()},
        {**obj, "ct": obj["ct"][:-1]},  # odd number of hex digits
        {**obj, "ct": obj["ct"][:-2] + "zz"},
        {**obj, "ct": "00" * 15},  # shorter than the authentication tag
        {**obj, "ct": ""},
        {**obj, "ct": bytes.fromhex(obj["ct"])},
        {**obj, "ct": 5},
        {**obj, "ct": None},
        {**obj, "ct": [obj["ct"]]},
        {**obj, "ephemeral": obj["ephemeral"].upper()},
        {**obj, "ephemeral": obj["ephemeral"][:-2]},
        {**obj, "ephemeral": obj["ephemeral"] + "00"},
        {**obj, "ephemeral": "04" + obj["ephemeral"][2:]},
        {**obj, "ephemeral": "00" * 33},
        {**obj, "ephemeral": "02" + "ff" * 32},  # x coordinate not below the field prime
        {**obj, "ephemeral": bytes.fromhex(obj["ephemeral"])},
        {**obj, "ephemeral": None},
        {**obj, "proof": None},
        {**obj, "proof": [proof["c"], proof["s"]]},
        {**obj, "proof": {"c": proof["c"]}},
        {**obj, "proof": {**proof, "r": proof["s"]}},
        {**obj, "proof": {"c": proof["c"].upper(), "s": proof["s"]}},
        {**obj, "proof": {"c": "ff" * 32, "s": proof["s"]}},  # not below the group order
        {**obj, "proof": {"c": proof["c"], "s": proof["s"][2:]}},
        {**obj, "proof": {"c": 1, "s": proof["s"]}},
        {**obj, "proof": {"c": True, "s": proof["s"]}},
    ]
    for bad in bad_objects:
        with pytest.raises(CryptoError):
            SealedBox.from_obj(bad)
    with pytest.raises(InvalidPoint):
        SealedBox.from_obj({**obj, "ephemeral": "02" + "ff" * 32})
    assert SealedBox.from_obj(obj).to_obj() == obj


def test_decoding_does_not_imply_validity():
    """from_obj only checks the shape; a decodable box with a made-up proof must still fail verify_box."""
    k, K = _keypair()
    obj = seal(K, MSG, CTX).to_obj()
    obj["proof"] = {"c": "00" * 32, "s": "00" * 32}
    box = SealedBox.from_obj(obj)
    _assert_rejected(k, K, box)


def test_to_obj_refuses_a_box_that_has_no_encoding():
    _, K = _keypair()
    box = seal(K, MSG, CTX)
    with pytest.raises(CryptoError):
        SealedBox(INFINITY, box.ciphertext, box.proof).to_obj()
    with pytest.raises(CryptoError):
        SealedBox(box.ephemeral, box.ciphertext, SigmaProof(N, 1)).to_obj()


def test_fuzzed_objects_only_ever_raise_crypto_error_and_never_verify():
    k, K = _keypair()
    good = seal(K, MSG, CTX).to_obj()
    other = seal(K, b"other", CTX).to_obj()
    rng = random.Random(20240607)  # test-only randomness: reproducible junk
    junk = [None, True, False, 0, 1, -1, 2**300, 1.5, "", "0", "00", "zz", "00" * 16, "00" * 33, "02" + "00" * 32,
            "ff" * 32, "FF" * 16, b"", b"\x00" * 33, [], [1], {}, {"c": "00" * 32}, {"c": "00" * 32, "s": "00" * 32},
            good["ct"], other["ct"], good["ephemeral"], other["ephemeral"], good["proof"], other["proof"],
            good["proof"]["c"], good["ct"][:-2], good["ct"] + "00", good["ephemeral"][:-2] + "00"]
    decoded = 0
    for _ in range(600):
        obj = dict(good)
        for key in rng.sample(sorted(obj), rng.randint(1, 3)):
            obj[key] = rng.choice(junk)
        if rng.random() < 0.1:
            obj[rng.choice(["x", "CT", "proof ", ""])] = rng.choice(junk)
        if rng.random() < 0.1:
            del obj[rng.choice(sorted(obj))]
        try:
            box = SealedBox.from_obj(obj)
        except CryptoError:
            continue
        decoded += 1
        if obj == good:
            continue
        assert verify_box(K, box, CTX) is False
        with pytest.raises(CryptoError):
            open_box(k, box, CTX)
    assert decoded > 20  # the fuzzer does reach verify_box with well-formed but wrong boxes


# -- hedged ephemeral scalar -------------------------------------------------------


def test_a_repeating_rng_does_not_reuse_a_key_for_two_messages(monkeypatch):
    """The AES-GCM nonce is fixed, so two different messages must never share an ephemeral scalar."""
    k, K = _keypair()
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes(n))
    monkeypatch.setattr(secrets, "randbelow", lambda n: 41)
    a = seal(K, b"ranking A", CTX)
    b = seal(K, b"ranking B", CTX)
    c = seal(K, b"ranking A", b"another context")
    assert len({a.ephemeral, b.ephemeral, c.ephemeral}) == 3
    assert a.ephemeral != G * 42  # not the raw RNG output either
    monkeypatch.undo()
    assert open_box(k, a, CTX) == b"ranking A" and open_box(k, b, CTX) == b"ranking B"
    assert open_box(k, c, b"another context") == b"ranking A"


# -- padding -------------------------------------------------------------------


@pytest.mark.parametrize("length,size", [(0, 2), (0, 64), (1, 3), (5, 64), (62, 64), (300, 1024), (65534, 65536)])
def test_pad_round_trip(length, size):
    data = secrets.token_bytes(length)
    padded = pad(data, size)
    assert len(padded) == size
    assert padded[:2] == length.to_bytes(2, "big") and padded[2 : 2 + length] == data
    assert padded[2 + length :] == bytes(size - 2 - length)
    assert unpad(padded) == data
    assert unpad(bytearray(padded)) == data and pad(bytearray(data), size) == padded


def test_pad_exact_layout():
    assert pad(b"", 2) == b"\x00\x00"
    assert pad(b"ab", 6) == b"\x00\x02ab\x00\x00"
    assert pad(b"\x00\x00", 5) == b"\x00\x02\x00\x00\x00"  # data that looks like padding survives
    assert unpad(b"\x00\x02\x00\x00\x00") == b"\x00\x00"
    assert unpad(b"\x00\x00") == b""


def test_pad_rejects_bad_arguments():
    for data, size in [(b"abc", 4), (b"a", 2), (bytes(65535), 65536), (bytes(63), 64)]:
        with pytest.raises(CryptoError):
            pad(data, size)
    for size in (1, 0, -1, MAX_PLAINTEXT_BYTES + 1, 2**40, True, None, 64.0, "64"):
        with pytest.raises(CryptoError):
            pad(b"", size)  # type: ignore[arg-type]
    for data in (None, "text", 5, [1]):
        with pytest.raises(CryptoError):
            pad(data, 64)  # type: ignore[arg-type]


def test_unpad_is_strict():
    good = pad(b"ranking", 32)
    assert unpad(good) == b"ranking"
    for index in range(9, 32):  # any non-zero padding byte
        bad = bytearray(good)
        bad[index] = 1
        with pytest.raises(CryptoError):
            unpad(bytes(bad))
    bad_inputs = [
        b"", b"\x00",  # too short for the length prefix
        b"\x00\x01",  # prefix says one byte, none present
        b"\x00\x1f" + bytes(30),  # prefix one longer than the room
        b"\xff\xff" + bytes(30),
        b"\x00\x07ranking" + bytes(22) + b"\x80",  # non-zero last byte
        bytes(MAX_PLAINTEXT_BYTES + 1),  # larger than anything pad() produces
    ]
    for bad in bad_inputs:
        with pytest.raises(CryptoError):
            unpad(bad)
    for bad in (None, "0000", 5, [0, 0]):
        with pytest.raises(CryptoError):
            unpad(bad)  # type: ignore[arg-type]
    assert unpad(b"\x00\x1e" + bytes(30)) == bytes(30)  # exactly full is fine


def test_unpad_accepts_exactly_one_encoding_per_message():
    """Truncating or extending valid padding changes the size, never silently the message."""
    padded = pad(b"abc", 16)
    assert unpad(padded[:-1]) == b"abc"  # still valid padding, but of a different size: callers fix the size
    assert pad(unpad(padded), 16) == padded and pad(unpad(padded[:-1]), 15) == padded[:-1]


def test_padded_ballots_have_ciphertexts_of_equal_length():
    k, K = _keypair()
    short, long = b"1", b"7,3,9,1,4,2,8,5,6,10"
    a, b = seal(K, pad(short, 64), CTX), seal(K, pad(long, 64), CTX)
    assert len(a.ciphertext) == len(b.ciphertext) == 80
    assert len(canonical_bytes(a.to_obj())) == len(canonical_bytes(b.to_obj()))
    assert unpad(open_box(k, a, CTX)) == short and unpad(open_box(k, b, CTX)) == long
    assert SealedBox.from_obj(a.to_obj(), max_ciphertext_bytes=80) == a
