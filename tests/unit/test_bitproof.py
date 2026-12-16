"""Disjunctive Chaum-Pedersen set-membership proofs.

The module is checked against an independent prover and verifier written
here straight from the definition (plain point arithmetic, no ``multi_mul``),
which also pins the Fiat-Shamir transcript layout.
"""
from itertools import combinations

import pytest

from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto import bitproof, sigma
from medivote.crypto.bitproof import (
    MAX_SET_SIZE,
    SetMembershipProof,
    prove_bit,
    prove_in_set,
    verify_bit,
    verify_in_set,
    verify_in_set_batch,
)
from medivote.crypto.elgamal import Ciphertext, decrypt, encrypt, rerandomize, sum_ciphertexts
from medivote.crypto.group import (
    G,
    INFINITY,
    N,
    random_scalar,
    scalar_inv,
    scalar_to_bytes,
    scalar_to_hex,
)
from medivote.errors import CryptoError

SECRET = random_scalar()
KEY = G * SECRET
OTHER_KEY = G * random_scalar()
CTX = b"medivote/test/election-1/ballot-7"


# -- an independent implementation of the protocol ---------------------------


def _fs_challenge(key, ct, values, commitments, context):
    return sigma.challenge(
        "bitproof/set-membership",
        G.to_bytes(),
        key.to_bytes(),
        ct.a.to_bytes(),
        ct.b.to_bytes(),
        b"".join(scalar_to_bytes(v % N) for v in values),
        b"".join(p.to_bytes() for p in commitments),
        context,
    )


def _reference_commitments(key, ct, value, c, s):
    return [G * s - ct.a * c, key * s - (ct.b - G * value) * c]


def _reference_prove(key, ct, r, values, real, context):
    """Honest branch ``real`` with witness ``r``; no checks, any list of values."""
    cs = [random_scalar() for _ in values]
    ss = [random_scalar() for _ in values]
    w = random_scalar()
    commitments = []
    for i, v in enumerate(values):
        if i == real:
            commitments += [G * w, key * w]
        else:
            commitments += _reference_commitments(key, ct, v, cs[i], ss[i])
    c = _fs_challenge(key, ct, values, commitments, context)
    cs[real] = (c - sum(x for i, x in enumerate(cs) if i != real)) % N
    ss[real] = (w + cs[real] * r) % N
    return SetMembershipProof(tuple(cs), tuple(ss))


def _reference_verify(key, ct, values, proof, context):
    commitments = []
    for v, c, s in zip(values, proof.challenges, proof.responses, strict=True):
        commitments += _reference_commitments(key, ct, v, c, s)
    return sum(proof.challenges) % N == _fs_challenge(key, ct, values, commitments, context)


def _replace(items, index, value):
    out = list(items)
    out[index] = value
    return tuple(out)


@pytest.fixture(scope="module")
def bit_cases():
    """One honest bit proof for each bit: ``{bit: (ct, r, proof)}``."""
    cases = {}
    for bit in (0, 1):
        ct, r = encrypt(KEY, bit)
        cases[bit] = (ct, r, prove_bit(KEY, ct, bit, r, CTX))
    return cases


@pytest.fixture(scope="module")
def triple_case():
    """A proof for the middle value of a three-element set."""
    allowed = (0, 1, 2)
    ct, r = encrypt(KEY, 1)
    return allowed, ct, r, prove_in_set(KEY, ct, 1, r, allowed, CTX)


# -- honest path ---------------------------------------------------------------


def test_bit_proofs_verify(bit_cases):
    for bit, (ct, r, proof) in bit_cases.items():
        assert verify_bit(KEY, ct, proof, CTX)
        assert verify_in_set(KEY, ct, (0, 1), proof, CTX)
        assert verify_in_set(KEY, ct, [0, 1], proof, CTX)
        assert verify_bit(KEY, ct, proof, bytearray(CTX))
        assert len(proof.challenges) == len(proof.responses) == 2
        assert all(0 <= x < N for x in proof.challenges + proof.responses)
        assert prove_bit(KEY, ct, bit, r, CTX) != proof  # proofs are randomised


def test_bit_proof_is_a_set_proof_for_zero_and_one():
    ct, r = encrypt(KEY, 1)
    assert verify_bit(KEY, ct, prove_in_set(KEY, ct, 1, r, (0, 1), CTX), CTX)
    assert verify_in_set(KEY, ct, (0, 1), prove_bit(KEY, ct, 1, r, CTX), CTX)


@pytest.mark.parametrize(
    "allowed",
    [
        (0,),
        (7,),
        (0, 1),
        (1, 0),
        (0, 1, 2),
        (-1, 0, 1),
        (5, 3, N - 2, 10**30, -(10**40)),
        tuple(range(MAX_SET_SIZE)),
    ],
)
def test_every_member_of_a_set_can_be_proven(allowed):
    members = allowed if len(allowed) <= 5 else (allowed[0], allowed[-1])
    for value in members:
        ct, r = encrypt(KEY, value)
        proof = prove_in_set(KEY, ct, value, r, allowed, CTX)
        assert len(proof.challenges) == len(proof.responses) == len(allowed)
        assert verify_in_set(KEY, ct, allowed, proof, CTX)
        assert verify_in_set(KEY, ct, list(allowed), proof, CTX)
        assert not verify_in_set(KEY, ct, allowed, proof, CTX + b"x")


def test_agrees_with_the_independent_implementation():
    for allowed in [(0, 1), (-1, 0, 2), (4,)]:
        for real, value in enumerate(allowed):
            ct, r = encrypt(KEY, value)
            ours = prove_in_set(KEY, ct, value, r, allowed, CTX)
            assert _reference_verify(KEY, ct, allowed, ours, CTX)
            theirs = _reference_prove(KEY, ct, r, allowed, real, CTX)
            assert _reference_verify(KEY, ct, allowed, theirs, CTX)
            assert verify_in_set(KEY, ct, allowed, theirs, CTX)
            assert not verify_in_set(KEY, ct, allowed, theirs, b"other")


def test_witness_is_taken_modulo_the_order():
    ct, r = encrypt(KEY, 1)
    for value, randomness in [(1 + N, r), (1, r + N), (1 - N, r - 2 * N)]:
        assert verify_bit(KEY, ct, prove_bit(KEY, ct, value, randomness, CTX), CTX)
    minus_one, r = encrypt(KEY, -1)
    proof = prove_in_set(KEY, minus_one, N - 1, r, (-1, 0, 1), CTX)
    assert verify_in_set(KEY, minus_one, (-1, 0, 1), proof, CTX)


def test_allowed_values_are_compared_modulo_the_order(bit_cases):
    ct, _, proof = bit_cases[1]
    assert verify_in_set(KEY, ct, (N, N + 1), proof, CTX)
    assert verify_in_set(KEY, ct, (-N, 1 - N), proof, CTX)
    assert not verify_in_set(KEY, ct, (N + 1, N), proof, CTX)


# Proofs made once with this module and frozen here: they must keep verifying,
# so the transcript layout (tag, order and encoding of the hashed parts) cannot
# change by accident.  Key 7*G; ciphertexts encrypt(key, 1, 0x1234) and
# encrypt(key, -1, 0x5678).
KAT_KEY = "025cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc"
KAT_BIT_CT = {
    "a": "0337a4aef1f8423ca076e4b7d99a8cabff40ddb8231f2a9f01081f15d7fa65c1ba",
    "b": "02c743f587d3dec7ab53ec6716c89ecebabb129f8694b27bcd424a49eb67fcc45a",
}
KAT_BIT_PROOF = {
    "c": [
        "bd375f6d2eb894a7a1dff84688a52b361820dea4637ba708867d9bb77206d7ea",
        "250e6c924a4d042d0a90adb3697bb1cfe88a0d62c54caf17135551354336c39d",
    ],
    "s": [
        "c9fd6b8468c7107e86e1fae8a2381fc4f57ee2a6ba1777747f629a65ed2f1181",
        "c093fad447cb6357b3b6154bbaea654a3ca0b8ece75ea16a789f2dcf2be301ff",
    ],
}
KAT_SET_CT = {
    "a": "0236298306e869232f364a2daf2000a5b4e990bb249182d7b4ebe02065d8ca1a79",
    "b": "0235ecdffee3c0b21903a16f0c08d9ed758f197a170250137a48ed9ba8e17820b5",
}
KAT_SET_PROOF = {
    "c": [
        "62ab13ece0e8e90bdac0a42bae277f0340053c15355b2395bf0e2eaf74c746b0",
        "98998b096b9c1f43ed2221abd3b1a55d0e19af7564ab98c23c6662b1a48ca838",
        "efe7465326a2de5c2e42adaec87c9ce24cdf19b9d871d316672f3f96b5801dba",
    ],
    "s": [
        "3ed90d3706f9f2b5b6d8c2456cc8fc0ea3ed617927477e9de8b99da0858048c7",
        "7afeb7fd212d02a9945fd4fdd6ae97b40077d006231fe200cebf6c5aea567610",
        "648dc74e5b374c0b06aaaa3347e0ca8fe13016d37c83c7ebd8ca0ab99e90902d",
    ],
}


def test_known_answer_vectors():
    key = G * 7
    assert key.to_hex() == KAT_KEY

    ct = Ciphertext.from_obj(KAT_BIT_CT)
    assert ct == encrypt(key, 1, 0x1234)[0]
    proof = SetMembershipProof.from_obj(KAT_BIT_PROOF, expected_size=2)
    assert verify_bit(key, ct, proof, b"medivote/test-vector/bit")
    assert _reference_verify(key, ct, (0, 1), proof, b"medivote/test-vector/bit")
    assert not verify_bit(key, ct, proof, b"medivote/test-vector/set")

    ct = Ciphertext.from_obj(KAT_SET_CT)
    assert ct == encrypt(key, -1, 0x5678)[0]
    proof = SetMembershipProof.from_obj(KAT_SET_PROOF, expected_size=3)
    assert verify_in_set(key, ct, (-1, 0, 5), proof, b"medivote/test-vector/set")
    assert not verify_in_set(key, ct, (0, -1, 5), proof, b"medivote/test-vector/set")


# -- what cannot be proven -------------------------------------------------------


def test_a_value_outside_the_set_cannot_be_proven():
    for value in [2, -1, 3, N - 1]:
        ct, r = encrypt(KEY, value)
        with pytest.raises(CryptoError):
            prove_bit(KEY, ct, value, r, CTX)  # honest about the value: not allowed
        for claimed in (0, 1):
            with pytest.raises(CryptoError):
                prove_bit(KEY, ct, claimed, r, CTX)  # lying about the value
    ct, r = encrypt(KEY, 3)
    with pytest.raises(CryptoError):
        prove_in_set(KEY, ct, 3, r, (0, 1, 2), CTX)
    with pytest.raises(CryptoError):
        prove_in_set(KEY, ct, 3, r, (4,), CTX)
    assert verify_in_set(KEY, ct, (0, 1, 2, 3), prove_in_set(KEY, ct, 3, r, (0, 1, 2, 3), CTX), CTX)


def test_prove_rejects_a_witness_that_does_not_open_the_ciphertext():
    ct, r = encrypt(KEY, 1)
    other_ct, other_r = encrypt(KEY, 1)
    with pytest.raises(CryptoError):
        prove_bit(KEY, ct, 0, r, CTX)  # allowed value, but not the one encrypted
    with pytest.raises(CryptoError):
        prove_bit(KEY, ct, 1, r + 1, CTX)
    with pytest.raises(CryptoError):
        prove_bit(KEY, ct, 1, other_r, CTX)
    with pytest.raises(CryptoError):
        prove_bit(KEY, other_ct, 1, r, CTX)
    with pytest.raises(CryptoError):
        prove_bit(OTHER_KEY, ct, 1, r, CTX)  # encrypted under another key
    with pytest.raises(CryptoError):
        prove_bit(KEY, Ciphertext(ct.a, ct.b + G), 1, r, CTX)
    with pytest.raises(CryptoError):
        prove_bit(KEY, Ciphertext(ct.a + G, ct.b), 1, r, CTX)
    with pytest.raises(CryptoError):
        prove_bit(KEY, ct, 1, 0, CTX)
    with pytest.raises(CryptoError):
        prove_bit(KEY, ct, 1, N, CTX)


def test_prove_rejects_invalid_arguments():
    ct, r = encrypt(KEY, 1)
    for allowed in [(), [], (1, 1), (0, 1, N + 1), (1, 1 - N), tuple(range(MAX_SET_SIZE + 1)),
                    (0, True), (0, "1"), (0, 1.0), None, "01", b"\x00\x01", {0, 1}, 1,
                    range(2), iter((0, 1))]:
        with pytest.raises(CryptoError):
            prove_in_set(KEY, ct, 1, r, allowed, CTX)  # type: ignore[arg-type]
    for key in [INFINITY, None, KEY.to_bytes(), 5]:
        with pytest.raises(CryptoError):
            prove_bit(key, ct, 1, r, CTX)  # type: ignore[arg-type]
    for bad_ct in [None, (ct.a, ct.b), ct.to_obj(), Ciphertext(INFINITY, ct.b),
                   Ciphertext(ct.a, INFINITY), Ciphertext(INFINITY, INFINITY)]:
        with pytest.raises(CryptoError):
            prove_bit(KEY, bad_ct, 1, r, CTX)  # type: ignore[arg-type]
    for value in [True, "1", 1.0, None]:
        with pytest.raises(CryptoError):
            prove_bit(KEY, ct, value, r, CTX)  # type: ignore[arg-type]
    for randomness in [True, str(r), float(1), None, scalar_to_bytes(r)]:
        with pytest.raises(CryptoError):
            prove_bit(KEY, ct, 1, randomness, CTX)  # type: ignore[arg-type]
    for context in ["ctx", None, 5, [1, 2], memoryview(b"ctx")]:
        with pytest.raises(CryptoError):
            prove_bit(KEY, ct, 1, r, context)  # type: ignore[arg-type]


def test_a_ciphertext_with_no_randomness_cannot_be_proven_or_verified(bit_cases):
    # r = 0 would give a = infinity and b = m*G: the bit in the clear.
    exposed = Ciphertext(INFINITY, G)
    with pytest.raises(CryptoError):
        prove_bit(KEY, exposed, 1, 0, CTX)
    with pytest.raises(CryptoError):
        prove_bit(KEY, exposed, 1, N, CTX)
    _, _, proof = bit_cases[1]
    assert verify_bit(KEY, exposed, proof, CTX) is False


def test_forgeries_for_a_value_outside_the_set_do_not_verify():
    # The best a cheating prover can do is run the protocol for a branch that
    # is false, or simulate every branch and hope the challenges add up.
    ct, r = encrypt(KEY, 2)
    for real in (0, 1):
        forged = _reference_prove(KEY, ct, r, (0, 1), real, CTX)
        assert not verify_bit(KEY, ct, forged, CTX)
    simulated = SetMembershipProof(
        (random_scalar(), random_scalar()), (random_scalar(), random_scalar())
    )
    assert not verify_bit(KEY, ct, simulated, CTX)
    # With the right branch in the list the very same construction is accepted.
    assert verify_in_set(KEY, ct, (0, 1, 2), _reference_prove(KEY, ct, r, (0, 1, 2), 2, CTX), CTX)


def test_a_spare_challenge_cannot_absorb_the_difference():
    # If the verifier tolerated more challenges than branches, this would
    # verify for any ciphertext: the extra challenge is tied to no commitment.
    ct, _ = encrypt(KEY, 5)
    allowed = (0, 1)
    cs = [random_scalar(), random_scalar()]
    ss = [random_scalar(), random_scalar()]
    commitments = []
    for v, c, s in zip(allowed, cs, ss):
        commitments += _reference_commitments(KEY, ct, v, c, s)
    spare = (_fs_challenge(KEY, ct, allowed, commitments, CTX) - sum(cs)) % N
    assert (sum(cs) + spare) % N == _fs_challenge(KEY, ct, allowed, commitments, CTX)
    for challenges, responses in [
        ((*cs, spare), tuple(ss)),
        ((*cs, spare), (*ss, 0)),
        ((*cs, spare), (*ss, random_scalar())),
    ]:
        forged = SetMembershipProof(challenges, responses)
        assert verify_in_set(KEY, ct, allowed, forged, CTX) is False
        assert verify_in_set_batch([(KEY, ct, allowed, forged, CTX)]) is False


# -- tampering -------------------------------------------------------------------


def test_tampering_with_any_challenge_or_response(bit_cases, triple_case):
    allowed, ct, _, proof = triple_case
    cases = [(allowed, ct, proof)] + [((0, 1), c, p) for c, _, p in bit_cases.values()]
    for allowed, ct, proof in cases:
        assert verify_in_set(KEY, ct, allowed, proof, CTX)
        size = len(allowed)
        for i in range(size):
            for delta in (1, N - 1):
                bad_c = _replace(proof.challenges, i, (proof.challenges[i] + delta) % N)
                assert not verify_in_set(
                    KEY, ct, allowed, SetMembershipProof(bad_c, proof.responses), CTX
                )
                bad_s = _replace(proof.responses, i, (proof.responses[i] + delta) % N)
                assert not verify_in_set(
                    KEY, ct, allowed, SetMembershipProof(proof.challenges, bad_s), CTX
                )
            zero_c = SetMembershipProof(_replace(proof.challenges, i, 0), proof.responses)
            zero_s = SetMembershipProof(proof.challenges, _replace(proof.responses, i, 0))
            assert not verify_in_set(KEY, ct, allowed, zero_c, CTX)
            assert not verify_in_set(KEY, ct, allowed, zero_s, CTX)
            # Move challenge from one branch to the next: the sum is unchanged,
            # so only the binding of the commitments can catch it.
            j = (i + 1) % size
            if j != i:
                shifted = _replace(proof.challenges, i, (proof.challenges[i] + 1) % N)
                shifted = _replace(shifted, j, (proof.challenges[j] - 1) % N)
                assert sum(shifted) % N == sum(proof.challenges) % N
                assert not verify_in_set(
                    KEY, ct, allowed, SetMembershipProof(shifted, proof.responses), CTX
                )
        swapped = SetMembershipProof(proof.responses, proof.challenges)
        assert not verify_in_set(KEY, ct, allowed, swapped, CTX)
        rotated = SetMembershipProof(
            proof.challenges[1:] + proof.challenges[:1], proof.responses[1:] + proof.responses[:1]
        )
        assert not verify_in_set(KEY, ct, allowed, rotated, CTX)


def test_scalars_out_of_range_are_rejected_not_reduced(bit_cases):
    ct, _, proof = bit_cases[0]
    for i in range(2):
        for wrap in (N, -N, 2 * N):
            bad_c = SetMembershipProof(
                _replace(proof.challenges, i, proof.challenges[i] + wrap), proof.responses
            )
            bad_s = SetMembershipProof(
                proof.challenges, _replace(proof.responses, i, proof.responses[i] + wrap)
            )
            assert verify_bit(KEY, ct, bad_c, CTX) is False
            assert verify_bit(KEY, ct, bad_s, CTX) is False


def test_tampering_with_the_ciphertext(bit_cases):
    for bit, (ct, r, proof) in bit_cases.items():
        assert not verify_bit(KEY, Ciphertext(ct.a + G, ct.b), proof, CTX)
        assert not verify_bit(KEY, Ciphertext(ct.a, ct.b + G), proof, CTX)
        assert not verify_bit(KEY, Ciphertext(ct.a, ct.b - G), proof, CTX)
        assert not verify_bit(KEY, Ciphertext(ct.b, ct.a), proof, CTX)
        assert not verify_bit(KEY, -ct, proof, CTX)
        assert not verify_bit(KEY, ct + ct, proof, CTX)
        assert not verify_bit(KEY, ct.scale(2), proof, CTX)
        # Flipping the bit homomorphically (1 - x) keeps it in {0, 1} but must
        # still invalidate the proof.
        one, _ = encrypt(KEY, 1, 1)
        assert not verify_bit(KEY, one - ct, proof, CTX)
        # Another honest encryption of the same bit is a different statement.
        other, _ = encrypt(KEY, bit)
        assert not verify_bit(KEY, other, proof, CTX)


def test_a_proof_does_not_verify_for_a_rerandomised_ciphertext(bit_cases, triple_case):
    for ct, r, proof in bit_cases.values():
        fresh, added = rerandomize(KEY, ct)
        assert not verify_bit(KEY, fresh, proof, CTX)
        assert not verify_bit(KEY, rerandomize(KEY, ct, 1)[0], proof, CTX)
    allowed, ct, r, proof = triple_case
    fresh, added = rerandomize(KEY, ct)
    assert not verify_in_set(KEY, fresh, allowed, proof, CTX)
    # Whoever knows the new randomness can of course prove it afresh.
    renewed = prove_in_set(KEY, fresh, 1, r + added, allowed, CTX)
    assert verify_in_set(KEY, fresh, allowed, renewed, CTX)
    assert not verify_in_set(KEY, ct, allowed, renewed, CTX)


def test_proofs_cannot_be_moved_between_ciphertexts(bit_cases):
    ct0, _, proof0 = bit_cases[0]
    ct1, _, proof1 = bit_cases[1]
    assert not verify_bit(KEY, ct0, proof1, CTX)
    assert not verify_bit(KEY, ct1, proof0, CTX)
    mixed = SetMembershipProof(proof0.challenges, proof1.responses)
    assert not verify_bit(KEY, ct0, mixed, CTX) and not verify_bit(KEY, ct1, mixed, CTX)


def test_tampering_with_the_key(bit_cases):
    for ct, _, proof in bit_cases.values():
        assert not verify_bit(OTHER_KEY, ct, proof, CTX)
        assert not verify_bit(KEY + G, ct, proof, CTX)
        assert not verify_bit(-KEY, ct, proof, CTX)
        assert not verify_bit(G, ct, proof, CTX)
        assert not verify_bit(ct.a, ct, proof, CTX)
        assert verify_bit(INFINITY, ct, proof, CTX) is False


def test_tampering_with_the_allowed_set(bit_cases, triple_case):
    for ct, _, proof in bit_cases.values():
        for allowed in [(1, 0), (0, 2), (1, 2), (0, -1), (2, 3), (0,), (1,), (0, 1, 2), (0, 1, 1),
                        (0, 0), (1, 1), (), [], (0, 1, 2, 3)]:
            assert verify_in_set(KEY, ct, allowed, proof, CTX) is False
    allowed, ct, _, proof = triple_case
    assert verify_in_set(KEY, ct, allowed, proof, CTX)
    for other in [(0, 2, 1), (2, 1, 0), (1, 0, 2), (0, 1, 3), (1, 2, 3), (0, 1), (1,),
                  (0, 1, 2, 3)]:
        assert verify_in_set(KEY, ct, other, proof, CTX) is False
    assert verify_bit(KEY, ct, proof, CTX) is False


def test_tampering_with_the_context(bit_cases):
    for ct, r, proof in bit_cases.values():
        for context in [b"", CTX + b"\x00", CTX[:-1], CTX[1:], CTX.upper(), b"other election",
                        CTX + CTX]:
            assert not verify_bit(KEY, ct, proof, context)
    ct, r, _ = bit_cases[1]
    empty = prove_bit(KEY, ct, 1, r, b"")
    assert verify_bit(KEY, ct, empty, b"") and not verify_bit(KEY, ct, empty, b"\x00")


# -- malformed input to the verifier ---------------------------------------------


def test_unacceptable_allowed_lists_are_rejected_even_with_a_valid_looking_proof():
    ct, r = encrypt(KEY, 1)
    # A proof that satisfies every equation for a list with a repeated value.
    for values in [(1, 1), (0, 1, 0), (1, 1 + N), (0, 1, N)]:
        proof = _reference_prove(KEY, ct, r, values, values.index(1), CTX)
        assert _reference_verify(KEY, ct, values, proof, CTX)
        assert verify_in_set(KEY, ct, values, proof, CTX) is False
    # ... and for a list that is one value too long.
    too_long = tuple(range(MAX_SET_SIZE + 1))
    proof = _reference_prove(KEY, ct, r, too_long, 1, CTX)
    assert _reference_verify(KEY, ct, too_long, proof, CTX)
    assert verify_in_set(KEY, ct, too_long, proof, CTX) is False
    assert verify_in_set_batch([(KEY, ct, too_long, proof, CTX)]) is False
    # The longest acceptable list still works with the same construction.
    longest = tuple(range(MAX_SET_SIZE))
    assert verify_in_set(KEY, ct, longest, _reference_prove(KEY, ct, r, longest, 1, CTX), CTX)


def test_verify_returns_false_for_wrong_types_and_never_raises(bit_cases):
    ct, _, proof = bit_cases[1]
    assert verify_bit(KEY, ct, proof, CTX)
    for allowed in [None, "01", b"\x00\x01", bytearray(b"\x00\x01"), {0, 1}, {0: 0, 1: 1}, 1,
                    (False, True), (0, True), (0.0, 1.0), ("0", "1"), (0, None), range(2),
                    range(10**30), iter((0, 1)), ((0, 1),)]:
        assert verify_in_set(KEY, ct, allowed, proof, CTX) is False  # type: ignore[arg-type]
    for key in [None, INFINITY, KEY.to_bytes(), KEY.to_hex(), 7, (KEY.x, KEY.y)]:
        assert verify_bit(key, ct, proof, CTX) is False  # type: ignore[arg-type]
    for bad_ct in [None, (ct.a, ct.b), ct.to_obj(), ct.a, Ciphertext(INFINITY, ct.b),
                   Ciphertext(ct.a, INFINITY), Ciphertext(INFINITY, INFINITY), ct - ct]:
        assert verify_bit(KEY, bad_ct, proof, CTX) is False  # type: ignore[arg-type]
    for context in [None, "ctx", CTX.decode(), 5, [1], memoryview(CTX)]:
        assert verify_bit(KEY, ct, proof, context) is False  # type: ignore[arg-type]
    c, s = proof.challenges, proof.responses
    bad_proofs = [
        None,
        proof.to_obj(),
        (c, s),
        SetMembershipProof(list(c), list(s)),  # type: ignore[arg-type]
        SetMembershipProof(c, list(s)),  # type: ignore[arg-type]
        SetMembershipProof((), ()),
        SetMembershipProof(c[:1], s[:1]),
        SetMembershipProof(c, s[:1]),
        SetMembershipProof(c[:1], s),
        SetMembershipProof(c + (0,), s + (0,)),
        SetMembershipProof(c, s + (0,)),
        SetMembershipProof((c[0], -1), s),
        SetMembershipProof(c, (s[0], -1)),
        SetMembershipProof((c[0], N), s),
        SetMembershipProof(c, (N, s[1])),
        SetMembershipProof((c[0], True), s),
        SetMembershipProof(c, (False, s[1])),
        SetMembershipProof((float(c[0]), c[1]), s),  # type: ignore[arg-type]
        SetMembershipProof((scalar_to_hex(c[0]), scalar_to_hex(c[1])), s),  # type: ignore[arg-type]
        SetMembershipProof(c, (None, None)),  # type: ignore[arg-type]
        SetMembershipProof(None, None),  # type: ignore[arg-type]
        SetMembershipProof(scalar_to_bytes(c[0]), scalar_to_bytes(s[0])),  # type: ignore[arg-type]
    ]
    for bad in bad_proofs:
        assert verify_bit(KEY, ct, bad, CTX) is False  # type: ignore[arg-type]
        item = (KEY, ct, (0, 1), bad, CTX)
        assert verify_in_set_batch([item]) is False  # type: ignore[list-item]


def test_degenerate_proofs_with_infinite_commitments_are_rejected(bit_cases):
    ct, _, proof = bit_cases[0]
    # c = s = 0 makes both recomputed commitments of a branch the point at infinity.
    assert verify_bit(KEY, ct, SetMembershipProof((0, 0), (0, 0)), CTX) is False
    assert verify_bit(
        KEY, ct, SetMembershipProof((0, proof.challenges[1]), (0, proof.responses[1])), CTX
    ) is False
    assert verify_bit(
        KEY, ct, SetMembershipProof((proof.challenges[0], 0), (proof.responses[0], 0)), CTX
    ) is False
    # A branch that is true, answered with s = c*r: both commitments vanish.
    known, r = encrypt(KEY, 1)
    c = random_scalar()
    both = SetMembershipProof((c,), (c * r % N,))
    assert G * both.responses[0] == known.a * c
    assert verify_in_set(KEY, known, (1,), both, CTX) is False
    # A false branch (value 0) with s = c*r: only the first commitment vanishes.
    only_first = SetMembershipProof((c, random_scalar()), (c * r % N, random_scalar()))
    assert G * only_first.responses[0] == known.a * c
    assert KEY * only_first.responses[0] != known.b * c
    assert verify_bit(KEY, known, only_first, CTX) is False
    # Knowing the decryption key one can make only the second commitment vanish.
    s = c * (scalar_inv(SECRET) + r) % N
    only_second = SetMembershipProof((c, random_scalar()), (s, random_scalar()))
    assert G * s != known.a * c
    assert KEY * s == known.b * c
    assert verify_bit(KEY, known, only_second, CTX) is False


def test_ciphertext_that_equals_an_allowed_value_in_the_clear(bit_cases):
    # b - v*G is the point at infinity for v = 1; verification must cope.
    _, _, proof = bit_cases[1]
    odd = Ciphertext(G * random_scalar(), G)
    assert verify_bit(KEY, odd, proof, CTX) is False
    assert verify_in_set(KEY, odd, (1,), SetMembershipProof((5,), (9,)), CTX) is False


def test_random_proofs_do_not_verify():
    ct, _ = encrypt(KEY, 1)
    for size in (1, 2, 4):
        allowed = tuple(range(size))
        for _ in range(3):
            junk = SetMembershipProof(
                tuple(random_scalar() for _ in allowed), tuple(random_scalar() for _ in allowed)
            )
            assert verify_in_set(KEY, ct, allowed, junk, CTX) is False


# -- sums of ciphertexts ---------------------------------------------------------


@pytest.mark.parametrize("x", [0, 1])
@pytest.mark.parametrize("y", [0, 1])
@pytest.mark.parametrize("z", [0, 1])
def test_linear_combination_of_bits(x, y, z):
    """The ranking constraint: x + y - z in {0, 1}, proven with r_x + r_y - r_z."""
    (cx, rx), (cy, ry), (cz, rz) = encrypt(KEY, x), encrypt(KEY, y), encrypt(KEY, z)
    combined = cx + cy - cz
    value = x + y - z
    randomness = rx + ry - rz  # deliberately not reduced
    if value in (0, 1):
        proof = prove_bit(KEY, combined, value, randomness, CTX)
        assert verify_bit(KEY, combined, proof, CTX)
        assert verify_bit(KEY, cx + cy + (-cz), proof, CTX)
        # The proof speaks about this combination and no other.
        assert not verify_bit(KEY, cx + cy + cz, proof, CTX)
        assert not verify_bit(KEY, cx - cy - cz, proof, CTX)
        assert not verify_bit(KEY, cx, proof, CTX)
        with pytest.raises(CryptoError):
            prove_bit(KEY, combined, value, rx + ry + rz, CTX)
    else:
        assert value in (-1, 2)  # the two cyclic patterns
        with pytest.raises(CryptoError):
            prove_bit(KEY, combined, value, randomness, CTX)
        for claimed in (0, 1):
            with pytest.raises(CryptoError):
                prove_bit(KEY, combined, claimed, randomness, CTX)
            forged = _reference_prove(KEY, combined, randomness % N, (0, 1), claimed, CTX)
            assert not verify_bit(KEY, combined, forged, CTX)
        # It is a member of a wider set, and that can be proven.
        wide = (-1, 0, 1, 2)
        proof = prove_in_set(KEY, combined, value, randomness, wide, CTX)
        assert verify_in_set(KEY, combined, wide, proof, CTX)


def test_scaled_and_summed_ciphertexts():
    (c1, r1), (c2, r2), (c3, r3) = encrypt(KEY, 1), encrypt(KEY, 0), encrypt(KEY, 1)
    total = c1 + c2 + c3
    allowed = (0, 1, 2, 3)
    proof = prove_in_set(KEY, total, 2, r1 + r2 + r3, allowed, CTX)
    assert verify_in_set(KEY, total, allowed, proof, CTX)
    doubled = c1.scale(2)
    proof = prove_in_set(KEY, doubled, 2, 2 * r1, (0, 2), CTX)
    assert verify_in_set(KEY, doubled, (0, 2), proof, CTX)
    assert not verify_in_set(KEY, c1, (0, 2), proof, CTX)


def _pairwise_ballot(ranking, context):
    """Encrypt a ranking (candidates, best first) the way the pairwise mode does.

    Returns the encrypted bits by pair and the proof items: one bit proof per
    pair and one proof per triple that ``x_ij + x_jk - x_ik`` is 0 or 1.
    """
    count = len(ranking)
    place = {candidate: position for position, candidate in enumerate(ranking)}
    plain, cts, rand, items = {}, {}, {}, []
    for i, j in combinations(range(count), 2):
        plain[i, j] = 1 if place[i] < place[j] else 0
        cts[i, j], rand[i, j] = encrypt(KEY, plain[i, j])
        ctx = context + b"/pair/%d/%d" % (i, j)
        proof = prove_bit(KEY, cts[i, j], plain[i, j], rand[i, j], ctx)
        items.append((KEY, cts[i, j], (0, 1), proof, ctx))
    for i, j, k in combinations(range(count), 3):
        combined = cts[i, j] + cts[j, k] - cts[i, k]
        value = plain[i, j] + plain[j, k] - plain[i, k]
        randomness = rand[i, j] + rand[j, k] - rand[i, k]
        ctx = context + b"/triple/%d/%d/%d" % (i, j, k)
        proof = prove_bit(KEY, combined, value, randomness, ctx)
        items.append((KEY, combined, (0, 1), proof, ctx))
    return cts, items


def test_pairwise_ballots_end_to_end():
    rankings = [[0, 1, 2], [2, 0, 1], [1, 0, 2]]
    ballots = [_pairwise_ballot(r, b"election/ballot-%d" % n) for n, r in enumerate(rankings)]
    for _, items in ballots:
        assert len(items) == 3 + 1
        assert verify_in_set_batch(items) is True
    # A proof lifted from another ballot does not fit, even for the same pair.
    first, second = ballots[0][1], ballots[1][1]
    assert verify_in_set_batch([first[0], (*first[1][:3], second[1][3], first[1][4])]) is False
    assert verify_in_set(*first[0][:4], second[0][4]) is False
    # Only totals are decrypted: how many voters prefer i to j.
    for i, j in combinations(range(3), 2):
        total = sum_ciphertexts(cts[i, j] for cts, _ in ballots)
        expected = sum(1 for r in rankings if r.index(i) < r.index(j))
        assert decrypt(SECRET, total, len(rankings)) == expected


def test_a_cyclic_ballot_cannot_be_proven_consistent():
    # 0 beats 1, 1 beats 2, 2 beats 0: every bit is fine, the triple is not.
    (c01, r01), (c12, r12), (c02, r02) = encrypt(KEY, 1), encrypt(KEY, 1), encrypt(KEY, 0)
    for ct, r, bit in [(c01, r01, 1), (c12, r12, 1), (c02, r02, 0)]:
        assert verify_bit(KEY, ct, prove_bit(KEY, ct, bit, r, CTX), CTX)
    combined = c01 + c12 - c02
    for claimed in (0, 1, 2):
        with pytest.raises(CryptoError):
            prove_bit(KEY, combined, claimed, r01 + r12 - r02, CTX)
    # The other cycle: 1 beats 0, 2 beats 1, 0 beats 2 gives -1.
    (c01, r01), (c12, r12), (c02, r02) = encrypt(KEY, 0), encrypt(KEY, 0), encrypt(KEY, 1)
    combined = c01 + c12 - c02
    for claimed in (0, 1, -1):
        with pytest.raises(CryptoError):
            prove_bit(KEY, combined, claimed, r01 + r12 - r02, CTX)


# -- hedged randomness -----------------------------------------------------------


def test_all_prover_randomness_is_hedged_with_the_witness(monkeypatch):
    """With a stuck random number generator the proof still depends on the secret."""
    monkeypatch.setattr(sigma.secrets, "token_bytes", lambda n: bytes(n))
    allowed = (0, 1, 2)
    ct, r = encrypt(KEY, 1, 12345)
    first = prove_in_set(KEY, ct, 1, r, allowed, CTX)
    second = prove_in_set(KEY, ct, 1, r, allowed, CTX)
    # Every scalar comes from derive_nonce (secret + statement + the stuck
    # bytes), so the proof is repeatable: nothing was drawn from elsewhere.
    assert first == second
    assert verify_in_set(KEY, ct, allowed, first, CTX)
    assert len(set(first.challenges + first.responses)) == 6
    # Another context or another witness gives unrelated simulated branches.
    other_context = prove_in_set(KEY, ct, 1, r, allowed, CTX + b"!")
    other_ct, other_r = encrypt(KEY, 1, 54321)
    other_witness = prove_in_set(KEY, other_ct, 1, other_r, allowed, CTX)
    for other in (other_context, other_witness):
        assert not set(first.challenges + first.responses) & set(other.challenges + other.responses)

    # The honest branch's nonce w shows as its commitment w*G = s*G - c*a.  It
    # must never repeat across contexts or statements for one witness: two
    # responses under the same nonce would give the randomness away.
    def honest_commitment(proof, values):
        i = values.index(1)
        return G * proof.responses[i] - ct.a * proof.challenges[i]

    assert honest_commitment(first, allowed) == honest_commitment(second, allowed)
    assert honest_commitment(other_context, allowed) != honest_commitment(first, allowed)
    narrower = prove_in_set(KEY, ct, 1, r, (0, 1), CTX)
    assert verify_bit(KEY, ct, narrower, CTX)
    assert honest_commitment(narrower, (0, 1)) != honest_commitment(first, allowed)


# -- encoding --------------------------------------------------------------------


def test_encoding_round_trip(bit_cases, triple_case):
    proofs = [p for _, _, p in bit_cases.values()] + [triple_case[3]]
    for proof in proofs:
        obj = proof.to_obj()
        size = len(proof.challenges)
        assert set(obj) == {"c", "s"}
        assert isinstance(obj["c"], list) and isinstance(obj["s"], list)
        assert len(obj["c"]) == len(obj["s"]) == size
        for text in obj["c"] + obj["s"]:
            assert isinstance(text, str) and len(text) == 64 and text == text.lower()
        assert obj["c"] == [scalar_to_hex(c) for c in proof.challenges]
        assert obj["s"] == [scalar_to_hex(s) for s in proof.responses]
        assert SetMembershipProof.from_obj(obj) == proof
        assert SetMembershipProof.from_obj(obj, expected_size=size) == proof
        assert SetMembershipProof.from_obj(canonical_loads(canonical_bytes(obj))) == proof
        assert SetMembershipProof.from_obj(obj).to_obj() == obj
        decoded = SetMembershipProof.from_obj(obj)
        assert isinstance(decoded.challenges, tuple) and isinstance(decoded.responses, tuple)
    allowed, ct, _, proof = triple_case
    decoded = SetMembershipProof.from_obj(canonical_loads(canonical_bytes(proof.to_obj())), 3)
    assert verify_in_set(KEY, ct, allowed, decoded, CTX)


def test_zero_scalars_and_the_largest_proof_can_be_encoded():
    proof = SetMembershipProof((0, N - 1), (N - 1, 0))
    assert SetMembershipProof.from_obj(proof.to_obj()) == proof
    big = SetMembershipProof(tuple(range(MAX_SET_SIZE)), tuple(range(MAX_SET_SIZE)))
    assert SetMembershipProof.from_obj(big.to_obj(), expected_size=MAX_SET_SIZE) == big


def test_to_obj_rejects_scalars_that_have_no_encoding():
    for challenges, responses in [((N, 1), (1, 1)), ((1, 1), (1, -1)), ((True, 1), (1, 1)),
                                  ((1, 1), (1, "1"))]:
        with pytest.raises(CryptoError):
            SetMembershipProof(challenges, responses).to_obj()  # type: ignore[arg-type]


def test_from_obj_is_strict(bit_cases):
    _, _, proof = bit_cases[0]
    good = proof.to_obj()
    c, s = good["c"], good["s"]
    over = scalar_to_hex(N - 1)[:-2] + "ff"  # a value >= N
    assert int(over, 16) >= N
    too_many = [scalar_to_hex(i) for i in range(MAX_SET_SIZE + 1)]
    bad_objects = [
        None,
        [],
        [c, s],
        (c, s),
        "cs",
        7,
        proof,
        {},
        {"c": c},
        {"s": s},
        {"c": c, "s": s, "x": []},
        {"c": c, "S": s},
        {"challenges": c, "responses": s},
        {"c": tuple(c), "s": s},
        {"c": c, "s": tuple(s)},
        {"c": c, "s": None},
        {"c": c[0], "s": s[0]},
        {"c": "".join(c), "s": "".join(s)},
        {"c": {"0": c[0], "1": c[1]}, "s": s},
        {"c": [], "s": []},
        {"c": c, "s": s[:1]},
        {"c": c[:1], "s": s},
        {"c": c + c[:1], "s": s},
        {"c": too_many, "s": too_many},
        {"c": [c[0].upper(), c[1]], "s": s},
        {"c": c, "s": [s[0], s[1].upper()]},
        {"c": [c[0][:-2], c[1]], "s": s},
        {"c": [c[0] + "00", c[1]], "s": s},
        {"c": ["0x" + c[0][2:], c[1]], "s": s},
        {"c": [" " + c[0][1:], c[1]], "s": s},
        {"c": [c[0][:62] + "  ", c[1]], "s": s},
        {"c": ["zz" * 32, c[1]], "s": s},
        {"c": [over, c[1]], "s": s},
        {"c": c, "s": [s[0], over]},
        {"c": c, "s": [s[0], scalar_to_hex(0)[:-1] + "g"]},
        {"c": [int(c[0], 16), int(c[1], 16)], "s": s},
        {"c": [1, 2], "s": [3, 4]},
        {"c": [True, False], "s": s},
        {"c": [None, c[1]], "s": s},
        {"c": [bytes.fromhex(c[0]), bytes.fromhex(c[1])], "s": s},
        {"c": [[c[0]], [c[1]]], "s": s},
    ]
    for bad in bad_objects:
        with pytest.raises(CryptoError):
            SetMembershipProof.from_obj(bad)
        with pytest.raises(CryptoError):
            SetMembershipProof.from_obj(bad, expected_size=2)


def test_from_obj_enforces_the_expected_size(bit_cases, triple_case):
    _, _, bit_proof = bit_cases[0]
    triple = triple_case[3]
    assert SetMembershipProof.from_obj(bit_proof.to_obj(), 2) == bit_proof
    assert SetMembershipProof.from_obj(triple.to_obj(), 3) == triple
    for obj, size in [(bit_proof.to_obj(), 1), (bit_proof.to_obj(), 3), (triple.to_obj(), 2),
                      (triple.to_obj(), MAX_SET_SIZE)]:
        with pytest.raises(CryptoError):
            SetMembershipProof.from_obj(obj, expected_size=size)
    for size in [0, -1, MAX_SET_SIZE + 1, True, "2", 2.0, [2]]:
        with pytest.raises(CryptoError):
            SetMembershipProof.from_obj(bit_proof.to_obj(), size)  # type: ignore[arg-type]


# -- batch verification ----------------------------------------------------------


@pytest.fixture(scope="module")
def batch_items(bit_cases, triple_case):
    """Valid items that differ in key, set, set size and context."""
    items = [(KEY, ct, (0, 1), proof, CTX) for ct, _, proof in bit_cases.values()]
    allowed, ct, _, proof = triple_case
    items.append((KEY, ct, allowed, proof, CTX))
    ct, r = encrypt(OTHER_KEY, 4)
    items.append((OTHER_KEY, ct, [4], prove_in_set(OTHER_KEY, ct, 4, r, [4], b"other"), b"other"))
    ct, r = encrypt(KEY, -1)
    wide = (-1, 0, 1, 2)
    items.append((KEY, ct, wide, prove_in_set(KEY, ct, -1, r, wide, b""), b""))
    return items


def test_batch_accepts_exactly_when_every_item_verifies(batch_items):
    assert all(verify_in_set(*item) for item in batch_items)
    assert verify_in_set_batch(batch_items) is True
    assert verify_in_set_batch(tuple(batch_items)) is True
    assert verify_in_set_batch(batch_items[:1]) is True
    assert verify_in_set_batch(batch_items + batch_items) is True
    assert verify_in_set_batch([list(item) for item in batch_items]) is True
    assert verify_in_set_batch([]) is True
    assert verify_in_set_batch(()) is True


def test_one_bad_item_anywhere_fails_the_batch(batch_items):
    batch_items = batch_items[:2] + batch_items[3:4]  # first, middle and last position
    assert verify_in_set_batch(batch_items) is True
    for position in range(len(batch_items)):
        key, ct, allowed, proof, context = batch_items[position]
        bad_variants = [
            (key, ct, allowed, proof, context + b"!"),
            (key, Ciphertext(ct.a, ct.b + G), allowed, proof, context),
            (key + G, ct, allowed, proof, context),
            (key, ct, tuple(v + 1 for v in allowed), proof, context),
            (
                key, ct, allowed,
                SetMembershipProof(
                    proof.challenges, _replace(proof.responses, 0, (proof.responses[0] + 1) % N)
                ),
                context,
            ),
            (
                key, ct, allowed,
                SetMembershipProof(
                    _replace(proof.challenges, -1, (proof.challenges[-1] + 1) % N), proof.responses
                ),
                context,
            ),
        ]
        for bad in bad_variants:
            assert verify_in_set(*bad) is False
            batch = list(batch_items)
            batch[position] = bad
            assert verify_in_set_batch(batch) is False


def test_batch_agrees_with_single_verification_on_mixed_input(batch_items):
    ct, r = encrypt(KEY, 2)
    forged = (KEY, ct, (0, 1), _reference_prove(KEY, ct, r, (0, 1), 0, CTX), CTX)
    swapped = (batch_items[0][0], batch_items[1][1], *batch_items[0][2:])
    candidates = [batch_items[0], forged, batch_items[3], swapped]
    single = [verify_in_set(*item) for item in candidates]
    assert single == [True, False, True, False]
    for mask in range(1 << len(candidates)):
        chosen = [i for i in range(len(candidates)) if mask >> i & 1]
        expected = all(single[i] for i in chosen)
        assert verify_in_set_batch([candidates[i] for i in chosen]) is expected


def test_batch_rejects_malformed_batches_and_items(batch_items):
    good = batch_items[0]
    key, ct, allowed, proof, context = good
    assert verify_in_set_batch(None) is False  # type: ignore[arg-type]
    assert verify_in_set_batch(good) is False  # one item instead of a list of items
    assert verify_in_set_batch(iter(batch_items)) is False  # type: ignore[arg-type]
    assert verify_in_set_batch({0: good}) is False  # type: ignore[arg-type]
    malformed = [
        None,
        (),
        (key, ct, allowed, proof),
        (key, ct, allowed, proof, context, b"extra"),
        (key, ct, proof, allowed, context),
        (INFINITY, ct, allowed, proof, context),
        (key, Ciphertext(INFINITY, ct.b), allowed, proof, context),
        (key, Ciphertext(ct.a, INFINITY), allowed, proof, context),
        (key, ct, (0, 0), proof, context),
        (key, ct, b"\x00\x01", proof, context),
        (key, ct, allowed, proof, "context"),
        (key, ct, allowed, None, context),
        (key, ct, allowed, SetMembershipProof((0, 0), (0, 0)), context),
        "abcde",
        {"key": key},
    ]
    for item in malformed:
        assert verify_in_set_batch([item]) is False  # type: ignore[list-item]
        assert verify_in_set_batch([good, item]) is False  # type: ignore[list-item]
        assert verify_in_set_batch([item, good]) is False  # type: ignore[list-item]


def test_batch_checks_shape_before_doing_any_arithmetic(batch_items, monkeypatch):
    calls = []
    real_check = bitproof._check

    def counting_check(*args):
        calls.append(args)
        return real_check(*args)

    monkeypatch.setattr(bitproof, "_check", counting_check)
    bad = (*batch_items[0][:3], SetMembershipProof((1,), (1,)), CTX)
    assert verify_in_set_batch(batch_items + [bad]) is False
    assert calls == []
    assert verify_in_set_batch(batch_items) is True
    assert len(calls) == len(batch_items)
