"""Independent security review: ring signatures, ElGamal, set-membership proofs, dlog.

These tests were written by a reviewer who did not write the modules.  Each
section states the question it settles.  The helpers at the top are a second,
naive implementation of the two proof systems (plain point arithmetic, no
``multi_mul``) that can also be told to cheat, which the real provers refuse
to do.

Tests marked "found by the review" failed against the code as it was handed
over and pass against the fix.
"""

from __future__ import annotations

import copy
import hashlib
import random
import secrets
import threading
from dataclasses import replace
from itertools import combinations, permutations, product
from math import factorial, isqrt
from typing import Any, Sequence

import pytest

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import bitproof, dlog, sigma
from medivote.crypto import ring as lsag
from medivote.crypto.bitproof import (
    MAX_SET_SIZE,
    SetMembershipProof,
    prove_bit,
    prove_in_set,
    verify_bit,
    verify_in_set,
    verify_in_set_batch,
)
from medivote.crypto.elgamal import Ciphertext, decrypt, decrypt_point, encrypt, sum_ciphertexts
from medivote.crypto.group import (
    G,
    INFINITY,
    N,
    P,
    Point,
    base_mul,
    hash_to_point,
    hash_to_scalar,
    random_scalar,
    scalar_inv,
    scalar_to_bytes,
)
from medivote.crypto.ring import RingSignature, check_ring, key_image, link_base, ring_digest, sign, verify
from medivote.errors import CryptoError, InvalidPoint

TAG = b"review/election-1"
OTHER_TAG = b"review/election-2"
MSG = b"review ballot digest"
CTX = b"review/election-1/ballot/pair-0-1"

SECRETS = [hash_to_scalar("review/ring/key", i.to_bytes(4, "big")) for i in range(8)]
KEYS = [base_mul(x) for x in SECRETS]
RING4 = KEYS[:4]

EG_SECRET = hash_to_scalar("review/elgamal/key")
EG_KEY = base_mul(EG_SECRET)


# -- independent implementations ----------------------------------------------


def _lsag_hash(
    ring: Sequence[Point], tag: bytes, image: Point, message: bytes, left: Point, right: Point
) -> int:
    digest = tagged_hash("medivote/ring/digest", *[member.to_bytes() for member in ring])
    return sigma.challenge(
        "lsag", digest, tag, image.to_bytes(), message, left.to_bytes(), right.to_bytes()
    )


def _lsag_walk(
    message: bytes, ring: Sequence[Point], signature: RingSignature, tag: bytes
) -> list[int]:
    """``c_0 .. c_n`` from the verification equations; valid iff ``c_n == c_0``."""
    base = hash_to_point("ring/link", tag)
    cs = [signature.c0]
    for member, s in zip(ring, signature.responses):
        left = G * s + member * cs[-1]
        right = base * s + signature.key_image * cs[-1]
        cs.append(_lsag_hash(ring, tag, signature.key_image, message, left, right))
    return cs


def _lsag_cheat(
    message: bytes,
    ring: Sequence[Point],
    index: int,
    secret: int,
    tag: bytes,
    image: Point | None = None,
    base: Point | None = None,
) -> RingSignature:
    """Textbook signer that claims ``index`` with any secret, image and second base."""
    if base is None:
        base = hash_to_point("ring/link", tag)
    if image is None:
        image = base * secret
    size = len(ring)
    k = random_scalar()
    c = _lsag_hash(ring, tag, image, message, G * k, base * k)
    cs, ss = [0] * size, [0] * size
    for step in range(1, size):
        i = (index + step) % size
        cs[i], ss[i] = c, random_scalar()
        c = _lsag_hash(ring, tag, image, message, G * ss[i] + ring[i] * c, base * ss[i] + image * c)
    cs[index], ss[index] = c, (k - c * secret) % N
    return RingSignature(image, cs[0], tuple(ss))


def _sm_commitments(key: Point, ct: Ciphertext, value: int, c: int, s: int) -> list[Point]:
    return [G * s - ct.a * c, key * s - (ct.b - G * value) * c]


def _sm_hash(
    key: Point, ct: Ciphertext, values: Sequence[int], commitments: Sequence[Point], context: bytes
) -> int:
    return sigma.challenge(
        "bitproof/set-membership",
        G.to_bytes(),
        key.to_bytes(),
        ct.a.to_bytes(),
        ct.b.to_bytes(),
        b"".join(scalar_to_bytes(v % N) for v in values),
        b"".join(point.to_bytes() for point in commitments),
        context,
    )


def _sm_verify(
    key: Point, ct: Ciphertext, values: Sequence[int], proof: SetMembershipProof, context: bytes
) -> bool:
    commitments: list[Point] = []
    for value, c, s in zip(values, proof.challenges, proof.responses, strict=True):
        commitments += _sm_commitments(key, ct, value, c, s)
    return sum(proof.challenges) % N == _sm_hash(key, ct, values, commitments, context)


def _sm_cheat(
    key: Point, ct: Ciphertext, r: int, values: Sequence[int], claimed: int, context: bytes
) -> SetMembershipProof:
    """Run the honest algorithm for branch ``claimed`` with ``r``, true or not."""
    cs = [random_scalar() for _ in values]
    ss = [random_scalar() for _ in values]
    w = random_scalar()
    commitments: list[Point] = []
    for i, value in enumerate(values):
        if i == claimed:
            commitments += [G * w, key * w]
        else:
            commitments += _sm_commitments(key, ct, value, cs[i], ss[i])
    c = _sm_hash(key, ct, values, commitments, context)
    cs[claimed] = (c - sum(x for i, x in enumerate(cs) if i != claimed)) % N
    ss[claimed] = (w + cs[claimed] * r) % N
    return SetMembershipProof(tuple(cs), tuple(ss))


class _ReplayableRng:
    """Stands in for the operating system generator and can be rewound.

    Rewinding models a restored virtual machine snapshot or a forked process:
    the generator hands out the same bytes a second time.  ``outputs`` is what
    an observer who knows the generator's state can compute.
    """

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self._counter = 0

    def _block(self, counter: int, size: int) -> bytes:
        return hashlib.shake_256(self._seed + counter.to_bytes(8, "big")).digest(size)

    def token_bytes(self, size: int = 32) -> bytes:
        self._counter += 1
        return self._block(self._counter, size)

    def randbelow(self, bound: int) -> int:
        self._counter += 1
        return int.from_bytes(self._block(self._counter, 48), "big") % bound

    def rewind(self) -> None:
        self._counter = 0

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(secrets, "token_bytes", self.token_bytes)
        monkeypatch.setattr(secrets, "randbelow", self.randbelow)

    def outputs(self, count: int) -> set[int]:
        """Every scalar ``random_scalar`` could have returned from the first draws."""
        return {
            int.from_bytes(self._block(counter, 48), "big") % (N - 1) + 1
            for counter in range(1, count + 1)
        }


def _is_prime(n: int) -> bool:
    """Miller-Rabin with the first 40 primes as bases (ample for a fixed 256-bit input)."""
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79,
             83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173]
    if n < 2:
        return False
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


# =============================================================================
# The group: is there a small-order component to add to a key image?
# =============================================================================


def test_the_curve_has_prime_order_and_cofactor_one() -> None:
    assert _is_prime(P) and _is_prime(N)
    # G has order exactly N: (N-1)*G == -G with real arithmetic (N*G itself is
    # short-circuited by the scalar reduction), and N is prime.
    assert G * (N - 1) == -G and (G * (N - 1) + G).is_infinity
    # Hasse: the curve has between P+1-2*sqrt(P) and P+1+2*sqrt(P) points, and
    # N divides that number.  Twice N is already above the upper bound, so the
    # number of points is N itself: cofactor 1, no element of small order.
    bound = 2 * (isqrt(P) + 1)
    assert abs(N - (P + 1)) <= bound
    assert 2 * N > P + 1 + bound
    # So every point that decodes generates the whole group ...
    for label in range(4):
        point = hash_to_point("review/any-point", bytes([label]))
        assert point * (N - 1) == -point
        assert Point.from_bytes(point.to_bytes()) == point
    # ... and an x coordinate on the twist (where small subgroups would live)
    # does not decode at all.
    twist_x = next(x for x in range(1, 50) if pow(x**3 + 7, (P - 1) // 2, P) == P - 1)
    for prefix in (2, 3):
        with pytest.raises(InvalidPoint):
            Point.from_bytes(bytes([prefix]) + twist_x.to_bytes(32, "big"))
    # The only point of order 2 would have y == 0; there is none.
    assert pow(P - 7, (P - 1) // 3, P) != 1  # -7 is not a cube modulo P


def test_a_key_image_has_exactly_one_encoding() -> None:
    signature = sign(MSG, RING4, SECRETS[0], TAG)
    obj = signature.to_obj()
    image = signature.key_image
    assert obj["key_image"] == image.to_hex()
    flipped = ("03" if obj["key_image"].startswith("02") else "02") + obj["key_image"][2:]
    other = RingSignature.from_obj({**obj, "key_image": flipped})
    assert other.key_image == -image  # the other parity is another point: the negated image
    assert not verify(MSG, RING4, other, TAG)
    uncompressed = "04" + image.x.to_bytes(32, "big").hex() + image.y.to_bytes(32, "big").hex()
    for bad in (obj["key_image"].upper(), uncompressed, obj["key_image"] + "00", "00" * 33):
        with pytest.raises(CryptoError):
            RingSignature.from_obj({**obj, "key_image": bad})


# =============================================================================
# LSAG: is the key image fully bound?
# =============================================================================


def test_one_key_cannot_get_a_second_image_accepted() -> None:
    index, x = 1, SECRETS[1]
    base = link_base(TAG)
    honest = key_image(x, TAG)
    assert verify(MSG, RING4, _lsag_cheat(MSG, RING4, index, x, TAG), TAG)  # the helper is sound
    other_base = link_base(OTHER_TAG)
    candidates = {
        "negated image": -honest,
        "image of the negated key": base * (N - x),
        "image plus the base": honest + base,
        "image plus G": honest + G,
        "doubled image": honest * 2,
        "image in another election": other_base * x,
        "public key as image": KEYS[index],
        "another member's image": key_image(SECRETS[2], TAG),
    }
    for name, image in candidates.items():
        assert image != honest, name
        # the member runs the real algorithm with the image it would like to have
        assert not verify(MSG, RING4, _lsag_cheat(MSG, RING4, index, x, TAG, image=image), TAG), name
    # ... or runs the whole protocol over a second base of its choosing
    for name, second in {"another tag's base": other_base, "G": G, "a random base": base * 5}.items():
        forged = _lsag_cheat(MSG, RING4, index, x, TAG, base=second)
        assert forged.key_image == second * x != honest, name
        assert not verify(MSG, RING4, forged, TAG), name
        assert not verify(MSG, RING4, forged, OTHER_TAG), name
    # with the right base the same construction is the honest signature
    assert _lsag_cheat(MSG, RING4, index, x, TAG, base=base).key_image == honest


def test_the_link_base_depends_on_the_tag_only_and_is_bound_into_every_step() -> None:
    x = SECRETS[0]
    rings = [KEYS[:1], KEYS[:3], [KEYS[5], KEYS[0]], list(reversed(KEYS[:4]))]
    images = {sign(MSG, ring, x, TAG).key_image for ring in rings}
    assert images == {link_base(TAG) * x}  # the ring never enters the image
    # Every challenge of the walk changes when only the tag changes, so no step
    # of a signature can be reused under another base.
    signature = sign(MSG, RING4, x, TAG)
    here = _lsag_walk(MSG, RING4, signature, TAG)
    there = _lsag_walk(MSG, RING4, signature, OTHER_TAG)
    assert here[-1] == here[0] and there[-1] != there[0]
    assert all(a != b for a, b in zip(here[1:], there[1:]))


def test_a_signature_does_not_move_to_another_ring_with_the_same_key() -> None:
    x, public = SECRETS[1], KEYS[1]
    ring_a = [KEYS[0], public, KEYS[2], KEYS[3]]
    signature = sign(MSG, ring_a, x, TAG)
    assert verify(MSG, ring_a, signature, TAG)
    other_rings = [
        [KEYS[4], public, KEYS[5], KEYS[6]],  # same key, same position, other neighbours
        [KEYS[0], public, KEYS[2], KEYS[4]],  # one neighbour replaced
        [public, KEYS[0], KEYS[2], KEYS[3]],  # same set, other order
        [KEYS[2], KEYS[3], KEYS[0], public],
        [KEYS[0], public, KEYS[2], -KEYS[3]],
    ]
    for ring_b in other_rings:
        assert ring_digest(ring_b) != ring_digest(ring_a)
        assert not verify(MSG, ring_b, signature, TAG)
        # yet the signer's image is the same in every one of them: a key that
        # sits in two of an election's rings still has a single nullifier
        again = sign(MSG, ring_b, x, TAG)
        assert verify(MSG, ring_b, again, TAG) and again.key_image == signature.key_image
    for ring_b in ([public], [KEYS[0], public], ring_a + [KEYS[4]]):  # sub-ring and super-ring
        assert not verify(MSG, ring_b, signature, TAG)
        resized = signature.responses[: len(ring_b)] + (7,) * (len(ring_b) - 4)
        assert not verify(MSG, ring_b, replace(signature, responses=resized), TAG)


def test_related_keys_on_the_roll_give_one_holder_two_nullifiers() -> None:
    # What the ring layer cannot prevent and the roll therefore must: whoever
    # holds x also holds N - x and x + 1.  If the matching public keys are on
    # the roll as well, that one person casts two accepted ballots.
    x = SECRETS[0]
    base = link_base(TAG)
    for other_secret, relation in [(N - x, -key_image(x, TAG)), (x + 1, key_image(x, TAG) + base)]:
        ring = [KEYS[0], base_mul(other_secret), KEYS[1]]
        check_ring(ring)  # distinct points: nothing for the ring layer to object to
        first = sign(MSG, ring, x, TAG)
        second = sign(MSG, ring, other_secret, TAG)
        assert verify(MSG, ring, first, TAG) and verify(MSG, ring, second, TAG)
        assert first.key_image != second.key_image
        assert second.key_image == relation  # the relation is public, so it can be audited
        # The position still decides the image: x cannot answer for the related
        # entry while showing its own image, nor the other way round.
        assert not verify(MSG, ring, _lsag_cheat(MSG, ring, 1, x, TAG), TAG)
        assert not verify(
            MSG, ring, _lsag_cheat(MSG, ring, 0, x, TAG, image=second.key_image), TAG
        )
    # A negated key shares its x coordinate with the original, which is the
    # cheap check the roll can make.
    assert base_mul(N - x).x == KEYS[0].x and base_mul(N - x) != KEYS[0]


# =============================================================================
# LSAG: malleability
# =============================================================================


def test_a_third_party_cannot_produce_a_second_signature_from_a_valid_one() -> None:
    signature = sign(MSG, RING4, SECRETS[2], TAG)
    image, c0, s = signature.key_image, signature.c0, signature.responses
    walk = _lsag_walk(MSG, RING4, signature, TAG)
    assert walk[-1] == c0
    negated = tuple(N - value for value in s)
    variants: dict[str, RingSignature] = {
        "everything negated": RingSignature(-image, N - c0, negated),
        "image and responses negated": RingSignature(-image, c0, negated),
        "responses negated": RingSignature(image, c0, negated),
        "challenge negated": RingSignature(image, N - c0, s),
        "responses reversed": RingSignature(image, c0, s[::-1]),
        "walk started one step later": RingSignature(image, walk[1], s[1:] + s[:1]),
        "walk's second challenge as c0": RingSignature(image, walk[1], s),
        "responses scaled": RingSignature(image, c0, tuple(value * 2 % N for value in s)),
        "everything scaled": RingSignature(image * 2, c0 * 2 % N, tuple(v * 2 % N for v in s)),
    }
    for name, variant in variants.items():
        assert variant != signature, name
        assert not verify(MSG, RING4, variant, TAG), name
    # Scalars that are equal modulo N but written differently are refused, so
    # the same signature has one in-memory form and one wire form.
    for index in range(4):
        shifted = s[:index] + (s[index] + N,) + s[index + 1 :]
        assert not verify(MSG, RING4, replace(signature, responses=shifted), TAG)
    assert not verify(MSG, RING4, replace(signature, c0=c0 + N), TAG)
    wire = canonical_bytes(signature.to_obj())
    assert canonical_bytes(RingSignature.from_obj(canonical_loads(wire), 4).to_obj()) == wire


def test_the_signer_can_sign_again_so_the_nullifier_must_be_the_image_alone() -> None:
    x = SECRETS[3]
    first = sign(MSG, RING4, x, TAG)
    second = sign(MSG, RING4, x, TAG)
    assert verify(MSG, RING4, first, TAG) and verify(MSG, RING4, second, TAG)
    # Two different valid signatures on the same message: different bytes,
    # different hashes, one image.  A double-vote rule keyed on anything but
    # the image would let the second one through.
    assert first != second
    assert canonical_bytes(first.to_obj()) != canonical_bytes(second.to_obj())
    assert first.key_image == second.key_image == key_image(x, TAG)


# =============================================================================
# LSAG: signer anonymity inside sign()
# =============================================================================


def test_signing_does_the_same_work_for_every_signer_position(monkeypatch: pytest.MonkeyPatch) -> None:
    trace: list[str] = []

    def traced(name: str) -> Any:
        real = getattr(lsag, name)

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            trace.append(name)
            return real(*args, **kwargs)

        return wrapper

    for name in ("base_mul", "multi_mul", "challenge", "derive_nonce", "link_base"):
        monkeypatch.setattr(lsag, name, traced(name))
    real_token = secrets.token_bytes
    real_below = secrets.randbelow

    def token(size: int = 32) -> bytes:
        trace.append("os-random")
        return real_token(size)

    def below(bound: int) -> int:
        trace.append("os-random")
        return real_below(bound)

    monkeypatch.setattr(secrets, "token_bytes", token)
    monkeypatch.setattr(secrets, "randbelow", below)
    ring = KEYS[:5]
    traces = []
    for index in range(5):
        trace.clear()
        signature = sign(MSG, ring, SECRETS[index], TAG)
        traces.append(tuple(trace))
        assert len(signature.responses) == 5
    # The same calls in the same order wherever the signer sits: the position
    # shows neither in the operations performed nor in the randomness consumed.
    assert len(set(traces)) == 1
    assert traces[0].count("multi_mul") == 8 and traces[0].count("challenge") == 5


def test_a_replayed_generator_does_not_single_out_the_signer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Found by the review: simulated responses came straight from the generator.

    The generator's state is replayed: a device restored from a snapshot, or
    two voting machines cloned from one image.  The nonce was hedged, so the
    key stayed safe, but the other members' responses were the generator's
    raw output, handed out in ring order starting after the signer.

    * One voter signing two different ballots: every response repeated except
      the signer's own, which marks the signer (the second ballot is rejected
      as a double vote, but the network has seen it).
    * Two voters on cloned machines: both ballots are accepted, and the same
      values turn up in both signatures shifted by the distance between the
      two signers, which gives away both positions.
    """
    rng = _ReplayableRng(b"review/snapshot")
    rng.install(monkeypatch)
    ring, index = KEYS[:6], 4
    first = sign(b"ballot A", ring, SECRETS[index], TAG)
    rng.rewind()
    second = sign(b"ballot B", ring, SECRETS[index], TAG)
    assert verify(b"ballot A", ring, first, TAG) and verify(b"ballot B", ring, second, TAG)
    repeated = [i for i in range(6) if first.responses[i] == second.responses[i]]
    assert repeated == []
    # Nor does knowing the generator's output help without the key: no
    # response of either signature is something the generator handed out.
    known = rng.outputs(64)
    assert not known & {*first.responses, *second.responses}
    # The same state and the same statement give the same signature (nothing
    # else is mixed in), and another signer gets unrelated values from it.
    rng.rewind()
    assert sign(b"ballot A", ring, SECRETS[index], TAG) == first
    rng.rewind()
    neighbour = sign(b"ballot C", ring, SECRETS[index - 1], TAG)
    assert verify(b"ballot C", ring, neighbour, TAG)
    assert not {*neighbour.responses} & {*first.responses, *second.responses}
    assert not known & {*neighbour.responses}


def test_a_retry_reuses_nothing_even_with_a_stuck_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    """Found by the review: a retry re-derived the same nonce when the generator was stuck."""
    monkeypatch.setattr(secrets, "token_bytes", lambda size=32: bytes(size))
    monkeypatch.setattr(secrets, "randbelow", lambda bound: 6)
    derived: list[int] = []
    real_nonce, real_challenge = sigma.derive_nonce, sigma.challenge
    calls = 0

    def recording(secret: int, tag: str, *parts: bytes) -> int:
        derived.append(real_nonce(secret, tag, *parts))
        return derived[-1]

    def zero_at_the_last_step(tag: str, *parts: bytes) -> int:
        nonlocal calls
        calls += 1
        return 0 if calls == 4 else real_challenge(tag, *parts)

    monkeypatch.setattr(lsag, "derive_nonce", recording)
    monkeypatch.setattr(lsag, "challenge", zero_at_the_last_step)
    signature = sign(MSG, RING4, SECRETS[1], TAG)
    assert calls == 8  # one spoiled attempt of four steps, one clean attempt
    # Two attempts, each with one nonce and three simulated responses, and no
    # value of the abandoned attempt comes back in the second.
    assert len(derived) == 8 and len(set(derived)) == 8
    assert set(signature.responses) - set(derived[4:]) == {signature.responses[1]}
    assert _lsag_walk(MSG, RING4, signature, TAG)[-1] == signature.c0


def test_ring_checks_do_not_crash_on_a_sequence_too_long_to_measure() -> None:
    """Found by the review: ``len(range(10**30))`` raises OverflowError, not CryptoError."""
    signature = sign(MSG, RING4, SECRETS[0], TAG)
    endless: Any = range(10**30)
    assert verify(MSG, endless, signature, TAG) is False
    for refuse in (check_ring, ring_digest):
        with pytest.raises(CryptoError):
            refuse(endless)
    with pytest.raises(CryptoError):
        sign(MSG, endless, SECRETS[0], TAG)
    for other in (range(4), range(5000)):
        assert verify(MSG, other, signature, TAG) is False  # type: ignore[arg-type]


def test_verify_at_the_scalar_boundaries() -> None:
    image = key_image(SECRETS[0], TAG)
    for c0, s in product((1, N - 1), repeat=2):
        assert verify(MSG, KEYS[:2], RingSignature(image, c0, (s, s)), TAG) is False
    for c0, s in [(0, 1), (N, 1), (1, 0), (1, N), (-1, 1), (1, -1), (2**256, 1), (1, 2**256)]:
        assert verify(MSG, KEYS[:2], RingSignature(image, c0, (s, 1)), TAG) is False


# =============================================================================
# Set-membership proofs: soundness of the OR composition as implemented
# =============================================================================


def test_special_soundness_forked_proofs_give_up_the_witness(monkeypatch: pytest.MonkeyPatch) -> None:
    # Rewind the prover: same commitments (a stuck generator repeats the nonce
    # and the simulated branches), two different hashes.  Exactly one branch
    # challenge can differ, and from that branch the witness falls out.  This
    # is the knowledge-soundness argument run as code; it is also why the
    # nonce must never repeat across different challenges.
    monkeypatch.setattr(secrets, "token_bytes", lambda size=32: bytes(size))
    real = sigma.challenge
    fork = {"offset": 0}

    def forked(tag: str, *parts: bytes) -> int:
        return (real(tag, *parts) + fork["offset"]) % N

    monkeypatch.setattr(bitproof, "challenge", forked)
    allowed = (0, 1, 2, 3)
    for value in allowed:
        ct, r = encrypt(EG_KEY, value, hash_to_scalar("review/fork", bytes([value])))
        proofs = []
        for offset in (0, 1):
            fork["offset"] = offset
            proofs.append(prove_in_set(EG_KEY, ct, value, r, allowed, CTX))
            assert verify_in_set(EG_KEY, ct, allowed, proofs[-1], CTX)
        first, second = proofs
        for v, c1, s1, c2, s2 in zip(
            allowed, first.challenges, first.responses, second.challenges, second.responses
        ):
            assert _sm_commitments(EG_KEY, ct, v, c1, s1) == _sm_commitments(EG_KEY, ct, v, c2, s2)
        differing = [i for i in range(4) if first.challenges[i] != second.challenges[i]]
        assert differing == [allowed.index(value)]
        i = differing[0]
        extracted = (
            (first.responses[i] - second.responses[i])
            * scalar_inv(first.challenges[i] - second.challenges[i])
            % N
        )
        assert extracted == r
        assert G * extracted == ct.a and EG_KEY * extracted == ct.b - G * allowed[i]
        for j in range(4):
            if j != i:  # and it is a witness for no other branch
                assert EG_KEY * extracted != ct.b - G * allowed[j]
    fork["offset"] = 0


def test_completeness_for_every_branch_of_every_set_size() -> None:
    for size in (1, 2, 3, 5, MAX_SET_SIZE):
        allowed = tuple(range(10, 10 + size))
        for real in {0, size // 2, size - 1}:
            ct, r = encrypt(EG_KEY, allowed[real])
            proof = prove_in_set(EG_KEY, ct, allowed[real], r, allowed, CTX)
            assert verify_in_set(EG_KEY, ct, allowed, proof, CTX)
            assert _sm_verify(EG_KEY, ct, allowed, proof, CTX)
            # the textbook prover's proofs are accepted by the module as well
            assert verify_in_set(EG_KEY, ct, allowed, _sm_cheat(EG_KEY, ct, r, allowed, real, CTX), CTX)


def test_no_strategy_of_the_textbook_prover_works_for_a_false_statement() -> None:
    allowed = (0, 1, 2)
    for value in (3, -1, N - 2, 7):
        ct, r = encrypt(EG_KEY, value)
        with pytest.raises(CryptoError):
            prove_in_set(EG_KEY, ct, value, r, allowed, CTX)
        for claimed in range(3):
            with pytest.raises(CryptoError):
                prove_in_set(EG_KEY, ct, allowed[claimed], r, allowed, CTX)
            forged = _sm_cheat(EG_KEY, ct, r, allowed, claimed, CTX)
            assert not verify_in_set(EG_KEY, ct, allowed, forged, CTX)
            assert not _sm_verify(EG_KEY, ct, allowed, forged, CTX)  # both verifiers agree
        # simulate every branch, then let one challenge absorb the difference
        cs = [random_scalar() for _ in allowed]
        ss = [random_scalar() for _ in allowed]
        commitments: list[Point] = []
        for v, c, s in zip(allowed, cs, ss):
            commitments += _sm_commitments(EG_KEY, ct, v, c, s)
        target = _sm_hash(EG_KEY, ct, allowed, commitments, CTX)
        for absorb in range(3):
            patched = list(cs)
            patched[absorb] = (target - sum(cs) + cs[absorb]) % N
            assert sum(patched) % N == target
            assert not verify_in_set(EG_KEY, ct, allowed, SetMembershipProof(tuple(patched), tuple(ss)), CTX)


def test_the_challenge_split_is_checked_modulo_the_order() -> None:
    allowed = tuple(range(MAX_SET_SIZE))
    ct, r = encrypt(EG_KEY, 9)
    proof = prove_in_set(EG_KEY, ct, 9, r, allowed, CTX)
    assert verify_in_set(EG_KEY, ct, allowed, proof, CTX)
    # Fifteen uniform scalars stay below N together with probability 1/15!,
    # so the integer sum has wrapped and only the reduction makes this verify.
    assert sum(proof.challenges) > N
    assert all(0 <= c < N for c in proof.challenges)
    # Moving weight between two branches keeps the sum and must still fail:
    # each challenge is tied to its own branch's commitments.
    for i, j in [(0, 1), (9, 3), (15, 9)]:
        cs = list(proof.challenges)
        cs[i], cs[j] = (cs[i] + 1) % N, (cs[j] - 1) % N
        assert sum(cs) % N == sum(proof.challenges) % N
        assert not verify_in_set(EG_KEY, ct, allowed, replace(proof, challenges=tuple(cs)), CTX)
    # A challenge or response written as c + N, or as a negative number, is
    # not a second way to write the same proof.
    for field in ("challenges", "responses"):
        for index in (0, 9, 15):
            for shift in (N, -N):
                scalars = list(getattr(proof, field))
                scalars[index] += shift
                changed = replace(proof, **{field: tuple(scalars)})
                assert not verify_in_set(EG_KEY, ct, allowed, changed, CTX)
        # ... although the group equations cannot tell the difference
        assert _sm_verify(EG_KEY, ct, allowed, changed, CTX)


def test_allowed_values_that_are_equal_modulo_the_order() -> None:
    ct, r = encrypt(EG_KEY, 1)
    proof = prove_bit(EG_KEY, ct, 1, r, CTX)
    duplicates: list[Any] = [(0, N), (1, N + 1), (0, 1, N), (0, 1, 1 - N), (-1, N - 1), (N, 2 * N), (1, 1)]
    for allowed in duplicates:
        with pytest.raises(CryptoError):
            prove_in_set(EG_KEY, ct, 1, r, allowed, CTX)
        assert verify_in_set(EG_KEY, ct, allowed, proof, CTX) is False
        padded = SetMembershipProof(
            (proof.challenges + proof.challenges)[: len(allowed)],
            (proof.responses + proof.responses)[: len(allowed)],
        )
        assert verify_in_set(EG_KEY, ct, allowed, padded, CTX) is False
    # Lists that are the same modulo N element by element are the same
    # statement (the hash covers the reduced values), not a different one.
    for same in [(N, N + 1), (0, 1 - N), [0, 1], (2 * N, 1)]:
        assert verify_in_set(EG_KEY, ct, same, proof, CTX)
    # A proof for a list says nothing about a list that merely contains it.
    assert not verify_in_set(EG_KEY, ct, (1, 0), proof, CTX)
    assert not verify_in_set(EG_KEY, ct, (0, 1, 2), proof, CTX)
    assert not verify_in_set(EG_KEY, ct, (1,), proof, CTX)


# =============================================================================
# Set-membership proofs: degenerate keys and ciphertexts
# =============================================================================


def test_the_key_g_opens_no_hole_in_the_proof() -> None:
    # K == G: both bases of the Chaum-Pedersen pair coincide.  Anybody can
    # decrypt (the secret key is 1), but the proof still proves the bit.
    for bit in (0, 1):
        ct, r = encrypt(G, bit)
        assert ct.b == ct.a + G * bit
        proof = prove_bit(G, ct, bit, r, CTX)
        assert verify_bit(G, ct, proof, CTX) and _sm_verify(G, ct, (0, 1), proof, CTX)
        assert decrypt(1, ct, 1) == bit
        assert not verify_bit(EG_KEY, ct, proof, CTX)
        with pytest.raises(CryptoError):
            prove_bit(G, ct, 1 - bit, r, CTX)
    outside, r = encrypt(G, 2)
    for claimed in (0, 1):
        assert not verify_bit(G, outside, _sm_cheat(G, outside, r, (0, 1), claimed, CTX), CTX)


def test_randomness_equal_to_the_secret_key_or_one() -> None:
    # a == K means r == x: only the key holder can make (and prove) it.
    for r in (EG_SECRET, 1):
        for bit in (0, 1):
            ct, used = encrypt(EG_KEY, bit, r)
            assert used == r and ct.a == (EG_KEY if r == EG_SECRET else G)
            proof = prove_bit(EG_KEY, ct, bit, r, CTX)
            assert verify_bit(EG_KEY, ct, proof, CTX)
            assert decrypt(EG_SECRET, ct, 1) == bit
            with pytest.raises(CryptoError):
                prove_bit(EG_KEY, ct, 1 - bit, r, CTX)
            assert not verify_bit(EG_KEY, ct, _sm_cheat(EG_KEY, ct, r, (0, 1), 1 - bit, CTX), CTX)
    # Somebody without x who sets a = K has no witness at all.
    stranger = Ciphertext(EG_KEY, G)
    for claimed in (0, 1):
        for guess in (1, random_scalar()):
            forged = _sm_cheat(EG_KEY, stranger, guess, (0, 1), claimed, CTX)
            assert not verify_bit(EG_KEY, stranger, forged, CTX)


def test_a_second_component_equal_to_an_allowed_value_in_the_clear() -> None:
    # b == 1*G with a != infinity is NOT an encryption of 1: it encrypts
    # 1 - r*x.  The branch for 1 then has b - 1*G at infinity, which must not
    # make that branch free.
    r = random_scalar()
    looks_like_one = Ciphertext(G * r, G)
    plaintext = decrypt_point(EG_SECRET, looks_like_one)
    assert plaintext not in (INFINITY, G)
    for claimed in (0, 1):
        with pytest.raises(CryptoError):
            prove_bit(EG_KEY, looks_like_one, claimed, r, CTX)
        forged = _sm_cheat(EG_KEY, looks_like_one, r, (0, 1), claimed, CTX)
        assert not verify_bit(EG_KEY, looks_like_one, forged, CTX)
    assert not verify_in_set(
        EG_KEY, looks_like_one, (1,), _sm_cheat(EG_KEY, looks_like_one, r, (1,), 0, CTX), CTX
    )
    # The key holder can arrange r*x == 1, which makes it an encryption of 0
    # whose b happens to be G.  It is provable as 0 (the branch for 1 is
    # simulated with an infinite shift) and as nothing else.
    r = scalar_inv(EG_SECRET)
    zero, _ = encrypt(EG_KEY, 0, r)
    assert zero.b == G and decrypt(EG_SECRET, zero, 1) == 0
    proof = prove_bit(EG_KEY, zero, 0, r, CTX)
    assert verify_bit(EG_KEY, zero, proof, CTX) and _sm_verify(EG_KEY, zero, (0, 1), proof, CTX)
    with pytest.raises(CryptoError):
        prove_bit(EG_KEY, zero, 1, r, CTX)
    assert not verify_bit(EG_KEY, zero, _sm_cheat(EG_KEY, zero, r, (0, 1), 1, CTX), CTX)
    assert not verify_in_set(EG_KEY, zero, (1,), _sm_cheat(EG_KEY, zero, r, (1,), 0, CTX), CTX)


def test_a_proof_is_not_reusable_anywhere_else() -> None:
    ct, r = encrypt(EG_KEY, 1)
    proof = prove_bit(EG_KEY, ct, 1, r, CTX)
    assert verify_bit(EG_KEY, ct, proof, CTX)
    same_bit, _ = encrypt(EG_KEY, 1)
    elsewhere = [
        (EG_KEY, same_bit, (0, 1), CTX),  # another ciphertext of the same bit
        (EG_KEY, Ciphertext(ct.a, ct.b + G), (0, 1), CTX),  # the bit shifted homomorphically
        (EG_KEY, Ciphertext(ct.a, ct.b + G), (1, 2), CTX),  # ... with the list shifted along
        (EG_KEY, ct + ct, (0, 2), CTX),
        (EG_KEY, -ct, (0, -1), CTX),
        (EG_KEY, Ciphertext(ct.b, ct.a), (0, 1), CTX),
        (G * (EG_SECRET + 1), ct, (0, 1), CTX),
        (-EG_KEY, ct, (0, 1), CTX),
        (EG_KEY, ct, (0, 1), CTX + b"\x00"),  # the same ciphertext copied into another ballot
        (EG_KEY, ct, (0, 1), b""),
        (EG_KEY, ct, (1, 0), CTX),
        (EG_KEY, ct, (0, 1, 2), CTX),
    ]
    for key, other, allowed, context in elsewhere:
        assert not verify_in_set(key, other, allowed, proof, context)
        if len(allowed) == 2:
            assert not _sm_verify(key, other, allowed, proof, context)
    assert verify_in_set_batch([(EG_KEY, ct, (0, 1), proof, CTX)])


def test_a_single_branch_proof_is_not_interchangeable_with_a_plain_dleq_proof() -> None:
    # With one allowed value the proof is a bare equality-of-logs proof with
    # the same algebra as sigma.dleq, which trustees use for decryption
    # shares.  The domain tag (and transcript layout) is what keeps a voter's
    # proof from being read as the other kind, and the other way round.
    ct, r = encrypt(EG_KEY, 5)
    proof = prove_in_set(EG_KEY, ct, 5, r, (5,), CTX)
    assert verify_in_set(EG_KEY, ct, (5,), proof, CTX)
    shifted = ct.b - G * 5
    as_dleq = sigma.SigmaProof(proof.challenges[0], proof.responses[0])
    assert not sigma.dleq_verify(G, ct.a, EG_KEY, shifted, as_dleq, CTX)
    real_dleq = sigma.dleq_prove(r, G, EG_KEY, CTX)
    assert sigma.dleq_verify(G, ct.a, EG_KEY, shifted, real_dleq, CTX)
    as_membership = SetMembershipProof((real_dleq.c,), (real_dleq.s,))
    assert not verify_in_set(EG_KEY, ct, (5,), as_membership, CTX)


def test_only_decodable_proofs_can_be_encoded() -> None:
    """Found by the review: ``to_obj`` wrote objects that ``from_obj`` refuses."""
    unencodable: list[Any] = [
        SetMembershipProof((), ()),
        SetMembershipProof((1, 2, 3), (1,)),
        SetMembershipProof((1,), (1, 2)),
        SetMembershipProof(tuple(range(MAX_SET_SIZE + 1)), tuple(range(MAX_SET_SIZE + 1))),
        SetMembershipProof([1, 2], [3, 4]),  # type: ignore[arg-type]
        SetMembershipProof((1, 2), [3, 4]),  # type: ignore[arg-type]
        SetMembershipProof(None, None),  # type: ignore[arg-type]
        SetMembershipProof((N,), (1,)),
        SetMembershipProof((1,), (-1,)),
        SetMembershipProof((True,), (1,)),
    ]
    for bad in unencodable:
        with pytest.raises(CryptoError):
            bad.to_obj()
    for size in (1, 2, MAX_SET_SIZE):
        good = SetMembershipProof(tuple(range(size)), tuple(range(size, 2 * size)))
        assert SetMembershipProof.from_obj(good.to_obj(), expected_size=size) == good


# =============================================================================
# Decoders: only the documented error, and one encoding per object
# =============================================================================

_FUZZ_ATOMS: list[Any] = [
    None, True, False, 0, 1, -1, 2**53, 2**256, 1.5, "", "00", "zz", "0" * 64, "f" * 64,
    "0" * 66, "02" + "0" * 64, b"", b"\x00" * 32, [], {}, (), "\u0661" * 64, "A" * 64, " " * 64,
    "0x" + "0" * 62, G, INFINITY, set(), range(3), range(10**30),
]


def _mutate(rnd: random.Random, obj: Any, depth: int = 0) -> Any:
    """A structure-aware mutation of a wire object (drop, add, retype, corrupt)."""
    if rnd.random() < 0.15 or depth > 3:
        return rnd.choice(_FUZZ_ATOMS)
    if isinstance(obj, dict):
        out = dict(obj)
        op = rnd.random()
        if op < 0.2 and out:
            out.pop(rnd.choice(list(out)))
        elif op < 0.4:
            extra_key = rnd.choice(["x", "c0", "s", "c", "a", "b", "key_image", "", 5, None])
            out[extra_key] = _mutate(rnd, None, depth + 1)
        elif out:
            key = rnd.choice(list(out))
            out[key] = _mutate(rnd, out[key], depth + 1)
        return out
    if isinstance(obj, list):
        items = list(obj)
        op = rnd.random()
        if op < 0.2 and items:
            items.pop(rnd.randrange(len(items)))
        elif op < 0.4:
            items.insert(rnd.randrange(len(items) + 1), _mutate(rnd, None, depth + 1))
        elif op < 0.5:
            items = items * rnd.choice([0, 2, 300, 2000])
        elif op < 0.6:
            return tuple(items)
        elif items:
            i = rnd.randrange(len(items))
            items[i] = _mutate(rnd, items[i], depth + 1)
        return items
    if isinstance(obj, str) and obj:
        op = rnd.random()
        if op < 0.25:
            return obj.upper()
        if op < 0.55:
            i = rnd.randrange(len(obj))
            return obj[:i] + rnd.choice("0123456789abcdefg xZ\n") + obj[i + 1 :]
        if op < 0.7:
            return obj[:-1]
        if op < 0.85:
            return obj + rnd.choice(["0", "00", " "])
    return rnd.choice(_FUZZ_ATOMS)


def test_decoders_raise_only_the_documented_error_and_have_one_encoding_per_object() -> None:
    rnd = random.Random(20261216)  # test code: a fixed seed makes a failure reproducible
    signature = sign(MSG, KEYS[:3], SECRETS[1], TAG)
    ct, r = encrypt(EG_KEY, 1)
    proof = prove_bit(EG_KEY, ct, 1, r, CTX)
    cases: list[tuple[Any, Any, tuple[tuple[int, ...], ...]]] = [
        (RingSignature.from_obj, signature.to_obj(), ((), (3,), (2,))),
        (SetMembershipProof.from_obj, proof.to_obj(), ((), (2,), (3,))),
        (Ciphertext.from_obj, ct.to_obj(), ((),)),
    ]
    decoded = 0
    for round_ in range(6000):
        decode, seed, extras = cases[round_ % 3]
        obj = _mutate(rnd, copy.deepcopy(seed))
        for extra in extras:
            try:
                value = decode(obj, *extra)
            except CryptoError:  # InvalidPoint is a CryptoError; anything else fails the test
                continue
            decoded += 1
            # whatever decodes is written back as exactly what was read
            assert value.to_obj() == obj
    assert decoded > 100  # the mutations do reach the accepting path


def test_verifiers_never_raise_and_accept_only_the_genuine_input() -> None:
    rnd = random.Random(7)
    ring = KEYS[:3]
    signature = sign(MSG, ring, SECRETS[1], TAG)
    ct, r = encrypt(EG_KEY, 1)
    proof = prove_bit(EG_KEY, ct, 1, r, CTX)
    scalars: list[Any] = [0, 1, N - 1, N, -1, 2**256, True, None, "1", 1.0, signature.c0]
    points: list[Any] = [G, INFINITY, None, 5, ring[0], -ring[0], signature.key_image, signature.key_image]
    rings: list[Any] = [ring, tuple(ring), ring[:1], [], None, [G, G], ring + [INFINITY], range(10**30)]
    good_lists: list[Any] = [(0, 1), [0, 1]]
    bad_lists: list[Any] = [(0, N), (1,), (), None, range(2), (0, 1.0), (True, 0), (0, G), (1, 0)]
    lists: list[Any] = good_lists * 3 + bad_lists
    accepted = 0
    for _ in range(1500):
        responses: Any = rnd.choice(
            [tuple(rnd.choice(scalars) for _ in range(rnd.choice([0, 1, 3, 4]))), [1, 2, 3], None]
            + [signature.responses] * 3
        )
        candidate = RingSignature(rnd.choice(points), rnd.choice(scalars + [signature.c0] * 6), responses)
        message: Any = rnd.choice([MSG, bytearray(MSG), "m", None])
        members: Any = rnd.choice(rings)
        tag: Any = rnd.choice([TAG, TAG, b"", None, 5])
        genuine = (
            candidate == signature
            and type(candidate.c0) is int
            and isinstance(message, (bytes, bytearray))
            and (members is ring or members == tuple(ring))
            and tag == TAG
        )
        assert verify(message, members, candidate, tag) is genuine
        accepted += genuine
        junk_cs = tuple(rnd.choice(scalars) for _ in range(rnd.choice([0, 1, 2, 3])))
        junk_ss = tuple(rnd.choice(scalars) for _ in range(rnd.choice([0, 1, 2, 3])))
        cs: Any = rnd.choice([junk_cs, [1, 2], None] + [proof.challenges] * 3)
        ss: Any = rnd.choice([junk_ss, None] + [proof.responses] * 3)
        key: Any = rnd.choice([EG_KEY, EG_KEY, G, INFINITY, None])
        cipher: Any = rnd.choice(
            [ct, ct, Ciphertext(INFINITY, G), Ciphertext(G, INFINITY), Ciphertext(G, G), None, 5]
        )
        allowed: Any = rnd.choice(lists)
        context: Any = rnd.choice([CTX, bytearray(CTX), None, "c"])
        genuine = (
            key is EG_KEY
            and cipher is ct
            and any(allowed is good for good in good_lists)
            and cs is proof.challenges
            and ss is proof.responses
            and isinstance(context, (bytes, bytearray))
        )
        candidate_proof = SetMembershipProof(cs, ss)
        assert verify_in_set(key, cipher, allowed, candidate_proof, context) is genuine
        assert verify_in_set_batch([(key, cipher, allowed, candidate_proof, context)]) is genuine
        accepted += genuine
    assert accepted > 10  # both verifiers did say yes to the real thing along the way


# =============================================================================
# The ranking constraint x_ij + x_jk - x_ik in {0, 1}
# =============================================================================


def _bits_of(ranking: Sequence[int]) -> dict[tuple[int, int], int]:
    """Pairwise bits of a ranking (best first): 1 where the lower-numbered candidate wins."""
    place = {candidate: position for position, candidate in enumerate(ranking)}
    return {(i, j): int(place[i] < place[j]) for i, j in combinations(range(len(ranking)), 2)}


def _satisfies_every_triple(bits: dict[tuple[int, int], int], count: int) -> bool:
    return all(
        bits[i, j] + bits[j, k] - bits[i, k] in (0, 1) for i, j, k in combinations(range(count), 3)
    )


def test_the_triple_constraint_accepts_exactly_the_six_transitive_patterns() -> None:
    accepted = [
        (x, y, z) for x, y, z in product((0, 1), repeat=3) if x + y - z in (0, 1)
    ]
    rejected = sorted(set(product((0, 1), repeat=3)) - set(accepted))
    assert len(accepted) == 6
    # x = "i beats j", y = "j beats k", z = "i beats k"
    assert rejected == [(0, 0, 1), (1, 1, 0)]  # j>i, k>j, i>k   and   i>j, j>k, k>i: the two cycles
    assert {x + y - z for x, y, z in rejected} == {-1, 2}
    from_rankings = {
        (bits[0, 1], bits[1, 2], bits[0, 2]) for bits in map(_bits_of, permutations(range(3)))
    }
    assert from_rankings == set(accepted)
    # Neither excluded sum is 0 or 1 modulo the group order either.
    assert {(-1) % N, 2 % N}.isdisjoint({0, 1})


@pytest.mark.parametrize("count", [3, 4, 5, 6])
def test_bits_plus_triple_constraints_admit_exactly_the_strict_rankings(count: int) -> None:
    pairs = list(combinations(range(count), 2))
    rankings = {tuple(_bits_of(order)[pair] for pair in pairs) for order in permutations(range(count))}
    assert len(rankings) == factorial(count)  # different rankings, different bits
    admitted = set()
    for assignment in product((0, 1), repeat=len(pairs)):
        if _satisfies_every_triple(dict(zip(pairs, assignment)), count):
            admitted.add(assignment)
    assert admitted == rankings


@pytest.mark.parametrize("pattern", list(product((0, 1), repeat=3)))
def test_the_triple_constraint_on_real_ciphertexts(pattern: tuple[int, int, int]) -> None:
    x, y, z = pattern
    (cx, rx), (cy, ry), (cz, rz) = encrypt(EG_KEY, x), encrypt(EG_KEY, y), encrypt(EG_KEY, z)
    items = []
    for name, ct, bit, r in [(b"ij", cx, x, rx), (b"jk", cy, y, ry), (b"ik", cz, z, rz)]:
        context = CTX + b"/" + name
        items.append((EG_KEY, ct, (0, 1), prove_bit(EG_KEY, ct, bit, r, context), context))
    assert verify_in_set_batch(items)  # every pattern is three perfectly good bits
    combined = cx + cy - cz
    value, randomness = x + y - z, rx + ry - rz
    assert decrypt_point(EG_SECRET, combined) == G * value
    context = CTX + b"/triple"
    if pattern in [(0, 0, 1), (1, 1, 0)]:
        with pytest.raises(CryptoError):
            prove_bit(EG_KEY, combined, value, randomness, context)
        for claimed in (0, 1):
            with pytest.raises(CryptoError):
                prove_bit(EG_KEY, combined, claimed, randomness, context)
            forged = _sm_cheat(EG_KEY, combined, randomness % N, (0, 1), claimed, context)
            assert not verify_bit(EG_KEY, combined, forged, context)
            assert not verify_in_set_batch([*items, (EG_KEY, combined, (0, 1), forged, context)])
    else:
        proof = prove_bit(EG_KEY, combined, value, randomness, context)
        assert verify_in_set_batch([*items, (EG_KEY, combined, (0, 1), proof, context)])
        # the proof is about this combination, with these signs
        for wrong in (cx + cy + cz, cx - cy - cz, cz - cx - cy, cx + cy):
            assert not verify_bit(EG_KEY, wrong, proof, context)


# =============================================================================
# ElGamal
# =============================================================================


def test_homomorphic_tally_against_plain_integers() -> None:
    bits = [1, 0, 1, 1, 0, 1, 1]
    cts = [encrypt(EG_KEY, bit)[0] for bit in bits]
    assert decrypt(EG_SECRET, sum_ciphertexts(cts), len(bits)) == sum(bits)
    with pytest.raises(CryptoError):
        decrypt(EG_SECRET, sum_ciphertexts(cts), sum(bits) - 1)  # the bound is enforced
    weights = [3, -2, 5, 0, 1, -1, 2]
    total = sum_ciphertexts(ct.scale(w) for ct, w in zip(cts, weights))
    expected = sum(b * w for b, w in zip(bits, weights))
    assert expected >= 0 and decrypt(EG_SECRET, total, 50) == expected
    # A total that came out negative is not silently read as a huge number.
    negative = cts[1] - cts[0]
    assert decrypt_point(EG_SECRET, negative) == -G
    with pytest.raises(CryptoError):
        decrypt(EG_SECRET, negative, 1000)


def test_cancelling_randomness_leaves_the_total_in_the_clear() -> None:
    # Documented, not a bug: when the randomness of a sum cancels, a is the
    # point at infinity and b is the plaintext point.  It needs every
    # contributor's cooperation; the result has no wire form.
    r = random_scalar()
    first, _ = encrypt(EG_KEY, 1, r)
    second, _ = encrypt(EG_KEY, 1, N - r)
    total = first + second
    assert total.a.is_infinity and total.b == G * 2
    assert decrypt_point(EG_SECRET, total) == decrypt_point(EG_SECRET + 1, total) == G * 2
    with pytest.raises(CryptoError):
        total.to_obj()
    # and no proof can be made or checked on it
    with pytest.raises(CryptoError):
        prove_in_set(EG_KEY, total, 2, 0, (0, 1, 2), CTX)
    assert verify_in_set(EG_KEY, total, (2,), SetMembershipProof((1,), (1,)), CTX) is False


# =============================================================================
# Discrete logarithm
# =============================================================================


def test_dlog_agrees_with_counting_for_every_bound_and_value_near_a_block_edge() -> None:
    # points[m] is m*G by repeated addition, so the expected answer needs no
    # scalar multiplication and no table: it is m, if m is within the bound.
    limit = 300  # more than two blocks of the smallest table (width 129)
    points = [INFINITY]
    for _ in range(limit + 135):
        points.append(points[-1] + G)
    edges = (0, 1, 63, 64, 65, 127, 128, 129, 130, 192, 193, 194, 257, 258, 259, limit, limit + 130)
    for max_value in (0, 1, 63, 64, 65, 128, 129, 130, 257, 258, 259, limit):
        for m in edges:
            if m <= max_value:
                assert dlog.solve(points[m], max_value) == m
            else:
                with pytest.raises(CryptoError):
                    dlog.solve(points[m], max_value)


@pytest.mark.parametrize("max_value", [4095, 4096, 16383, 16384])
def test_dlog_at_every_block_edge_around_a_table_size_change(max_value: int) -> None:
    size = dlog._table_size(max_value)
    assert size * size > max_value and (size == 64 or (size // 2) ** 2 <= max_value)
    width = 2 * size + 1
    wanted = {0, 1, size - 1, size, size + 1, max_value - 1, max_value, max_value + 1, max_value + width}
    for start in range(0, max_value + width, width):  # every block, not a sample
        wanted |= {start - 1, start, start + size, start + 2 * size}
    step = G * width
    cursor, at = INFINITY, 0
    for m in sorted(v for v in wanted if v >= 0):
        while at + width <= m:
            cursor, at = cursor + step, at + width
        point = cursor + G * (m - at)
        if m <= max_value:
            assert dlog.solve(point, max_value) == m
        else:
            with pytest.raises(CryptoError):
                dlog.solve(point, max_value)


def test_dlog_refuses_points_outside_the_range() -> None:
    for max_value in (0, 100, 5000):
        for outside in (G * (N - 1), G * (N - max_value - 1), G * random_scalar(), EG_KEY, -EG_KEY):
            with pytest.raises(CryptoError):
                dlog.solve(outside, max_value)
        # the mirror image of a value in range shares its x coordinate
        if max_value:
            with pytest.raises(CryptoError):
                dlog.solve(-(G * max_value), max_value)


def test_dlog_memory_is_bounded_whatever_is_asked() -> None:
    sizes = {dlog._table_size(v) for v in [0, 1, 2**12, 2**20, 2**31, dlog.MAX_VALUE]}
    sizes |= {dlog._table_size(2**e + d) for e in range(33) for d in (-1, 0, 1)}
    assert all(dlog.MIN_TABLE_SIZE <= s <= dlog.MAX_TABLE_SIZE and s & (s - 1) == 0 for s in sizes)
    assert len(sizes) == 11
    # Every table there can ever be, all cached at once: 131 008 entries.
    assert sum(sizes) == 2 * dlog.MAX_TABLE_SIZE - dlog.MIN_TABLE_SIZE
    for too_large in (dlog.MAX_VALUE + 1, 2**64, N):
        with pytest.raises(CryptoError):
            dlog.solve(G, too_large)  # refused before any table is built
    # Failing costs at most one step per block.
    assert dlog.MAX_VALUE // (2 * dlog.MAX_TABLE_SIZE + 1) < 2**15


def test_dlog_cache_is_built_once_under_concurrency(monkeypatch: pytest.MonkeyPatch) -> None:
    """Found by the review: concurrent first calls each built their own table."""

    class Recording(dict[int, dict[int, int]]):
        def __init__(self) -> None:
            super().__init__()
            self.published: list[int] = []

        def __setitem__(self, size: int, table: dict[int, int]) -> None:
            self.published.append(size)
            super().__setitem__(size, table)

    cache = Recording()
    monkeypatch.setattr(dlog, "_TABLES", cache)
    max_value = 10**6  # 1024 baby steps: long enough to build that threads interleave
    values = [0, 1, 999_999, 10**6, 123_456, 2049, 2050, 654_321]
    points = [G * m for m in values]
    results: list[object] = [None] * len(values)
    barrier = threading.Barrier(len(values))

    def worker(slot: int) -> None:
        barrier.wait()
        try:
            results[slot] = dlog.solve(points[slot], max_value)
        except Exception as exc:  # reported through the assertion below
            results[slot] = exc

    threads = [threading.Thread(target=worker, args=(slot,)) for slot in range(len(values))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert results == values
    assert cache.published == [1024]
    assert len(cache[1024]) == 1024
    # a failing search from several threads is just as safe
    errors: list[bool] = []

    def failing() -> None:
        try:
            dlog.solve(G * (max_value + 5), max_value)
            errors.append(False)
        except CryptoError:
            errors.append(True)

    threads = [threading.Thread(target=failing) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert errors == [True] * 4 and cache.published == [1024]
