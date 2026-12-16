"""Linkable ring signatures: correctness, linkability and every rejection path.

``medivote.crypto.ring`` is cross-checked against a second, deliberately naive
implementation of the textbook LSAG equations written in this file with plain
point arithmetic (the ``_ref_*`` helpers).  That reference spells out the
transcript (the three domain tags and the order of the hashed parts), so a
change to what is hashed fails here, and it lets the attack tests build
signatures the real signer refuses to produce: a signer without the key, a
member who makes up a key image, a rotated ring.
"""

from __future__ import annotations

import secrets
from dataclasses import replace
from typing import Any, Sequence

import pytest

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import ring as lsag
from medivote.crypto import sigma
from medivote.crypto.group import (
    G,
    INFINITY,
    N,
    Point,
    base_mul,
    hash_to_point,
    hash_to_scalar,
    random_scalar,
    scalar_inv,
    scalar_to_hex,
)
from medivote.crypto.ring import (
    MAX_RING_SIZE,
    RingSignature,
    check_ring,
    key_image,
    link_base,
    ring_digest,
    sign,
    verify,
)
from medivote.errors import CryptoError, InvalidPoint

TAG = b"medivote-test/election-1"
OTHER_TAG = b"medivote-test/election-2"
MSG = b"ballot digest"

# Fixed keys make a failure reproducible; the signatures themselves stay random.
SECRETS = [hash_to_scalar("test/ring/key", i.to_bytes(4, "big")) for i in range(17)]
KEYS = [base_mul(x) for x in SECRETS]
OUTSIDER = SECRETS[16]  # a real key that is never placed in a ring

RING4 = KEYS[:4]
SIGNER = 2


@pytest.fixture(scope="module")
def good() -> RingSignature:
    """One honest signature by ``SECRETS[SIGNER]`` over ``RING4``, shared by the tamper tests."""
    signature = sign(MSG, RING4, SECRETS[SIGNER], TAG)
    assert verify(MSG, RING4, signature, TAG)
    return signature


def _with(signature: RingSignature, **changes: Any) -> RingSignature:
    """``dataclasses.replace`` for fields that are deliberately given the wrong type."""
    return replace(signature, **changes)


def _chain(count: int, start: Point) -> list[Point]:
    """``count`` distinct points, cheaply: start, start + G, start + 2G, ..."""
    points = [start]
    while len(points) < count:
        points.append(points[-1] + G)
    return points


# -- reference implementation (textbook equations, no multi_mul) ---------------


def _ref_challenge(
    message: bytes, ring: Sequence[Point], image: Point, tag: bytes, left: Point, right: Point
) -> int:
    digest = tagged_hash("medivote/ring/digest", *[member.to_bytes() for member in ring])
    return sigma.challenge(
        "lsag", digest, tag, image.to_bytes(), message, left.to_bytes(), right.to_bytes()
    )


def _ref_challenges(
    message: bytes, ring: Sequence[Point], signature: RingSignature, tag: bytes
) -> list[int]:
    """``c_0 .. c_n`` as the verification equations define them; valid iff ``c_n == c_0``."""
    base = hash_to_point("ring/link", tag)
    image = signature.key_image
    cs = [signature.c0]
    for member, s in zip(ring, signature.responses):
        left = G * s + member * cs[-1]
        right = base * s + image * cs[-1]
        cs.append(_ref_challenge(message, ring, image, tag, left, right))
    return cs


def _ref_verify(message: bytes, ring: Sequence[Point], signature: RingSignature, tag: bytes) -> bool:
    cs = _ref_challenges(message, ring, signature, tag)
    return cs[-1] == cs[0]


def _ref_sign(
    message: bytes,
    ring: Sequence[Point],
    index: int,
    secret: int,
    tag: bytes,
    image: Point | None = None,
) -> RingSignature:
    """Textbook signer that *claims* position ``index`` with whatever secret and image it is given."""
    base = hash_to_point("ring/link", tag)
    if image is None:
        image = base * secret
    size = len(ring)
    k = random_scalar()
    c = _ref_challenge(message, ring, image, tag, G * k, base * k)
    cs, ss = [0] * size, [0] * size
    for step in range(1, size):
        i = (index + step) % size
        cs[i], ss[i] = c, random_scalar()
        c = _ref_challenge(
            message, ring, image, tag, G * ss[i] + ring[i] * c, base * ss[i] + image * c
        )
    cs[index], ss[index] = c, (k - c * secret) % N
    return RingSignature(image, cs[0], tuple(ss))


# -- known answers: these pin the wire format and the domain tags --------------

KAT_TAG = b"medivote-kat/election"
KAT_MSG = b"medivote ring kat"
KAT_RING = [G, G * 2, G * 3]
KAT_SIGNATURE = {
    "c0": "9cbc152c2d59087ffdb947b934563e21a4f3f4327773b8cffde22301e46c36cc",
    "key_image": "03af9be22597024e86122d0f37b342c779f0c90e0ee82898cff34726e814d3c3a8",
    "s": [
        "e4e44bd9a3a33220d6239bac9c1f0d6a73b3e367d202622690661d43291275c6",
        "ff3d4027bb6e21e21f286b4893e53c0e43c49a6f7c326efbc0b8ae8bfacab2ed",
        "2b7dba2f41efa19e21507986a6e0eb62ebc2f8c5d3175cea6c1537209f783131",
    ],
}


def test_known_answers() -> None:
    base = link_base(KAT_TAG)
    assert base.to_hex() == "02daf6e2a4695f92f1eb727fda6c3cda11fd970837ea2f667d8de4c44e8bed96f6"
    assert base == hash_to_point("ring/link", KAT_TAG)
    assert key_image(1, KAT_TAG) == base
    assert key_image(2, KAT_TAG).to_hex() == KAT_SIGNATURE["key_image"]
    assert ring_digest(KAT_RING).hex() == "e3bab468b6d3341900e91f42bf97d8adbe0b500856f7f9a855803bfcbe67e255"
    assert ring_digest(KAT_RING) == tagged_hash("medivote/ring/digest", *[p.to_bytes() for p in KAT_RING])
    frozen = RingSignature.from_obj(KAT_SIGNATURE, expected_size=3)
    assert verify(KAT_MSG, KAT_RING, frozen, KAT_TAG)
    assert _ref_verify(KAT_MSG, KAT_RING, frozen, KAT_TAG)
    assert frozen.to_obj() == KAT_SIGNATURE


# -- link base, key image, ring digest, ring rules -----------------------------


def test_link_base_and_key_image() -> None:
    base = link_base(TAG)
    assert base == link_base(TAG) and not base.is_infinity and base != G
    assert link_base(OTHER_TAG) != base and link_base(b"") != base
    as_bytearray: Any = bytearray(TAG)
    assert link_base(as_bytearray) == base
    x = SECRETS[0]
    assert key_image(x, TAG) == base * x
    assert key_image(x, TAG) != KEYS[0]  # the image is not the public key
    assert key_image(N - 1, TAG) == -base
    bad_secrets: list[Any] = [0, N, N + x, -1, True, False, "5", 1.0, None, b"\x01"]
    for bad in bad_secrets:
        with pytest.raises(CryptoError):
            key_image(bad, TAG)
    bad_tags: list[Any] = [None, "tag", 5, [1], TAG.decode()]
    for bad in bad_tags:
        with pytest.raises(CryptoError):
            link_base(bad)
        with pytest.raises(CryptoError):
            key_image(x, bad)


def test_ring_digest_binds_members_and_order() -> None:
    digest = ring_digest(RING4)
    assert len(digest) == 32
    assert ring_digest(tuple(RING4)) == digest and ring_digest(list(RING4)) == digest
    others = [
        RING4[:3],
        RING4 + [KEYS[4]],
        [KEYS[4]] + RING4,
        [RING4[1], RING4[0], RING4[2], RING4[3]],
        RING4[1:] + RING4[:1],
        list(reversed(RING4)),
        RING4[:3] + [KEYS[4]],
        RING4[:3] + [-RING4[3]],
    ]
    assert len({digest, *(ring_digest(other) for other in others)}) == len(others) + 1


BAD_RINGS: list[Any] = [
    [],
    (),
    [INFINITY],
    [KEYS[0], INFINITY, KEYS[1]],
    [KEYS[0], KEYS[0]],
    [KEYS[0], KEYS[1], KEYS[2], KEYS[0]],
    [KEYS[0], Point.from_bytes(KEYS[0].to_bytes())],  # equal, not identical
    [KEYS[0], None],
    [KEYS[0], KEYS[1].to_bytes()],
    [KEYS[0], KEYS[1].to_hex()],
    [KEYS[0], 5],
    [[KEYS[0]]],
    None,
    5,
    "ring",
    b"ring",
    KEYS[0],
    set(KEYS[:3]),
    frozenset(KEYS[:3]),
    {key: 1 for key in KEYS[:3]},
    (key for key in KEYS[:3]),
    iter(KEYS[:3]),
]


@pytest.mark.parametrize("bad", BAD_RINGS)
def test_invalid_rings_are_refused_everywhere(bad: Any, good: RingSignature) -> None:
    with pytest.raises(CryptoError):
        check_ring(bad)
    with pytest.raises(CryptoError):
        ring_digest(bad)
    with pytest.raises(CryptoError):
        sign(MSG, bad, SECRETS[0], TAG)
    assert verify(MSG, bad, good, TAG) is False


def test_ring_size_limits() -> None:
    assert MAX_RING_SIZE == 1024
    points = _chain(MAX_RING_SIZE + 1, KEYS[0])
    check_ring(points[:1])
    check_ring(points[:MAX_RING_SIZE])
    check_ring(tuple(points[:MAX_RING_SIZE]))
    assert len(ring_digest(points[:MAX_RING_SIZE])) == 32
    with pytest.raises(CryptoError):
        check_ring(points)
    with pytest.raises(CryptoError):
        ring_digest(points)
    with pytest.raises(CryptoError):
        sign(MSG, points, SECRETS[0], TAG)  # the signer is a member; only the size is wrong
    oversized = RingSignature(key_image(SECRETS[0], TAG), 5, tuple(range(1, MAX_RING_SIZE + 2)))
    assert verify(MSG, points, oversized, TAG) is False


# -- honest path ---------------------------------------------------------------


@pytest.mark.parametrize("size", [1, 2, 3, 16])
def test_sign_and_verify(size: int) -> None:
    ring = KEYS[:size]
    index = (size * 7) // 10  # 0, 1, 2, 11
    signature = sign(MSG, ring, SECRETS[index], TAG)
    assert verify(MSG, ring, signature, TAG) is True
    assert _ref_verify(MSG, ring, signature, TAG)
    assert verify(MSG, tuple(ring), signature, TAG)
    assert signature.key_image == key_image(SECRETS[index], TAG)
    assert isinstance(signature.responses, tuple) and len(signature.responses) == size
    assert all(type(s) is int and 0 < s < N for s in (signature.c0, *signature.responses))
    assert not verify(MSG + b"!", ring, signature, TAG)
    assert not verify(MSG, ring, signature, OTHER_TAG)


def test_every_signer_position() -> None:
    ring = KEYS[:5]
    for index in range(5):
        signature = sign(MSG, ring, SECRETS[index], TAG)
        assert verify(MSG, ring, signature, TAG)
        cs = _ref_challenges(MSG, ring, signature, TAG)
        assert cs[-1] == cs[0] == signature.c0
        assert signature.key_image == key_image(SECRETS[index], TAG)
        # and the other way round: a textbook signature is accepted by the module
        assert verify(MSG, ring, _ref_sign(MSG, ring, index, SECRETS[index], TAG), TAG)


def test_message_and_tag_shapes() -> None:
    ring = KEYS[:2]
    x = SECRETS[1]
    for message, tag in [(b"", TAG), (b"\x00" * 5000, TAG), (MSG, b""), (b"", b""), (MSG, b"\x00")]:
        signature = sign(message, ring, x, tag)
        assert verify(message, ring, signature, tag) and _ref_verify(message, ring, signature, tag)
    # bytearray is accepted and means the same bytes
    loose_message: Any = bytearray(MSG)
    loose_tag: Any = bytearray(TAG)
    signature = sign(loose_message, tuple(ring), x, loose_tag)
    assert verify(MSG, ring, signature, TAG)
    assert verify(loose_message, ring, signature, loose_tag)
    # the split between message and tag is not ambiguous
    signature = sign(b"ab", ring, x, b"c")
    assert not verify(b"a", ring, signature, b"bc") and not verify(b"abc", ring, signature, b"")


# -- linkability ---------------------------------------------------------------


def test_key_image_is_the_same_across_rings_and_messages() -> None:
    x, public = SECRETS[5], KEYS[5]
    expected = key_image(x, TAG)
    rings = [
        [public],
        [public, KEYS[0]],
        [KEYS[0], public],
        [KEYS[1], KEYS[2], public, KEYS[3]],
        [KEYS[9], public, KEYS[8], KEYS[7], KEYS[6]],
    ]
    for number, ring in enumerate(rings):
        message = b"ballot %d" % number
        signature = sign(message, ring, x, TAG)
        assert verify(message, ring, signature, TAG)
        assert signature.key_image == expected
    # another election: the same voter gets an unrelated image
    elsewhere = sign(MSG, rings[1], x, OTHER_TAG)
    assert verify(MSG, rings[1], elsewhere, OTHER_TAG)
    assert elsewhere.key_image == key_image(x, OTHER_TAG) != expected


def test_different_keys_give_different_images() -> None:
    images = {key_image(x, TAG) for x in SECRETS}
    assert len(images) == len(SECRETS)
    assert images.isdisjoint({key_image(x, OTHER_TAG) for x in SECRETS})
    assert images.isdisjoint(KEYS)
    first = sign(MSG, RING4, SECRETS[0], TAG)
    second = sign(MSG, RING4, SECRETS[1], TAG)
    assert first.key_image != second.key_image


# -- tampering with the statement ----------------------------------------------


def test_fails_under_another_message_or_tag(good: RingSignature) -> None:
    for message in (b"", MSG[:-1], MSG + b"\x00", b"Ballot digest", MSG[::-1]):
        assert not verify(message, RING4, good, TAG)
    for tag in (b"", OTHER_TAG, TAG[:-1], TAG + b"\x00"):
        assert not verify(MSG, RING4, good, tag)
    assert not verify(TAG, RING4, good, MSG)


def test_fails_with_a_member_replaced(good: RingSignature) -> None:
    for index in range(4):
        for substitute in (KEYS[9], -RING4[index], RING4[index] + G):
            ring = list(RING4)
            ring[index] = substitute
            assert not verify(MSG, ring, good, TAG)


def test_fails_with_the_ring_reordered(good: RingSignature) -> None:
    orders = [(1, 0, 2, 3), (0, 1, 3, 2), (3, 2, 1, 0), (1, 2, 3, 0), (2, 3, 0, 1), (0, 2, 1, 3)]
    for order in orders:
        ring = [RING4[i] for i in order]
        assert not verify(MSG, ring, good, TAG)
        # moving the responses along with the members does not help either
        moved = replace(good, responses=tuple(good.responses[i] for i in order))
        assert not verify(MSG, ring, moved, TAG)


def test_fails_when_ring_and_signature_are_rotated_together(good: RingSignature) -> None:
    # Without the ring digest in the hash this would verify: the attacker reads
    # every intermediate challenge off a valid signature and starts the walk later.
    cs = _ref_challenges(MSG, RING4, good, TAG)
    assert cs[-1] == cs[0]
    for shift in range(1, 4):
        ring = RING4[shift:] + RING4[:shift]
        rotated = RingSignature(
            good.key_image, cs[shift], good.responses[shift:] + good.responses[:shift]
        )
        assert not verify(MSG, ring, rotated, TAG)
        assert not verify(MSG, RING4, rotated, TAG)


def test_fails_with_a_member_added_or_removed(good: RingSignature) -> None:
    extra = KEYS[9]
    for position in range(5):
        ring = RING4[:position] + [extra] + RING4[position:]
        assert not verify(MSG, ring, good, TAG)  # sizes no longer match
        padded = replace(
            good,
            responses=good.responses[:position] + (random_scalar(),) + good.responses[position:],
        )
        assert not verify(MSG, ring, padded, TAG)  # sizes match again, the ring is still another ring
        assert not verify(MSG, RING4, padded, TAG)
    for position in range(4):
        ring = RING4[:position] + RING4[position + 1 :]
        assert not verify(MSG, ring, good, TAG)
        trimmed = replace(good, responses=good.responses[:position] + good.responses[position + 1 :])
        assert not verify(MSG, ring, trimmed, TAG)
        assert not verify(MSG, RING4, trimmed, TAG)


# -- tampering with the signature ----------------------------------------------


def test_fails_with_any_response_or_c0_changed(good: RingSignature) -> None:
    for index in range(4):
        for delta in (1, N - 1, 2):
            responses = list(good.responses)
            responses[index] = (responses[index] + delta) % N or 1
            assert not verify(MSG, RING4, replace(good, responses=tuple(responses)), TAG)
        swapped = list(good.responses)
        swapped[index], swapped[(index + 1) % 4] = swapped[(index + 1) % 4], swapped[index]
        assert not verify(MSG, RING4, replace(good, responses=tuple(swapped)), TAG)
    for c0 in ((good.c0 + 1) % N or 1, (good.c0 - 1) % N or 1, N - good.c0, random_scalar()):
        assert not verify(MSG, RING4, replace(good, c0=c0), TAG)
    # every later challenge of the walk is a wrong c0 as well
    for c in _ref_challenges(MSG, RING4, good, TAG)[1:-1]:
        assert not verify(MSG, RING4, replace(good, c0=c), TAG)


def test_fails_with_the_key_image_replaced(good: RingSignature) -> None:
    base = link_base(TAG)
    replacements = [
        base * random_scalar(),  # a valid image of nobody
        base_mul(random_scalar()),
        *RING4,  # each ring member's public key, the signer's included
        -good.key_image,
        good.key_image + base,
        good.key_image * 2,
        base,
        G,
        key_image(SECRETS[SIGNER], OTHER_TAG),  # the signer's image in another election
        *(key_image(SECRETS[i], TAG) for i in range(4) if i != SIGNER),  # other members' images
    ]
    for image in replacements:
        assert image != good.key_image
        assert not verify(MSG, RING4, replace(good, key_image=image), TAG)


def test_malformed_signatures_give_false_not_an_exception(good: RingSignature) -> None:
    s = good.responses
    malformed: list[Any] = [
        _with(good, key_image=INFINITY),
        _with(good, key_image=None),
        _with(good, key_image=good.key_image.to_bytes()),
        _with(good, key_image=good.key_image.to_hex()),
        _with(good, c0=0),
        _with(good, c0=N),
        _with(good, c0=good.c0 + N),
        _with(good, c0=good.c0 - N),
        _with(good, c0=-good.c0),
        _with(good, c0=True),
        _with(good, c0=None),
        _with(good, c0=scalar_to_hex(good.c0)),
        _with(good, c0=float(1)),
        _with(good, responses=()),
        _with(good, responses=s[:3]),
        _with(good, responses=s + (random_scalar(),)),
        _with(good, responses=s + s),
        _with(good, responses=list(s)),
        _with(good, responses=None),
        _with(good, responses=5),
        _with(good, responses="abcd"),
        _with(good, responses=s[:3] + (0,)),
        _with(good, responses=(0,) + s[1:]),
        _with(good, responses=s[:3] + (N,)),
        _with(good, responses=s[:3] + (True,)),
        _with(good, responses=(*s[:3], None)),
        _with(good, responses=(*s[:3], scalar_to_hex(s[3]))),
        _with(good, responses=(*s[:3], float(1))),
        _with(good, responses=s[:3] + (-s[3],)),
    ]
    for bad in malformed:
        assert verify(MSG, RING4, bad, TAG) is False


def test_unreduced_scalars_are_not_a_second_encoding(good: RingSignature) -> None:
    # s + N and s - N are the same scalar to the group arithmetic.  Accepting
    # them would give one signature many encodings (and many transaction ids).
    for index in range(4):
        for shift in (N, -N, 2 * N):
            responses = list(good.responses)
            responses[index] += shift
            assert not verify(MSG, RING4, replace(good, responses=tuple(responses)), TAG)
    assert verify(MSG, RING4, good, TAG)


def test_verify_gives_false_for_wrong_argument_types(good: RingSignature) -> None:
    not_bytes: list[Any] = [None, "ballot digest", 5, [1, 2], MSG.hex(), memoryview(MSG)]
    for bad in not_bytes:
        assert verify(bad, RING4, good, TAG) is False
        assert verify(MSG, RING4, good, bad) is False
        with pytest.raises(CryptoError):
            sign(bad, RING4, SECRETS[0], TAG)
        with pytest.raises(CryptoError):
            sign(MSG, RING4, SECRETS[0], bad)
    not_signatures: list[Any] = [
        None,
        good.to_obj(),
        (good.key_image, good.c0, good.responses),
        canonical_bytes(good.to_obj()),
        5,
    ]
    for bad in not_signatures:
        assert verify(MSG, RING4, bad, TAG) is False


def test_commitments_at_infinity_give_false_not_an_exception() -> None:
    # A ring member can pick s_0 = -c_0 * x_0, which sends L_0 to infinity; a
    # point with no encoding must end verification, not crash it.
    x, base = SECRETS[0], link_base(TAG)
    c0 = random_scalar()
    s0 = (N - c0 * x) % N
    assert (base_mul(s0) + KEYS[0] * c0).is_infinity
    rest = tuple(random_scalar() for _ in range(3))
    both = RingSignature(key_image(x, TAG), c0, (s0,) + rest)  # L_0 and R_0 at infinity
    left_only = RingSignature(base * random_scalar(), c0, (s0,) + rest)
    s = random_scalar()
    image = base * ((N - s) * scalar_inv(c0) % N)
    assert (base * s + image * c0).is_infinity
    right_only = RingSignature(image, c0, (s,) + rest)
    for bad in (both, left_only, right_only):
        assert verify(MSG, RING4, bad, TAG) is False
    assert verify(MSG, KEYS[:1], RingSignature(key_image(x, TAG), c0, (s0,)), TAG) is False


# -- forgery -------------------------------------------------------------------


def test_a_non_member_cannot_sign() -> None:
    with pytest.raises(CryptoError):
        sign(MSG, RING4, OUTSIDER, TAG)
    with pytest.raises(CryptoError):
        sign(MSG, RING4, SECRETS[4], TAG)  # a registered key, but not in this ring
    with pytest.raises(CryptoError):
        sign(MSG, [-KEYS[0], KEYS[1]], SECRETS[0], TAG)
    # a secret that is only congruent to a member's key, or not a scalar at all
    ring_with_g = [G, KEYS[1]]
    assert verify(MSG, ring_with_g, sign(MSG, ring_with_g, 1, TAG), TAG)
    bad_secrets: list[Any] = [0, N, N + 1, 1 - N, -1, True, "1", 1.0, None, b"\x01"]
    for bad in bad_secrets:
        with pytest.raises(CryptoError):
            sign(MSG, ring_with_g, bad, TAG)


def test_random_responses_do_not_verify() -> None:
    images = [
        key_image(SECRETS[0], TAG),  # a real member's image, as seen on the chain
        KEYS[0],
        link_base(TAG) * random_scalar(),
        base_mul(random_scalar()),
    ]
    for image in images:
        for _ in range(3):
            forged = RingSignature(image, random_scalar(), tuple(random_scalar() for _ in RING4))
            assert not verify(MSG, RING4, forged, TAG)
            # nor does feeding the walk's result back in as c0
            cs = _ref_challenges(MSG, RING4, forged, TAG)
            assert not verify(MSG, RING4, replace(forged, c0=cs[-1]), TAG)
    single = RingSignature(images[0], random_scalar(), (random_scalar(),))
    assert not verify(MSG, KEYS[:1], single, TAG)


def test_closing_the_ring_needs_that_member_secret() -> None:
    assert verify(MSG, RING4, _ref_sign(MSG, RING4, 1, SECRETS[1], TAG), TAG)
    for index in (0, 3):
        # an outsider runs the whole algorithm and claims a position ...
        assert not verify(MSG, RING4, _ref_sign(MSG, RING4, index, OUTSIDER, TAG), TAG)
        # ... also when it reuses the image that member published earlier
        stolen = key_image(SECRETS[index], TAG)
        assert not verify(MSG, RING4, _ref_sign(MSG, RING4, index, OUTSIDER, TAG, stolen), TAG)
    # a member closing the ring at somebody else's position
    assert not verify(MSG, RING4, _ref_sign(MSG, RING4, 2, SECRETS[1], TAG), TAG)


def test_a_member_cannot_vote_twice_with_a_made_up_key_image() -> None:
    # The signer knows a ring secret, so the G side of every equation closes.
    # Only the H side stops a fresh "nullifier" for a second ballot.
    x, base = SECRETS[1], link_base(TAG)
    fakes = [
        base * random_scalar(),
        base * (x + 1),
        -key_image(x, TAG),
        key_image(x, OTHER_TAG),
        key_image(SECRETS[0], TAG),
        KEYS[1],
        base_mul(random_scalar()),
    ]
    for fake in fakes:
        forged = _ref_sign(MSG, RING4, 1, x, TAG, image=fake)
        assert forged.key_image == fake
        assert not verify(MSG, RING4, forged, TAG)


# -- encoding ------------------------------------------------------------------


def test_encoding_round_trip(good: RingSignature) -> None:
    obj = good.to_obj()
    assert set(obj) == {"c0", "key_image", "s"}
    assert obj["key_image"] == good.key_image.to_hex() and len(obj["key_image"]) == 66
    assert obj["c0"] == scalar_to_hex(good.c0)
    assert obj["s"] == [scalar_to_hex(s) for s in good.responses]
    assert RingSignature.from_obj(obj) == good
    assert RingSignature.from_obj(obj, expected_size=4) == good
    wire = canonical_bytes(obj)
    decoded = RingSignature.from_obj(canonical_loads(wire), 4)
    assert decoded == good and hash(decoded) == hash(good)
    assert canonical_bytes(decoded.to_obj()) == wire
    assert verify(MSG, RING4, decoded, TAG)
    single = sign(MSG, KEYS[:1], SECRETS[0], TAG)
    assert RingSignature.from_obj(single.to_obj(), 1) == single


def test_decoding_is_strict(good: RingSignature) -> None:
    obj = good.to_obj()
    c0, image, s = obj["c0"], obj["key_image"], obj["s"]
    zero, order = "00" * 32, scalar_to_hex(N - 1)[:-2] + "41"
    assert int(order, 16) == N
    bad_scalars: list[Any] = [
        zero, order, "ff" * 32, c0.upper(), c0[:-2], c0 + "00", "", "0x" + c0[2:], " " + c0[1:],
        c0[:-2] + "  ", c0[:-1] + "g", int(c0, 16), 5, None, True, bytes.fromhex(c0),
        "\u0661" * 64,  # 64 digits, none of them ASCII
        [c0], {"c": c0},
    ]
    bad_images: list[Any] = [
        image.upper(), image[:-2], image + "00", "", "04" + image[2:], "00" + image[2:],
        "02" + "00" * 31 + "05",  # x = 5 is not on the curve
        "02" + "ff" * 32,  # x >= P
        "04" + G.x.to_bytes(32, "big").hex() + G.y.to_bytes(32, "big").hex(),  # uncompressed
        " " + image[1:], None, 5, True, bytes.fromhex(image), [image], c0,
    ]
    bad_lists: list[Any] = [
        [], tuple(s), None, "".join(s), {"0": s[0]}, s[0], 4, [s],
        [s[0]] * (MAX_RING_SIZE + 1),
    ]
    bad_objects: list[Any] = [
        None, [], "x", 5, True, list(obj.items()), canonical_bytes(obj), good,
        {},
        {k: v for k, v in obj.items() if k != "c0"},
        {k: v for k, v in obj.items() if k != "key_image"},
        {k: v for k, v in obj.items() if k != "s"},
        {**obj, "extra": zero},
        {**obj, "responses": s},
        {"c0": c0, "key_image": image, "S": s},
        {"c": c0, "key_image": image, "s": s},
        *({**obj, "c0": bad} for bad in bad_scalars),
        *({**obj, "key_image": bad} for bad in bad_images),
        *({**obj, "s": bad} for bad in bad_lists),
        *({**obj, "s": s[:index] + [bad] + s[index + 1 :]} for bad in bad_scalars for index in (0, 3)),
    ]
    for bad in bad_objects:
        with pytest.raises(CryptoError):
            RingSignature.from_obj(bad)
    for bad in bad_images:
        with pytest.raises(InvalidPoint):
            RingSignature.from_obj({**obj, "key_image": bad})
    assert RingSignature.from_obj(obj) == good  # none of the above mutated the original


def test_decoding_checks_the_expected_size(good: RingSignature) -> None:
    obj = good.to_obj()
    for size in (1, 3, 5, MAX_RING_SIZE):
        with pytest.raises(CryptoError):
            RingSignature.from_obj(obj, expected_size=size)
    bad_sizes: list[Any] = [0, -1, -4, MAX_RING_SIZE + 1, True, "4", 4.0, [4]]
    for size in bad_sizes:
        with pytest.raises(CryptoError):
            RingSignature.from_obj(obj, expected_size=size)
    largest = {**obj, "s": [obj["s"][0]] * MAX_RING_SIZE}
    assert len(RingSignature.from_obj(largest, MAX_RING_SIZE).responses) == MAX_RING_SIZE


def test_only_decodable_signatures_can_be_encoded(good: RingSignature) -> None:
    s = good.responses
    unencodable: list[Any] = [
        _with(good, key_image=INFINITY),
        _with(good, key_image=None),
        _with(good, c0=0),
        _with(good, c0=N),
        _with(good, c0=-1),
        _with(good, c0=True),
        _with(good, responses=()),
        _with(good, responses=list(s)),
        _with(good, responses=s[:3] + (0,)),
        _with(good, responses=s[:3] + (s[3] + N,)),
        _with(good, responses=s[:3] + (True,)),
        _with(good, responses=s * (MAX_RING_SIZE // 4) + s[:1]),
    ]
    for bad in unencodable:
        with pytest.raises(CryptoError):
            bad.to_obj()
    with pytest.raises(AttributeError):
        good.c0 = 1  # type: ignore[misc]


# -- anonymity sanity checks ---------------------------------------------------


def test_nothing_deterministic_marks_the_signer_position() -> None:
    ring = KEYS[:3]
    rounds = 20
    c0s: list[int] = []
    own: list[int] = []  # the response at the signer's position
    simulated: list[int] = []  # the responses everywhere else
    for index in range(3):
        image = key_image(SECRETS[index], TAG)
        for _ in range(rounds):
            signature = sign(MSG, ring, SECRETS[index], TAG)
            assert signature.key_image == image
            c0s.append(signature.c0)
            own.append(signature.responses[index])
            simulated.extend(s for i, s in enumerate(signature.responses) if i != index)
        assert verify(MSG, ring, signature, TAG)
    # Same key, ring, message and tag every time, yet no scalar ever comes back,
    # at any position: nothing is derived from the statement alone.
    everything = c0s + own + simulated
    assert len(everything) == 3 * rounds * 4 and len(set(everything)) == len(everything)
    # The signer's response is spread like a simulated one: both halves of the
    # range and both parities turn up.  (A fair coin misses these bounds less
    # than once in 10**8 runs.)
    for sample, low, high in ((c0s, 8, 52), (own, 8, 52), (simulated, 24, 96)):
        assert low <= sum(1 for value in sample if value > N // 2) <= high
        assert low <= sum(1 for value in sample if value & 1) <= high


def test_nonce_and_simulated_responses_come_from_the_right_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Changed by the security review: the other members' responses used to be
    # drawn with random_scalar(), straight from the generator.  They are now
    # hedged like the nonce (secret key + fresh bytes + statement + position),
    # so a failed or replayed generator no longer marks the signer.
    derived: list[tuple[str, int]] = []
    drawn: list[int] = []
    real_nonce, real_below = sigma.derive_nonce, secrets.randbelow

    def counting_below(bound: int) -> int:
        drawn.append(real_below(bound))
        return drawn[-1]

    def counting_nonce(secret: int, tag: str, *parts: bytes) -> int:
        derived.append((tag, real_nonce(secret, tag, *parts)))
        return derived[-1][1]

    monkeypatch.setattr(secrets, "randbelow", counting_below)
    monkeypatch.setattr(lsag, "derive_nonce", counting_nonce)
    assert not hasattr(lsag, "random_scalar")
    ring = KEYS[:5]
    for index in range(5):
        derived.clear()
        signature = sign(MSG, ring, SECRETS[index], TAG)
        assert drawn == []  # nothing is taken from the generator without the secret mixed in
        assert [tag for tag, _ in derived] == ["lsag"] + ["lsag/sim-response"] * 4
        nonce = derived[0][1]
        others = [s for i, s in enumerate(signature.responses) if i != index]
        assert sorted(others) == sorted(value for _, value in derived[1:])
        # the signer's response closes the ring with exactly the derived nonce
        cs = _ref_challenges(MSG, ring, signature, TAG)
        assert (signature.responses[index] + cs[index] * SECRETS[index]) % N == nonce


def test_nonce_covers_the_whole_statement_when_the_rng_is_stuck(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # If the nonce repeated while the challenge changed, two signatures would
    # give away the secret key: x = (s - s') / (c' - c).
    monkeypatch.setattr(secrets, "token_bytes", lambda size: bytes(size))
    x = SECRETS[0]

    def nonce(message: bytes, ring: list[Point], tag: bytes) -> int:
        signature = sign(message, ring, x, tag)
        index = ring.index(KEYS[0])
        cs = _ref_challenges(message, ring, signature, tag)
        assert cs[-1] == cs[0]
        return (signature.responses[index] + cs[index] * x) % N

    reference = nonce(MSG, KEYS[:2], TAG)
    assert nonce(MSG, KEYS[:2], TAG) == reference  # the generator really is stuck
    variations = [
        nonce(MSG + b"!", KEYS[:2], TAG),
        nonce(MSG, KEYS[:2], OTHER_TAG),
        nonce(MSG, [KEYS[0], KEYS[2]], TAG),
        nonce(MSG, [KEYS[1], KEYS[0]], TAG),
        nonce(MSG, KEYS[:3], TAG),
    ]
    assert len({reference, *variations}) == 6


# -- what happens if the hash ever returns zero --------------------------------


def test_zero_challenges_are_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    real = sigma.challenge
    base = link_base(TAG)
    ring = KEYS[:2]
    image = base * random_scalar()  # the forger holds no ring key
    k = random_scalar()
    closing = (base_mul(k).to_bytes(), (base * k).to_bytes())

    def rigged(tag: str, *parts: bytes) -> int:
        """A hash that is zero everywhere except on the forger's own commitments."""
        return real(tag, *parts) if parts[-2:] == closing else 0

    monkeypatch.setattr(lsag, "challenge", rigged)
    monkeypatch.setattr(sigma, "challenge", rigged)
    c0 = real("lsag", ring_digest(ring), TAG, image.to_bytes(), MSG, *closing)
    forged = RingSignature(image, c0, (random_scalar(), k))
    assert _ref_verify(MSG, ring, forged, TAG)  # the bare equations are satisfied ...
    assert verify(MSG, ring, forged, TAG) is False  # ... the zero challenge is what stops it

    def always_zero(tag: str, *parts: bytes) -> int:
        return 0

    # ring of one: c0 = 0 would take both the key and the image out of the check
    monkeypatch.setattr(lsag, "challenge", always_zero)
    monkeypatch.setattr(sigma, "challenge", always_zero)
    lone = RingSignature(image, 0, (random_scalar(),))
    assert _ref_verify(MSG, KEYS[:1], lone, TAG)
    assert verify(MSG, KEYS[:1], lone, TAG) is False


@pytest.mark.parametrize("zero_call", [1, 2, 3, 4])
def test_sign_starts_again_after_a_zero_challenge(
    monkeypatch: pytest.MonkeyPatch, zero_call: int
) -> None:
    real = sigma.challenge
    calls = 0

    def one_zero(tag: str, *parts: bytes) -> int:
        nonlocal calls
        calls += 1
        return 0 if calls == zero_call else real(tag, *parts)

    monkeypatch.setattr(lsag, "challenge", one_zero)
    signature = sign(MSG, RING4, SECRETS[1], TAG)
    assert calls == zero_call + 4  # the spoiled attempt was dropped, then four clean steps
    assert all(0 < value < N for value in (signature.c0, *signature.responses))
    assert _ref_verify(MSG, RING4, signature, TAG)
    assert verify(MSG, RING4, signature, TAG)


def test_sign_starts_again_after_a_zero_response(monkeypatch: pytest.MonkeyPatch) -> None:
    x = SECRETS[0]
    real_challenge, real_nonce = sigma.challenge, sigma.derive_nonce
    fixed = 0x1234567
    challenges = 0
    nonces = 0

    def first_fixed(tag: str, *parts: bytes) -> int:
        nonlocal challenges
        challenges += 1
        return fixed if challenges == 1 else real_challenge(tag, *parts)

    def first_cancels(secret: int, tag: str, *parts: bytes) -> int:
        nonlocal nonces
        nonces += 1
        return fixed * x % N if nonces == 1 else real_nonce(secret, tag, *parts)

    monkeypatch.setattr(lsag, "challenge", first_fixed)
    monkeypatch.setattr(lsag, "derive_nonce", first_cancels)
    signature = sign(MSG, KEYS[:1], x, TAG)  # first attempt: s = k - c*x = 0
    assert nonces == 2 and challenges == 2
    assert signature.responses[0] != 0
    assert _ref_verify(MSG, KEYS[:1], signature, TAG) and verify(MSG, KEYS[:1], signature, TAG)


# -- large rings ---------------------------------------------------------------


def _large_ring(size: int, index: int) -> tuple[list[Point], int]:
    secret = SECRETS[7]
    ring = _chain(size - 1, hash_to_point("test/ring/filler", size.to_bytes(4, "big")))
    ring.insert(index, KEYS[7])
    return ring, secret


@pytest.mark.slow
def test_ring_of_256() -> None:
    ring, secret = _large_ring(256, 200)
    signature = sign(MSG, ring, secret, TAG)
    assert len(signature.responses) == 256
    assert signature.key_image == key_image(secret, TAG)
    assert verify(MSG, ring, signature, TAG)
    assert RingSignature.from_obj(canonical_loads(canonical_bytes(signature.to_obj())), 256) == signature
    assert not verify(MSG + b"!", ring, signature, TAG)
    swapped = list(ring)
    swapped[10], swapped[11] = swapped[11], swapped[10]
    assert not verify(MSG, swapped, signature, TAG)
    last = signature.responses[-1] % (N - 1) + 1  # another valid scalar
    assert not verify(MSG, ring, replace(signature, responses=signature.responses[:-1] + (last,)), TAG)


@pytest.mark.slow
def test_ring_of_maximum_size() -> None:
    ring, secret = _large_ring(MAX_RING_SIZE, MAX_RING_SIZE - 1)
    signature = sign(MSG, ring, secret, TAG)
    assert len(signature.responses) == MAX_RING_SIZE
    assert verify(MSG, ring, signature, TAG)
    assert RingSignature.from_obj(signature.to_obj(), MAX_RING_SIZE) == signature
