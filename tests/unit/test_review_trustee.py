"""Independent security review of the trustee protocol (dkg.py and decryption.py).

Every test here is an attack, or a comparison with a slow implementation written in
this file from the documented formats alone: its own curve arithmetic on plain
integers, its own hashing (hashlib) and its own key derivation (hmac).  The only code
shared with the modules under review is the AES-GCM primitive of ``cryptography``.

The sections follow the six questions of the review brief.  Section 7 closes what
those left open: binding of the proof of knowledge, one result per transcript, chunk
boundaries, the verified combiner, and the two findings that need a breaking change.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import itertools
import random
from dataclasses import replace
from collections.abc import Iterator, Mapping
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import kem, shamir, threshold
from medivote.crypto.group import G, INFINITY, N, Point, hash_to_point, random_scalar, scalar_to_bytes
from medivote.crypto.kem import SealedBox
from medivote.crypto.sigma import SigmaProof, dleq_prove, schnorr_prove
from medivote.crypto.threshold import DkgCommitment
from medivote.errors import CryptoError, EncodingError, InvalidProof, ValidationError
from medivote.protocol import decryption, dkg
from medivote.protocol.decryption import (
    MAX_BATCH,
    DecryptionBatch,
    batch_context,
    combine,
    combine_batches,
    make_batch,
    verify_batch,
)
from medivote.protocol.dkg import (
    DkgComplaint,
    DkgShares,
    TrusteeSession,
    ceremony_result,
    judge_complaint,
    make_complaint,
    share_context,
    verify_commitment_msg,
    verify_shares_msg,
)

EID = b"review/election/A".ljust(32, b".")
EID_B = b"review/election/B".ljust(32, b".")


# ---------------------------------------------------------------------------
# A slow, independent implementation (plain integers, hashlib, hmac)
# ---------------------------------------------------------------------------

_P = 2**256 - 2**32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
Aff = tuple[int, int] | None


def r_add(a: Aff, b: Aff) -> Aff:
    if a is None:
        return b
    if b is None:
        return a
    (x1, y1), (x2, y2) = a, b
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = 3 * x1 * x1 * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return x3, (lam * (x1 - x3) - y1) % _P


def r_mul(k: int, point: Aff) -> Aff:
    acc: Aff = None
    k %= _N
    while k:
        if k & 1:
            acc = r_add(acc, point)
        point = r_add(point, point)
        k >>= 1
    return acc


def r_neg(a: Aff) -> Aff:
    return None if a is None else (a[0], (-a[1]) % _P)


def r_enc(a: Aff) -> bytes:
    assert a is not None
    return bytes([2 + (a[1] & 1)]) + a[0].to_bytes(32, "big")


def r_dec(text: str) -> tuple[int, int]:
    raw = bytes.fromhex(text)
    assert len(raw) == 33 and raw[0] in (2, 3)
    x = int.from_bytes(raw[1:], "big")
    y = pow((x * x * x + 7) % _P, (_P + 1) // 4, _P)
    assert y * y % _P == (x * x * x + 7) % _P
    return (x, y if (y & 1) == (raw[0] & 1) else _P - y)


def r_tagged(tag: str, *parts: bytes) -> bytes:
    digest = hashlib.sha256(tag.encode()).digest()
    h = hashlib.sha256(digest + digest)
    for part in parts:
        h.update(len(part).to_bytes(8, "big") + part)
    return h.digest()


def r_challenge(tag: str, *parts: bytes) -> int:
    seed = r_tagged("medivote/h2s/medivote/challenge/" + tag, *parts)
    return int.from_bytes(hashlib.sha512(b"medivote/h2s/expand" + seed).digest(), "big") % _N


def r_dleq_ok(b1: Aff, y1: Aff, b2: Aff, y2: Aff, c: int, s: int, context: bytes) -> bool:
    if None in (b1, y1, b2, y2) or not (0 <= c < _N and 0 <= s < _N):
        return False
    r1 = r_add(r_mul(s, b1), r_neg(r_mul(c, y1)))
    r2 = r_add(r_mul(s, b2), r_neg(r_mul(c, y2)))
    if r1 is None or r2 is None:
        return False
    parts = [r_enc(p) for p in (b1, y1, b2, y2, r1, r2)]
    return c == r_challenge("dleq", *parts, context)


def r_verify_batch(eid: bytes, vk_hex: str, bases_hex: list[str], obj: dict[str, Any]) -> bool:
    """verify_batch from the wire form of a batch, by the module docstring alone."""
    bases = [r_dec(text) for text in bases_hex]
    points = [r_dec(text) for text in obj["points"]]
    if len(bases) != len(points) or not points:
        return False
    vk = r_dec(vk_hex)
    context = r_tagged(
        "medivote/decryption/context", eid, bytes([obj["trustee"]]), obj["first_position"].to_bytes(8, "big")
    )
    seed = r_tagged(
        "medivote/decryption/statement",
        context,
        r_enc(vk),
        len(bases).to_bytes(4, "big"),
        *(r_enc(b) for b in bases),
        *(r_enc(p) for p in points),
    )
    rho = [
        r_challenge("decryption/batch-coefficient", seed, k.to_bytes(4, "big"), bytes(4))
        for k in range(len(bases))
    ]
    assert all(rho)
    combined_base: Aff = None
    combined_point: Aff = None
    for coefficient, base, point in zip(rho, bases, points):
        combined_base = r_add(combined_base, r_mul(coefficient, base))
        combined_point = r_add(combined_point, r_mul(coefficient, point))
    proof_context = r_tagged("medivote/decryption/proof", context, seed)
    c, s = int(obj["proof"]["c"], 16), int(obj["proof"]["s"], 16)
    return r_dleq_ok(_G, vk, combined_base, combined_point, c, s, proof_context)


def r_open(recipient: Aff, shared: Aff, ephemeral: Aff, ciphertext: bytes, context: bytes) -> bytes | None:
    """A sealed box opened from its shared point: HKDF-SHA256 then AES-256-GCM, nonce zero."""
    salt = r_tagged("medivote/kem/salt", r_enc(ephemeral), r_enc(recipient), context)
    aad = r_tagged("medivote/kem/aad", r_enc(ephemeral), r_enc(recipient), context)
    prk = hmac.new(salt, r_enc(shared), hashlib.sha256).digest()
    key = hmac.new(prk, b"medivote/kem/key" + b"\x01", hashlib.sha256).digest()
    try:
        return AESGCM(key).decrypt(bytes(12), ciphertext, aad)
    except InvalidTag:
        return None


def r_judge(
    eid: bytes, keys_hex: list[str], commitment: dict[str, Any], shares: dict[str, Any], complaint: dict[str, Any]
) -> str | None:
    """judge_complaint for messages the chain has accepted, from their wire forms."""
    n = len(keys_hex)
    complainer, dealer = complaint["complainer"], complaint["dealer"]
    if not (1 <= complainer <= n and 1 <= dealer <= n) or complainer == dealer:
        return None
    if commitment["index"] != dealer or shares["dealer"] != dealer:
        return None
    box = shares["boxes"][complainer - 1 if complainer < dealer else complainer - 2]
    ciphertext = bytes.fromhex(box["ct"])
    recipient, ephemeral, shared = r_dec(keys_hex[complainer - 1]), r_dec(box["ephemeral"]), r_dec(complaint["shared"])
    proof_context = r_tagged("medivote/dkg/complaint", eid, bytes([dealer, complainer]), ciphertext)
    c, s = int(complaint["proof"]["c"], 16), int(complaint["proof"]["s"], 16)
    if not r_dleq_ok(_G, recipient, ephemeral, shared, c, s, proof_context):
        return None
    slot = r_tagged("medivote/dkg/share", eid, bytes([dealer, complainer]))
    plaintext = r_open(recipient, shared, ephemeral, ciphertext, slot)
    if plaintext is None or len(plaintext) != 32:
        return "dealer"
    value = int.from_bytes(plaintext, "big")
    if value >= _N:
        return "dealer"
    expected: Aff = None
    for k, text in enumerate(commitment["coefficients"]):
        expected = r_add(expected, r_mul(pow(complainer, k, _N), r_dec(text)))
    return "complainer" if r_mul(value, _G) == expected else "dealer"


def aff(point: Point) -> Aff:
    return None if point.is_infinity else (point.x, point.y)


# ---------------------------------------------------------------------------
# A ceremony whose secrets the test keeps
# ---------------------------------------------------------------------------


class World:
    def __init__(self, t: int, n: int, eid: bytes = EID, transport_secrets: list[int] | None = None) -> None:
        self.t, self.n, self.eid = t, n, eid
        self.indices = list(range(1, n + 1))
        self.transport_secrets = transport_secrets or [random_scalar() for _ in self.indices]
        self.keys = [G * secret for secret in self.transport_secrets]
        self.polynomials = [[random_scalar() for _ in range(t)] for _ in self.indices]
        self.sessions = [self.session(index) for index in self.indices]
        self.commitments = [session.commitment for session in self.sessions]
        self.shares = [session.shares() for session in self.sessions]

    def session(self, index: int, polynomial: list[int] | None = None) -> TrusteeSession:
        return TrusteeSession(
            self.eid,
            self.t,
            self.keys,
            index,
            self.transport_secrets[index - 1],
            self.polynomials[index - 1] if polynomial is None else polynomial,
        )

    def share(self, dealer: int, recipient: int) -> int:
        return shamir.eval_polynomial(self.polynomials[dealer - 1], recipient)

    def box(self, dealer: int, recipient: int) -> SealedBox:
        return self.shares[dealer - 1].boxes[dkg._slot(dealer, recipient)]

    def with_box(self, dealer: int, recipient: int, box: SealedBox) -> list[DkgShares]:
        message = self.shares[dealer - 1]
        boxes = list(message.boxes)
        boxes[dkg._slot(dealer, recipient)] = box
        out = list(self.shares)
        out[dealer - 1] = replace(message, boxes=tuple(boxes))
        return out

    def seal(self, dealer: int, recipient: int, plaintext: bytes) -> SealedBox:
        return kem.seal(self.keys[recipient - 1], plaintext, share_context(self.eid, dealer, recipient))

    def judge(self, complaint: DkgComplaint, shares: list[DkgShares] | None = None) -> str | None:
        shares = self.shares if shares is None else shares
        return judge_complaint(
            self.eid,
            self.t,
            self.keys,
            self.commitments[complaint.dealer - 1],
            shares[complaint.dealer - 1],
            complaint,
        )

    def judge_both(self, complaint: DkgComplaint, shares: list[DkgShares] | None = None) -> str | None:
        """The module's verdict, checked against the independent judge."""
        shares = self.shares if shares is None else shares
        verdict = self.judge(complaint, shares)
        dealer = complaint.dealer
        if 1 <= dealer <= self.n:
            reference = r_judge(
                self.eid,
                [key.to_hex() for key in self.keys],
                self.commitments[dealer - 1].to_obj(),
                shares[dealer - 1].to_obj(),
                complaint.to_obj(),
            )
            assert verdict == reference
        return verdict


def raw_complaint(w: World, complainer: int, dealer: int, box: SealedBox, secret: int | None = None) -> DkgComplaint:
    """What a trustee can publish without make_complaint's refusals."""
    secret = w.transport_secrets[complainer - 1] if secret is None else secret
    proof = dleq_prove(secret, G, box.ephemeral, dkg._complaint_context(w.eid, dealer, complainer, box))
    return DkgComplaint(complainer, dealer, box.ephemeral * secret, proof)


def box_for_wrong_key(w: World, dealer: int, recipient: int, reader: int, plaintext: bytes) -> SealedBox:
    """A box in the slot (dealer, recipient), proven for that slot, but encrypted to ``reader``."""
    context = share_context(w.eid, dealer, recipient)
    r = random_scalar()
    ephemeral, shared, reader_key = G * r, w.keys[reader - 1] * r, w.keys[reader - 1]
    salt = r_tagged("medivote/kem/salt", ephemeral.to_bytes(), reader_key.to_bytes(), context)
    aad = r_tagged("medivote/kem/aad", ephemeral.to_bytes(), reader_key.to_bytes(), context)
    prk = hmac.new(salt, shared.to_bytes(), hashlib.sha256).digest()
    key = hmac.new(prk, b"medivote/kem/key\x01", hashlib.sha256).digest()
    ciphertext = AESGCM(key).encrypt(bytes(12), plaintext, aad)
    pok = tagged_hash("medivote/kem/pok", w.keys[recipient - 1].to_bytes(), context, ciphertext)
    return SealedBox(ephemeral, ciphertext, schnorr_prove(r, pok))


@pytest.fixture(scope="module")
def w23() -> World:
    return World(2, 3)


@pytest.fixture(scope="module")
def w35() -> World:
    return World(3, 5)


# ---------------------------------------------------------------------------
# 1. The key ceremony
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shape", [(1, 1), (2, 2), (2, 3), (3, 3)], ids=str)
def test_q1_result_and_final_shares_match_a_computation_from_the_polynomials(shape):
    w = World(*shape)
    assert all(session.receive(w.commitments, w.shares) == [] for session in w.sessions)
    key, vks = ceremony_result(w.t, w.n, list(reversed(w.commitments)), election_id=w.eid)
    secret = sum(p[0] for p in w.polynomials) % _N
    assert aff(key) == r_mul(secret, _G)
    for j, session in zip(w.indices, w.sessions):
        expected = sum(sum(a * pow(j, k, _N) for k, a in enumerate(p)) for p in w.polynomials) % _N
        assert session.final_share() == expected
        assert aff(vks[j - 1]) == r_mul(expected, _G)
    # any t final shares interpolate to the secret, t - 1 of them to something else
    for subset in itertools.combinations(w.indices, w.t):
        assert shamir.combine([(j, w.sessions[j - 1].final_share()) for j in subset]) == secret
    if w.t > 1:
        fewer = [(j, w.sessions[j - 1].final_share()) for j in w.indices[: w.t - 1]]
        assert shamir.combine(fewer) != secret


def _rogue_commitment(w: World) -> tuple[Point, int, DkgCommitment]:
    """The last dealer aims the joint key at its own key X: C_0 = X - sum(other C_0)."""
    x = random_scalar()
    target = G * x
    others = INFINITY
    for commitment in w.commitments[:-1]:
        others = others + commitment.coefficients[0]
    points = (target - others,) + w.commitments[-1].coefficients[1:]
    # the best proof it can make: knowledge of x, in the right context for its commitment
    context = threshold._pok_context(dkg.dkg_params(w.eid, w.t, w.n), w.n, points)
    return target, x, DkgCommitment(w.n, points, schnorr_prove(x, context))


def test_q1_rogue_key_is_stopped_by_the_proof_and_only_by_the_proof(w23):
    w = w23
    target, _, rogue = _rogue_commitment(w)
    transcript = w.commitments[:-1] + [rogue]
    assert not verify_commitment_msg(w.eid, w.t, w.n, rogue)
    with pytest.raises(ValidationError):
        ceremony_result(w.t, w.n, transcript, election_id=w.eid)
    for index in (1, 2):
        with pytest.raises(ValidationError):
            w.session(index).receive(transcript, w.shares)
    # Summed without the proofs the attacker owns the key.  ceremony_result cannot be asked
    # to do that any more: the election id is required (see the last tests of this file).
    assert threshold.joint_public_key(transcript) == target


def test_q1_the_last_dealer_fixes_k_bits_of_the_key_for_about_2_to_the_k_point_additions(w23):
    """How much bias, at what cost: one point addition per attempt, one proof at the end."""
    w, bits = w23, 8
    others = INFINITY
    for commitment in w.commitments[:-1]:
        others = others + commitment.coefficients[0]
    polynomial = list(w.polynomials[-1])
    joint = others + G * polynomial[0]
    attempts = 0
    while joint.x % (1 << bits) != 0:  # "the key the attacker likes": low bits of x all zero
        joint = joint + G
        polynomial[0] += 1
        attempts += 1
        assert attempts < 40 * (1 << bits)
    grinder = w.session(w.n, polynomial)
    transcript = w.commitments[:-1] + [grinder.commitment]
    shares = w.shares[:-1] + [grinder.shares()]
    # Everything about the biased ceremony is valid: nothing in the frozen messages can stop it.
    assert verify_commitment_msg(w.eid, w.t, w.n, grinder.commitment)
    assert verify_shares_msg(w.eid, w.keys, shares[-1])
    assert all(w.session(index).receive(transcript, shares) == [] for index in (1, 2))
    key, _ = ceremony_result(w.t, w.n, transcript, election_id=w.eid)
    assert key == joint and key.x % (1 << bits) == 0
    # ... and it still does not know the key: the honest constant terms are in it.
    assert key != G * polynomial[0]


def test_q1_cancelled_higher_coefficients_stall_the_ceremony_and_nobody_can_complain(w23):
    """Only the constant term has a proof.  The last dealer publishes C_1 = -sum(other C_1):
    the commitment is valid, the ceremony is degenerate, and no trustee has anything to
    complain about.  The chain must therefore run ceremony_result when the last commitment
    arrives and refuse that commitment if it raises."""
    w = w23
    others = INFINITY
    for commitment in w.commitments[:-1]:
        others = others + commitment.coefficients[1]
    a0 = w.polynomials[-1][0]
    points = (G * a0, -others)
    context = threshold._pok_context(dkg.dkg_params(w.eid, w.t, w.n), w.n, points)
    spoiler = DkgCommitment(w.n, points, schnorr_prove(a0, context))
    assert verify_commitment_msg(w.eid, w.t, w.n, spoiler)  # the chain's per-message check passes
    transcript = w.commitments[:-1] + [spoiler]
    with pytest.raises(ValidationError):
        ceremony_result(w.t, w.n, transcript, election_id=w.eid)
    for index in (1, 2):
        session = w.session(index)
        with pytest.raises(ValidationError):  # not a complaint: nothing names the culprit
            session.receive(transcript, w.shares)
    # the first n - 1 commitments alone give no warning
    assert all(verify_commitment_msg(w.eid, w.t, w.n, c) for c in transcript)


def test_q1_the_last_dealer_can_zero_one_trustees_verification_key(w23):
    """Same trick aimed at one trustee: its verification key becomes the identity."""
    w, victim = w23, 2
    others = INFINITY  # the other dealers' committed polynomials evaluated at the victim
    for commitment in w.commitments[:-1]:
        others = others + commitment.coefficients[0] + commitment.coefficients[1] * victim
    a0 = w.polynomials[-1][0]
    c1 = (others + G * a0) * (N - pow(victim, -1, N))
    points = (G * a0, c1)
    context = threshold._pok_context(dkg.dkg_params(w.eid, w.t, w.n), w.n, points)
    spoiler = DkgCommitment(w.n, points, schnorr_prove(a0, context))
    assert verify_commitment_msg(w.eid, w.t, w.n, spoiler)
    transcript = w.commitments[:-1] + [spoiler]
    with pytest.raises(ValidationError):
        ceremony_result(w.t, w.n, transcript, election_id=w.eid)
    with pytest.raises(ValidationError):
        w.session(victim).receive(transcript, w.shares)


def test_q1_a_share_sealed_to_the_wrong_key_passes_the_chain_and_is_convicted_by_complaint(w23):
    """The box for trustee 2 carries a valid proof for trustee 2's slot but is encrypted to
    trustee 3.  Only trustee 2 can notice; its complaint convicts the dealer."""
    w = w23
    box = box_for_wrong_key(w, 1, 2, 3, scalar_to_bytes(w.share(1, 2)))
    shares = w.with_box(1, 2, box)
    assert verify_shares_msg(w.eid, w.keys, shares[0])
    assert w.session(3).receive(w.commitments, shares) == []
    complaints = w.session(2).receive(w.commitments, shares)
    assert [(c.complainer, c.dealer) for c in complaints] == [(2, 1)]
    assert w.judge_both(complaints[0], shares) == "dealer"
    with pytest.raises(ValidationError):
        w.session(2).final_share()


@pytest.mark.parametrize("victim", [2, 3])
def test_q1_one_bad_share_is_complained_about_by_its_recipient_alone(w23, victim):
    w = w23
    wrong = scalar_to_bytes((w.share(1, victim) + 1) % N)
    shares = w.with_box(1, victim, w.seal(1, victim, wrong))
    assert verify_shares_msg(w.eid, w.keys, shares[0])  # the chain cannot see inside
    for index in (2, 3):
        complaints = w.session(index).receive(w.commitments, shares)
        if index == victim:
            assert [(c.complainer, c.dealer) for c in complaints] == [(victim, 1)]
            assert w.judge_both(complaints[0], shares) == "dealer"
        else:
            assert complaints == []


def test_q1_anyone_can_make_a_valid_commitment_under_any_index(w23):
    """Why the chain must take a commitment only from the trustee whose index it carries, and
    why a trustee must read only final blocks: shown a forged commitment for dealer 1 beside
    dealer 1's real box, an honest trustee publishes a complaint that opens the real share."""
    w = w23
    impostor = w.session(3, [random_scalar(), random_scalar()])  # trustee 3's own secrets ...
    forged = threshold.DkgDealer(dkg.dkg_params(w.eid, w.t, w.n), 1).commitment  # ... index 1
    assert impostor.index == 3 and forged.index == 1
    assert verify_commitment_msg(w.eid, w.t, w.n, forged)
    # two commitments under one index are refused everywhere
    with pytest.raises(ValidationError):
        ceremony_result(w.t, w.n, [forged] + w.commitments, election_id=w.eid)
    with pytest.raises(ValidationError):
        ceremony_result(w.t, w.n, [forged, w.commitments[0], w.commitments[2]], election_id=w.eid)
    # dealer 1 itself refuses a transcript that has somebody else's polynomial in its seat
    with pytest.raises(ValidationError):
        w.session(1).receive([forged] + w.commitments[1:], w.shares)
    # trustee 2 cannot tell, and complains about a perfectly good share
    complaints = w.session(2).receive([forged] + w.commitments[1:], w.shares)
    assert [(c.complainer, c.dealer) for c in complaints] == [(2, 1)]
    opened = kem.open_with_shared_point(w.keys[1], complaints[0].shared, w.box(1, 2), share_context(w.eid, 1, 2))
    assert int.from_bytes(opened, "big") == w.share(1, 2)
    assert w.judge_both(complaints[0]) == "complainer"  # on the real chain it reads as a false complaint


def test_q1_silence_is_not_consent_one_dealer_and_two_late_trustees_lose_the_election(w23):
    """ceremony_result knows nothing about complaints.  Dealer 3 sends bad shares to trustees
    1 and 2; if their complaints come too late and the chain goes on, it publishes a key for
    which only trustee 3 holds a share: with threshold 2, nothing sealed to it ever opens."""
    w = w23
    shares = w.shares
    for victim in (1, 2):
        shares = World.with_box(_Shim(w, shares), 3, victim, w.seal(3, victim, bytes(32)))
    assert verify_shares_msg(w.eid, w.keys, shares[2])
    sessions = {index: w.session(index) for index in w.indices}
    complaints = {index: sessions[index].receive(w.commitments, shares) for index in w.indices}
    assert [len(complaints[index]) for index in w.indices] == [1, 1, 0]
    key, vks = ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)  # the chain, unaware
    assert G * sessions[3].final_share() == vks[2]
    for index in (1, 2):
        with pytest.raises(ValidationError):
            sessions[index].final_share()
    # One share is not two: trustee 3 alone opens nothing sealed to the key.
    box = kem.seal(key, b"ballot", b"review/ballot")
    alone = combine(1, {3: [box.ephemeral * sessions[3].final_share()]})[0]
    with pytest.raises(CryptoError):
        kem.open_with_shared_point(key, alone, box, b"review/ballot")
    # Evidence the existing formats can already carry: a batch over a public point whose
    # discrete log nobody knows proves possession of the share behind a verification key.
    ready = hash_to_point("review/trustee/ready", w.eid)
    proof_of_share = make_batch(w.eid, 3, sessions[3].final_share(), 0, [ready])
    assert verify_batch(w.eid, vks[2], [ready], proof_of_share)
    guess = make_batch(w.eid, 1, random_scalar(), 0, [ready])
    assert not verify_batch(w.eid, vks[0], [ready], guess)


class _Shim:
    """Lets World.with_box work on a list of messages that was already changed."""

    def __init__(self, world: World, shares: list[DkgShares]) -> None:
        self.shares = shares


# ---------------------------------------------------------------------------
# 2. Complaints
# ---------------------------------------------------------------------------


def _bad_boxes(w: World, dealer: int, recipient: int) -> dict[str, SealedBox]:
    good = w.share(dealer, recipient)
    return {
        "off by one": w.seal(dealer, recipient, scalar_to_bytes((good + 1) % N)),
        "another trustee's share": w.seal(dealer, recipient, scalar_to_bytes(w.share(dealer, 1 if recipient != 1 else 2))),
        "not reduced": w.seal(dealer, recipient, (N + 5).to_bytes(32, "big")),
        "all ones": w.seal(dealer, recipient, b"\xff" * 32),
        "zero": w.seal(dealer, recipient, bytes(32)),
        "garbage ciphertext": box_for_wrong_key(w, dealer, recipient, dealer, bytes(32)),
    }


def test_q2_every_true_complaint_convicts_the_dealer_and_only_the_dealer(w23):
    w = w23
    for name, box in _bad_boxes(w, 3, 2).items():
        shares = w.with_box(3, 2, box)
        assert verify_shares_msg(w.eid, w.keys, shares[2]), name
        complaints = w.session(2).receive(w.commitments, shares)
        assert len(complaints) == 1, name
        assert w.judge_both(complaints[0], shares) == "dealer", name
        # the same complaint against the dealer's honest message is not even admissible
        assert w.judge_both(complaints[0]) is None, name


def test_q2_a_false_complaint_convicts_the_complainer_whatever_the_slot(w35):
    w = w35
    for dealer, complainer in [(1, 2), (5, 1), (3, 5), (2, 4)]:
        complaint = make_complaint(w.eid, complainer, dealer, w.transport_secrets[complainer - 1], w.box(dealer, complainer))
        assert w.judge_both(complaint) == "complainer"


def test_q2_a_good_share_cannot_be_turned_into_a_conviction_of_the_dealer(w23):
    """A forged opening: the complainer wants the judge to decrypt with the wrong point."""
    w = w23
    box, secret = w.box(1, 2), w.transport_secrets[1]
    honest = raw_complaint(w, 2, 1, box)
    other = random_scalar()
    context = dkg._complaint_context(w.eid, 1, 2, box)
    forgeries = {
        "random point, honest proof": replace(honest, shared=G * other),
        "point and proof made with another secret": raw_complaint(w, 2, 1, box, secret=other),
        "negated point": replace(honest, shared=-honest.shared),
        "the ephemeral point itself": replace(honest, shared=box.ephemeral),
        "the complainer's key": replace(honest, shared=w.keys[1]),
        "proof about two other bases": DkgComplaint(2, 1, G * (other * secret % N), dleq_prove(secret, G, G * other, context)),
        "schnorr proof for the key": replace(honest, proof=schnorr_prove(secret, context)),
        "zero proof": replace(honest, proof=SigmaProof(0, 0)),
        "identity": replace(honest, shared=INFINITY),
    }
    for name, forged in forgeries.items():
        assert w.judge_both(forged) is None if name != "identity" else w.judge(forged) is None, name
    assert w.judge_both(honest) == "complainer"


def test_q2_an_opening_cannot_be_reused_by_or_against_anyone_else(w23):
    w = w23
    honest = raw_complaint(w, 2, 1, w.box(1, 2))
    assert w.judge_both(honest) == "complainer"
    # another trustee takes the opening, or it is aimed at another dealer
    assert w.judge_both(replace(honest, complainer=3)) is None
    assert w.judge_both(replace(honest, dealer=3)) is None
    assert w.judge_both(replace(honest, complainer=1, dealer=2)) is None
    assert w.judge(replace(honest, complainer=2, dealer=2)) is None
    # trustee 3 proves its own (true) shared point for trustee 2's box: wrong key
    box = w.box(1, 2)
    theirs = DkgComplaint(2, 1, box.ephemeral * w.transport_secrets[2], dleq_prove(w.transport_secrets[2], G, box.ephemeral, dkg._complaint_context(w.eid, 1, 2, box)))
    assert w.judge_both(theirs) is None
    # the complaint is tied to the box: judged beside any other box of the dealer it fails
    moved = w.with_box(1, 2, w.seal(1, 2, scalar_to_bytes(w.share(1, 2))))
    assert w.judge_both(honest, moved) is None


def test_q2_no_replay_in_another_election_even_with_the_same_keys_and_the_same_box(w23):
    w = w23
    other = World(2, 3, eid=EID_B, transport_secrets=w.transport_secrets)
    complaint = raw_complaint(w, 2, 1, w.box(1, 2))
    assert w.judge_both(complaint) == "complainer"
    assert other.judge_both(complaint) is None
    # Even if the very same box sat in the other election's message (the chain would refuse
    # it), the complaint is not admissible there: its proof names the election.
    planted = other.with_box(1, 2, w.box(1, 2))
    assert not verify_shares_msg(other.eid, other.keys, planted[0])
    assert other.judge_both(complaint, planted) is None
    assert judge_complaint(other.eid, 2, other.keys, w.commitments[0], w.shares[0], complaint) is None


def test_q2_a_complaint_has_many_encodings_so_the_chain_counts_slots_not_hashes(w23):
    """Judging is a pure function, so a replay convicts "again": the ceremony must end at the
    first admissible complaint, and (complainer, dealer) is the identity of a complaint."""
    w = w23
    box, secret = w.box(1, 2), w.transport_secrets[1]
    first, second = make_complaint(w.eid, 2, 1, secret, box), make_complaint(w.eid, 2, 1, secret, box)
    assert first != second and first.shared == second.shared
    assert canonical_bytes(first.to_obj()) != canonical_bytes(second.to_obj())
    assert [w.judge(first), w.judge(second), w.judge(first)] == ["complainer"] * 3
    # a third party cannot make a third one from the two it has seen
    mixed = replace(first, proof=SigmaProof(first.proof.c, second.proof.s))
    assert w.judge(mixed) is None


def test_q2_a_complaint_opens_one_box_and_nothing_else(w23):
    w = w23
    other = World(2, 3, eid=EID_B, transport_secrets=w.transport_secrets)
    complaint = make_complaint(w.eid, 2, 1, w.transport_secrets[1], w.box(1, 2))
    slot = share_context(w.eid, 1, 2)
    opened = kem.open_with_shared_point(w.keys[1], complaint.shared, w.box(1, 2), slot)
    assert int.from_bytes(opened, "big") == w.share(1, 2)
    # every other box of this election and of another one with the same keys stays shut
    for world in (w, other):
        for dealer in world.indices:
            for recipient in world.indices:
                if dealer == recipient or (world is w and (dealer, recipient) == (1, 2)):
                    continue
                context = share_context(world.eid, dealer, recipient)
                box = world.box(dealer, recipient)
                assert r_open(aff(world.keys[recipient - 1]), aff(complaint.shared), aff(box.ephemeral), box.ciphertext, context) is None
    # the published point is one Diffie-Hellman value, not the transport secret
    assert complaint.shared not in (w.keys[1], G * w.transport_secrets[1], w.box(1, 2).ephemeral)


def test_q2_seeded_fuzz_of_complaints_agrees_with_the_independent_judge(w23):
    w = w23
    rng = random.Random(20261216)
    bad = w.with_box(3, 1, w.seal(3, 1, bytes(32)))
    seeds = [
        (raw_complaint(w, 2, 1, w.box(1, 2)), w.shares),
        (raw_complaint(w, 1, 3, bad[2].boxes[0]), bad),
        (raw_complaint(w, 3, 2, w.box(2, 3)), w.shares),
    ]
    verdicts: dict[str | None, int] = {}
    for round_ in range(45):
        complaint, shares = seeds[round_ % len(seeds)]
        choice = rng.randrange(7)
        if choice == 0:
            complaint = replace(complaint, complainer=rng.randint(1, 4))
        elif choice == 1:
            complaint = replace(complaint, dealer=rng.randint(1, 4))
        elif choice == 2:
            complaint = replace(complaint, shared=complaint.shared + G * rng.randrange(1, 3))
        elif choice == 3:
            complaint = replace(complaint, proof=SigmaProof(complaint.proof.c ^ (1 << rng.randrange(250)), complaint.proof.s))
        elif choice == 4:
            complaint = replace(complaint, proof=SigmaProof(complaint.proof.c, (complaint.proof.s + rng.randrange(1, N)) % N))
        elif choice == 5:
            shares = w.shares if shares is bad else bad
        if not (1 <= complaint.complainer <= 3 and 1 <= complaint.dealer <= 3):
            verdict = judge_complaint(w.eid, w.t, w.keys, w.commitments[0], shares[0], complaint)
            assert verdict is None
        else:
            verdict = w.judge_both(complaint, shares)
        verdicts[verdict] = verdicts.get(verdict, 0) + 1
    assert set(verdicts) == {None, "dealer", "complainer"}


JUNK: list[Any] = [None, 0, 1, -1, True, 2**300, "x", b"x", 1.5, [], (), {}, G, INFINITY, object()]


def test_q2_malformed_everything_is_inadmissible_and_never_raises(w23):
    w = w23
    complaint = raw_complaint(w, 2, 1, w.box(1, 2))
    good: list[Any] = [w.eid, w.t, w.keys, w.commitments[0], w.shares[0], complaint]
    assert judge_complaint(*good) == "complainer"
    for position in range(len(good)):
        for junk in JUNK:
            arguments = list(good)
            arguments[position] = junk
            if position == 1 and junk in (1,):
                continue  # a valid threshold of another ceremony, judged below
            assert judge_complaint(*arguments) is None
    assert judge_complaint(w.eid, 1, w.keys, w.commitments[0], w.shares[0], complaint) is None
    assert judge_complaint(w.eid, 3, w.keys, w.commitments[0], w.shares[0], complaint) is None
    for field in ("complainer", "dealer", "shared", "proof"):
        for junk in JUNK:
            if type(junk) is int and junk == getattr(complaint, field):
                continue  # not junk: the value it already has
            assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], w.shares[0], replace(complaint, **{field: junk})) is None
    for junk in JUNK:
        assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], replace(w.shares[0], boxes=junk), complaint) is None
        boxes = (replace(w.shares[0].boxes[0], ciphertext=junk), w.shares[0].boxes[1])
        assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], replace(w.shares[0], boxes=boxes), complaint) is None
        assert judge_complaint(w.eid, w.t, w.keys, replace(w.commitments[0], coefficients=junk), w.shares[0], complaint) is None
        assert judge_complaint(w.eid, w.t, [w.keys[0], junk, w.keys[2]], w.commitments[0], w.shares[0], complaint) is None
    # transport keys that are not distinct, or one too many or too few
    assert judge_complaint(w.eid, w.t, [w.keys[0], w.keys[1], w.keys[1]], w.commitments[0], w.shares[0], complaint) is None
    assert judge_complaint(w.eid, w.t, w.keys + [G], w.commitments[0], w.shares[0], complaint) is None
    assert judge_complaint(w.eid, w.t, w.keys[:2], w.commitments[0], w.shares[0], complaint) is None


# ---------------------------------------------------------------------------
# 3. The aggregated batch proof
# ---------------------------------------------------------------------------

BASES = [hash_to_point("review/trustee/base", bytes([k])) for k in range(5)]
MORE = [hash_to_point("review/trustee/more", bytes([k])) for k in range(3)]


class Shares:
    """A 2-of-3 key from a real ceremony."""

    def __init__(self) -> None:
        self.world = World(2, 3)
        assert all(s.receive(self.world.commitments, self.world.shares) == [] for s in self.world.sessions)
        self.key, vks = ceremony_result(2, 3, self.world.commitments, election_id=EID)
        self.vk = {j: vks[j - 1] for j in (1, 2, 3)}
        self.share = {j: self.world.sessions[j - 1].final_share() for j in (1, 2, 3)}
        self.secret = sum(p[0] for p in self.world.polynomials) % N


@pytest.fixture(scope="module")
def ks() -> Shares:
    return Shares()


def both(ks: Shares, trustee: int, bases: list[Point], batch: DecryptionBatch, eid: bytes = EID) -> bool:
    """verify_batch, checked against the independent verifier."""
    verdict = verify_batch(eid, ks.vk[trustee], bases, batch)
    reference = r_verify_batch(eid, ks.vk[trustee].to_hex(), [b.to_hex() for b in bases], batch.to_obj())
    assert verdict == reference
    return verdict


def forge(eid: bytes, trustee: int, share: int, first: int, bases: list[Point], points: list[Point]) -> DecryptionBatch:
    """Any points, with the only proof a cheater can make: honest for the combined base."""
    context = batch_context(eid, trustee, first)
    seed = decryption._statement(context, G * share, bases, points)
    combined = INFINITY
    for k, base in enumerate(bases):
        combined = combined + base * decryption._coefficient(seed, k)
    proof = dleq_prove(share, G, combined, decryption._proof_context(context, seed))
    return DecryptionBatch(trustee, first, tuple(points), proof)


@pytest.mark.parametrize("size", [1, 2, 5])
def test_q3_the_independent_verifier_accepts_honest_batches(ks, size):
    for trustee in (1, 3):
        batch = make_batch(EID, trustee, ks.share[trustee], 11, BASES[:size])
        assert both(ks, trustee, BASES[:size], batch)
        assert [aff(p) for p in batch.points] == [r_mul(ks.share[trustee], aff(b)) for b in BASES[:size]]
        # and the forging helper is a faithful prover when the points are right
        assert both(ks, trustee, BASES[:size], forge(EID, trustee, ks.share[trustee], 11, BASES[:size], list(batch.points)))


def test_q3_no_point_can_be_changed_swapped_reordered_or_moved(ks):
    trustee, first = 2, 7
    batch = make_batch(EID, trustee, ks.share[trustee], first, BASES)
    assert both(ks, trustee, BASES, batch)
    points = list(batch.points)

    def refused(candidate: DecryptionBatch, bases: list[Point] = BASES, who: int = trustee, eid: bytes = EID) -> bool:
        return not verify_batch(eid, ks.vk[who], bases, candidate)

    # changed
    for k in range(len(points)):
        assert refused(replace(batch, points=tuple(points[:k] + [points[k] + G] + points[k + 1 :])))
        assert refused(replace(batch, points=tuple(points[:k] + [-points[k]] + points[k + 1 :])))
    # swapped, with and without their bases (the statement is ordered)
    swapped_points = [points[1], points[0]] + points[2:]
    swapped_bases = [BASES[1], BASES[0]] + BASES[2:]
    assert refused(replace(batch, points=tuple(swapped_points)))
    assert refused(batch, swapped_bases)
    assert refused(replace(batch, points=tuple(swapped_points)), swapped_bases)
    assert not both(ks, trustee, swapped_bases, replace(batch, points=tuple(swapped_points)))
    rotated = points[1:] + points[:1]
    assert refused(replace(batch, points=tuple(rotated)), BASES[1:] + BASES[:1])
    # moved to another position: the same true points, one place along
    assert refused(replace(batch, first_position=first + 1))
    assert refused(replace(batch, first_position=first - 1))
    assert refused(replace(batch, first_position=0))
    # a prefix, a suffix, or an extension of the batch under the same proof
    assert refused(replace(batch, points=tuple(points[:-1])), BASES[:-1])
    assert refused(replace(batch, points=tuple(points[1:]), first_position=first + 1), BASES[1:])
    extra = MORE[0] * ks.share[trustee]
    assert refused(replace(batch, points=tuple(points + [extra])), BASES + [MORE[0]])
    # another trustee's name (under either key), another election
    assert refused(replace(batch, trustee=3))
    assert refused(replace(batch, trustee=3), who=3)
    assert refused(batch, who=3)
    assert refused(batch, eid=EID_B)
    # the proof of a sibling batch (same trustee, same bases, other position / other election)
    sibling = make_batch(EID, trustee, ks.share[trustee], first + 1, BASES)
    elsewhere = make_batch(EID_B, trustee, ks.share[trustee], first, BASES)
    assert sibling.points == batch.points == elsewhere.points
    assert refused(replace(batch, proof=sibling.proof)) and refused(replace(batch, proof=elsewhere.proof))
    assert not both(ks, trustee, BASES, replace(batch, proof=sibling.proof))


def _cancelling(ks: Shares, bases: list[Point], rounds: int) -> list[DecryptionBatch]:
    """The adaptive attack on a linear combination: look at the coefficients, shift two
    points so that their errors cancel under them, look again."""
    trustee, first, share = 1, 3, ks.share[1]
    context = batch_context(EID, trustee, first)
    points = [base * share for base in bases]
    error = hash_to_point("review/trustee/error")
    attempts = []
    for _ in range(rounds):
        seed = decryption._statement(context, ks.vk[trustee], bases, points)
        rho0, rho1 = decryption._coefficient(seed, 0), decryption._coefficient(seed, 1)
        # rho0 * (rho1 * E) + rho1 * (-rho0 * E) == 0 under the coefficients just seen
        points = [bases[0] * share + error * rho1, bases[1] * share + error * (N - rho0)] + points[2:]
        attempts.append(forge(EID, trustee, share, first, bases, points))
        error = error + G
    return attempts


@pytest.mark.parametrize("bases", [BASES[:2], BASES, [BASES[0], BASES[0], BASES[1]]], ids=["two", "five", "repeated"])
def test_q3_two_errors_cannot_be_made_to_cancel(ks, bases):
    attempts = _cancelling(ks, bases, 6)
    assert not any(verify_batch(EID, ks.vk[1], bases, attempt) for attempt in attempts)
    assert not both(ks, 1, bases, attempts[-1])
    # errors that cancel in a plain sum (all coefficients equal) do no better
    share = ks.share[1]
    plain = [bases[0] * share + G, bases[1] * share - G] + [b * share for b in bases[2:]]
    assert not both(ks, 1, bases, forge(EID, 1, share, 3, bases, plain))


def test_q3_the_cancelling_attack_works_as_soon_as_the_points_leave_the_hash(ks, monkeypatch):
    """What the binding is for: with coefficients that ignore the points, round two wins."""
    real = decryption._statement

    def weak(context: bytes, verification_key: Point, bases: Any, points: Any) -> bytes:
        return real(context, verification_key, bases, bases)

    monkeypatch.setattr(decryption, "_statement", weak)
    attempts = _cancelling(ks, BASES[:2], 2)
    assert verify_batch(EID, ks.vk[1], BASES[:2], attempts[-1])
    assert attempts[-1].points[0] != BASES[0] * ks.share[1]


def test_q3_degenerate_points_and_bases(ks):
    share, vk = ks.share[2], ks.vk[2]
    # the generator, the verification key itself, a base and its negation, one base many times
    for bases in ([G], [vk], [G, vk, ks.key], [BASES[0], -BASES[0]], [BASES[1]] * 4, [G, G]):
        batch = make_batch(EID, 2, share, 0, bases)
        assert both(ks, 2, bases, batch)
    # the identity never verifies, wherever it stands
    batch = make_batch(EID, 2, share, 0, BASES[:3])
    for k in range(3):
        assert not verify_batch(EID, vk, BASES[:k] + [INFINITY] + BASES[k + 1 : 3], batch)
        points = batch.points[:k] + (INFINITY,) + batch.points[k + 1 :]
        assert not verify_batch(EID, vk, BASES[:3], replace(batch, points=points))
    assert not verify_batch(EID, INFINITY, BASES[:3], batch)
    with pytest.raises(CryptoError):
        make_batch(EID, 2, share, 0, [BASES[0], INFINITY])
    # a pair of points that sums to the identity under equal weights is still two claims
    pair = [BASES[0], -BASES[0]]
    cheat = [BASES[0] * share + G, -(BASES[0] * share) - G]
    assert not both(ks, 2, pair, forge(EID, 2, share, 0, pair, cheat))


def test_q3_a_batch_of_one_is_bound_like_any_other(ks):
    share = ks.share[3]
    batch = make_batch(EID, 3, share, 5, [BASES[0]])
    assert both(ks, 3, [BASES[0]], batch)
    assert not both(ks, 3, [BASES[1]], batch)
    assert not verify_batch(EID, ks.vk[3], [BASES[0]], replace(batch, first_position=6))
    assert not verify_batch(EID, ks.vk[3], [BASES[0]], replace(batch, points=(BASES[0] * (share + 1),)))
    assert not both(ks, 3, [BASES[0]], forge(EID, 3, share, 5, [BASES[0]], [BASES[0] * (share + 1)]))
    # a trustee who knows another share cannot use it under its own name
    assert not both(ks, 3, [BASES[0]], forge(EID, 3, ks.share[1], 5, [BASES[0]], [BASES[0] * ks.share[1]]))
    # nor split one batch into two with one proof
    two = make_batch(EID, 3, share, 5, BASES[:2])
    assert not verify_batch(EID, ks.vk[3], [BASES[0]], replace(two, points=two.points[:1]))


def test_q3_seeded_mutations_agree_with_the_independent_verifier(ks):
    rng = random.Random(3)
    honest = make_batch(EID, 2, ks.share[2], 9, BASES[:3])
    accepted = 0
    for _ in range(24):
        batch, bases, eid = honest, list(BASES[:3]), EID
        choice = rng.randrange(8)
        k = rng.randrange(3)
        if choice == 0:
            batch = replace(batch, points=batch.points[:k] + (batch.points[k] + G,) + batch.points[k + 1 :])
        elif choice == 1:
            bases[k] = MORE[k]
        elif choice == 2:
            batch = replace(batch, first_position=rng.randrange(20))
        elif choice == 3:
            batch = replace(batch, trustee=rng.randint(1, 3))
        elif choice == 4:
            batch = replace(batch, proof=SigmaProof(batch.proof.c, (batch.proof.s + rng.randrange(N)) % N))
        elif choice == 5:
            eid = rng.choice([EID, EID_B])
        elif choice == 6:
            rng.shuffle(bases)
        verdict = verify_batch(eid, ks.vk[2], bases, batch)
        assert verdict == r_verify_batch(eid, ks.vk[2].to_hex(), [b.to_hex() for b in bases], batch.to_obj())
        unchanged = batch == honest and bases == BASES[:3] and eid == EID
        assert verdict == unchanged
        accepted += verdict
    assert 0 < accepted < 24


# ---------------------------------------------------------------------------
# 4. combine
# ---------------------------------------------------------------------------


def r_combine(t: int, contributions: dict[int, list[Point]]) -> list[Aff]:
    chosen = sorted(contributions)[:t]
    out: list[Aff] = []
    for k in range(len(contributions[chosen[0]])):
        total: Aff = None
        for i in chosen:
            weight = 1
            for j in chosen:
                if j != i:
                    weight = weight * (-j) * pow(i - j, -1, _N) % _N
            total = r_add(total, r_mul(weight, aff(contributions[i][k])))
        out.append(total)
    return out


def test_q4_combine_matches_interpolation_in_the_exponent(w35):
    w = w35
    assert all(s.receive(w.commitments, w.shares) == [] for s in w.sessions)
    secret = sum(p[0] for p in w.polynomials) % N
    bases = BASES[:2]
    points = {j: [b * w.sessions[j - 1].final_share() for b in bases] for j in w.indices}
    expected = [aff(b * secret) for b in bases]
    for subset in [(1, 2, 3), (1, 3, 5), (2, 4, 5), (3, 4, 5), (1, 2, 3, 4, 5), (5, 4, 2, 1)]:
        chosen = {j: points[j] for j in subset}
        combined = combine(3, chosen)
        assert [aff(p) for p in combined] == r_combine(3, chosen) == expected
    # a threshold above the ceremony's still interpolates the same polynomial; below, it does not
    assert combine(4, points) == combine(5, points) == [b * secret for b in bases]
    assert all(got != b * secret for got, b in zip(combine(2, points), bases))
    assert [aff(p) for p in combine(2, points)] == r_combine(2, points)


def test_q4_combine_needs_real_distinct_indices_and_enough_of_them(ks):
    points = {j: [BASES[0] * ks.share[j]] for j in (1, 2, 3)}
    expected = [BASES[0] * ks.secret]
    assert combine(2, points) == expected
    for bad in (0, -1, 256, True, False, 1.0, "1", None, (1,)):
        with pytest.raises(CryptoError):
            combine(2, {1: points[1], bad: points[2]})
    for size in (0, 1):
        with pytest.raises(CryptoError):
            combine(2, {j: points[j] for j in list(points)[:size]})
    # a mapping cannot repeat an index; a share used under two names is not two shares
    assert combine(2, {1: points[1], 2: points[1]}) != expected
    with pytest.raises(CryptoError):
        combine(2, {1: points[1], 2: [INFINITY]})


def test_q4_combine_trusts_its_input_so_only_verified_batches_may_reach_it(ks):
    """More than threshold contributions with one that passed no verification: silently
    wrong when it is among the lowest indices, silently ignored otherwise.  And combine
    does not know n: an index above n is used like any other."""
    points = {j: [b * ks.share[j] for b in BASES[:2]] for j in (1, 2, 3)}
    expected = [b * ks.secret for b in BASES[:2]]
    junk = [G, G + G]
    assert combine(2, {**points, 3: junk}) == expected
    assert combine(2, {**points, 1: junk}) != expected
    assert combine(2, {**points, 2: junk}) != expected
    assert combine(2, {2: points[2], 3: points[3], 200: junk}) == expected
    assert combine(2, {3: points[3], 200: junk}) != expected  # trustee 200 of 3
    # the check that makes combine safe refuses every one of those junk contributions
    for trustee in (1, 2, 3):
        fake = DecryptionBatch(trustee, 0, tuple(junk), SigmaProof(1, 1))
        assert not verify_batch(EID, ks.vk[trustee], BASES[:2], fake)
        assert not verify_batch(EID, ks.vk[trustee], BASES[:2], forge(EID, trustee, ks.share[trustee], 0, BASES[:2], junk))


def test_q4_end_to_end_only_the_threshold_opens_a_ballot_box(ks):
    context = b"review/ballot"
    box = kem.seal(ks.key, b"1>3>2", context)
    assert kem.verify_box(ks.key, box, context)
    batches = {j: make_batch(EID, j, ks.share[j], 0, [box.ephemeral]) for j in (1, 2, 3)}
    assert all(verify_batch(EID, ks.vk[j], [box.ephemeral], batches[j]) for j in batches)
    for subset in ((1, 2), (1, 3), (2, 3), (1, 2, 3)):
        shared = combine(2, {j: batches[j].points for j in subset})[0]
        assert kem.open_with_shared_point(ks.key, shared, box, context) == b"1>3>2"
    for j in (1, 2, 3):  # one trustee alone, whatever threshold it pretends
        alone = combine(1, {j: batches[j].points})[0]
        with pytest.raises(CryptoError):
            kem.open_with_shared_point(ks.key, alone, box, context)


# ---------------------------------------------------------------------------
# 5. Session persistence
# ---------------------------------------------------------------------------


def _restore(w: World, index: int, blob: bytes) -> TrusteeSession:
    return TrusteeSession.restore(w.eid, w.t, w.keys, index, w.transport_secrets[index - 1], blob)


def test_q5_the_blob_is_exactly_its_documented_fields(w23):
    w = w23
    session = w.session(2)
    open_blob = session.export_secret()
    assert session.receive(w.commitments, w.shares) == []
    done_blob = session.export_secret()
    binding = r_tagged(
        "medivote/dkg/session", w.eid, bytes([w.t, w.n, 2]), *(r_enc(aff(key)) for key in w.keys)
    )
    proof = session.commitment.proof
    body = (
        b"MVDKG\x00\x00\x01"
        + binding
        + bytes([w.t])
        + b"".join(a.to_bytes(32, "big") for a in w.polynomials[1])
        + proof.c.to_bytes(32, "big")
        + proof.s.to_bytes(32, "big")
    )
    assert open_blob == body + b"\x00"
    assert done_blob == body + b"\x01" + session.final_share().to_bytes(32, "big")
    # no transport secret, no received share, no shared point in either state
    secret = w.transport_secrets[1].to_bytes(32, "big")
    for blob in (open_blob, done_blob):
        assert secret not in blob
        assert all(w.share(d, 2).to_bytes(32, "big") not in blob for d in (1, 3))


def test_q5_truncated_extended_and_shifted_blobs_are_refused(w23):
    w = w23
    session = w.session(2)
    session.receive(w.commitments, w.shares)
    for blob in (w.session(2).export_secret(), session.export_secret()):
        other_length = {170: 202, 202: 170}[len(blob)]
        for length in range(len(blob)):
            if length == other_length:
                continue  # a "final" blob cut to the length of an "open" one: next test
            with pytest.raises(EncodingError):
                _restore(w, 2, blob[:length])
        for extra in (b"\x00", b"\x01", bytes(32), blob):
            if len(blob) + len(extra) == other_length:
                continue
            with pytest.raises(EncodingError):
                _restore(w, 2, blob + extra)
        with pytest.raises((EncodingError, ValidationError)):
            _restore(w, 2, blob[1:] + blob[:1])
        for junk in (None, 5, "blob", [1, 2], memoryview(blob)):
            with pytest.raises(EncodingError):
                _restore(w, 2, junk)  # type: ignore[arg-type]
    final = session.export_secret()
    with pytest.raises(EncodingError):  # state says "final", the share is cut off
        _restore(w, 2, final[:170])
    with pytest.raises(EncodingError):  # state says "open", a share follows
        _restore(w, 2, w.session(2).export_secret() + bytes(31) + b"\x01")


def test_q5_a_blob_of_another_seat_election_or_key_set_is_refused(w23):
    w = w23
    blob = w.sessions[1].export_secret()
    assert _restore(w, 2, blob).commitment == w.commitments[1]
    with pytest.raises(ValidationError):  # another seat (with that seat's transport secret)
        _restore(w, 3, blob)
    other = World(2, 3, eid=EID_B, transport_secrets=w.transport_secrets)
    with pytest.raises(ValidationError):  # another election, same trustees
        _restore(other, 2, blob)
    with pytest.raises(ValidationError):  # same election id, one other trustee's key replaced
        TrusteeSession.restore(w.eid, w.t, [G * 5, w.keys[1], w.keys[2]], 2, w.transport_secrets[1], blob)
    with pytest.raises(ValidationError):  # same keys in another order would be another seat
        TrusteeSession.restore(w.eid, w.t, [w.keys[1], w.keys[0], w.keys[2]], 1, w.transport_secrets[1], blob)
    with pytest.raises((EncodingError, ValidationError)):  # another threshold
        TrusteeSession.restore(w.eid, 3, w.keys, 2, w.transport_secrets[1], blob)
    with pytest.raises((EncodingError, ValidationError)):
        TrusteeSession.restore(w.eid, 1, w.keys, 2, w.transport_secrets[1], blob)
    with pytest.raises(CryptoError):  # somebody else's transport secret
        TrusteeSession.restore(w.eid, w.t, w.keys, 2, w.transport_secrets[0], blob)


def test_q5_a_restored_session_deals_the_same_shares_under_the_same_commitment(w23):
    w = w23
    restored = _restore(w, 1, w.sessions[0].export_secret())
    assert restored.commitment == w.commitments[0]
    redealt = restored.shares()
    assert redealt != w.shares[0]  # fresh encryption ...
    assert verify_shares_msg(w.eid, w.keys, redealt)
    for recipient in (2, 3):  # ... of exactly the committed shares
        box = redealt.boxes[dkg._slot(1, recipient)]
        opened = kem.open_box(w.transport_secrets[recipient - 1], box, share_context(w.eid, 1, recipient))
        assert int.from_bytes(opened, "big") == w.share(1, recipient)
        assert threshold.verify_share(w.commitments[0], recipient, int.from_bytes(opened, "big"))
    for index in (2, 3):
        assert w.session(index).receive(w.commitments, [redealt] + w.shares[1:]) == []


def test_q5_no_coefficient_of_a_blob_can_change_while_the_commitment_stays(w23):
    """Re-dealing other shares under the published commitment would need a blob whose
    polynomial differs from the one its proof was made for."""
    w = w23
    blob = w.sessions[0].export_secret()
    head = 8 + 32 + 1
    for k in range(w.t):
        at = head + 32 * k
        value = (int.from_bytes(blob[at : at + 32], "big") + 1) % N or 1
        tampered = blob[:at] + value.to_bytes(32, "big") + blob[at + 32 :]
        with pytest.raises(ValidationError):
            _restore(w, 1, tampered)
    for bad in (0, N, 2**256 - 1):
        with pytest.raises(EncodingError):
            _restore(w, 1, blob[:head] + bad.to_bytes(32, "big") + blob[head + 32 :])


def test_q5_rollback_to_another_session_of_the_same_seat_is_caught_only_against_the_chain(w23):
    """restore() cannot know which polynomial went on the chain.  A blob of an earlier
    session of the same seat restores cleanly; shares() of that session would be judged
    as cheating.  The trustee must compare its commitment with the chain's before it
    publishes shares; receive() does, shares() cannot."""
    w = w23
    stale = w.session(1, [random_scalar(), random_scalar()])
    restored = _restore(w, 1, stale.export_secret())
    assert restored.commitment.coefficients != w.commitments[0].coefficients  # the check to make
    with pytest.raises(ValidationError):
        restored.receive(w.commitments, w.shares)
    wrong = [restored.shares()] + w.shares[1:]
    assert verify_shares_msg(w.eid, w.keys, wrong[0])
    complaints = w.session(2).receive(w.commitments, wrong)
    assert w.judge_both(complaints[0], wrong) == "dealer"


def test_q5_the_final_share_of_a_blob_is_checked_by_nothing_but_the_verification_key(w23):
    w = w23
    session = w.session(3)
    assert session.receive(w.commitments, w.shares) == []
    _, vks = ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)
    blob = session.export_secret()
    forged = blob[:-32] + ((session.final_share() + 1) % N).to_bytes(32, "big")
    restored = _restore(w, 3, forged)
    assert restored.final_share() != session.final_share()
    assert G * restored.final_share() != vks[2]  # the check to make after a restore
    assert G * _restore(w, 3, blob).final_share() == vks[2]
    # its batches are refused, so a corrupted share cannot poison a tally
    batch = make_batch(w.eid, 3, restored.final_share(), 0, BASES[:1])
    assert not verify_batch(w.eid, vks[2], BASES[:1], batch)
    for bad in (0, N):
        with pytest.raises(EncodingError):
            _restore(w, 3, blob[:-32] + bad.to_bytes(32, "big"))


# ---------------------------------------------------------------------------
# 6. Decoders
# ---------------------------------------------------------------------------


def _paths(node: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    out = [prefix]
    if isinstance(node, dict):
        for key in node:
            out.extend(_paths(node[key], prefix + (key,)))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            out.extend(_paths(item, prefix + (i,)))
    return out


_SCALARS: list[Any] = [None, True, False, 0, 1, -1, 255, 256, 2**53 - 1, 2**53, 2**300, 1.0, "", "0", "00", [], {}, [[]], {"c": 0}]


def _mutate(rng: random.Random, obj: Any) -> Any:
    """One random change somewhere in a JSON-like value."""
    obj = copy.deepcopy(obj)
    path = rng.choice(_paths(obj))
    if not path:
        if not isinstance(obj, dict) or not obj:
            return rng.choice(_SCALARS)
        choice = rng.randrange(4)
        if choice == 0:
            obj[rng.choice(["x", "", "Dealer", "points ", "proof\x00"])] = rng.choice(_SCALARS)
        elif choice == 1:
            del obj[rng.choice(sorted(obj))]
        elif choice == 2:
            return rng.choice(_SCALARS + [list(obj.items()), sorted(obj)])
        else:
            key = rng.choice(sorted(obj))
            obj[key + rng.choice([" ", "\x00", "s"])] = obj.pop(key)
        return obj
    parent = obj
    for step in path[:-1]:
        parent = parent[step]
    last, value = path[-1], parent[path[-1]]
    choice = rng.randrange(6)
    if choice == 0 or isinstance(value, bool):
        parent[last] = rng.choice(_SCALARS)
    elif isinstance(value, int):
        parent[last] = rng.choice([value + 1, value - 1, -value, value + 256, float(value), str(value), value * 2**60, bool(value)])
    elif isinstance(value, str):
        at = rng.randrange(len(value)) if value else 0
        parent[last] = rng.choice(
            [
                value[:at] + rng.choice("0123456789abcdefABCDEFg xz\n") + value[at + 1 :],
                value.upper(),
                value[:-2],
                value + "00",
                " " + value[1:],
                value[:2] + " " + value[3:],
                "0x" + value[2:],
                value[::-1],
                value.encode(),
                "f" * len(value),
                "0" * len(value),
                value[:at] + "١" + value[at + 1 :],
            ]
        )
    elif isinstance(value, list):
        parent[last] = rng.choice(
            [value[:-1], value + value[:1], value[::-1], [], tuple(value), value * 2, {str(i): v for i, v in enumerate(value)}, value + [None]]
        )
    elif not isinstance(value, dict) or not value:
        parent[last] = rng.choice(_SCALARS)
    else:
        victim = rng.choice(sorted(value))
        mutated = dict(value)
        if rng.random() < 0.5:
            del mutated[victim]
        else:
            mutated[rng.choice(["x", victim.upper(), victim + " "])] = mutated[victim]
        parent[last] = mutated
    return obj


def _decoders(w: World, ks: Shares) -> list[tuple[str, Any, dict[str, Any]]]:
    bad = w.with_box(1, 2, w.seal(1, 2, bytes(32)))
    return [
        ("shares", DkgShares.from_obj, w.shares[0].to_obj()),
        ("complaint", DkgComplaint.from_obj, raw_complaint(w, 2, 1, bad[0].boxes[0]).to_obj()),
        ("batch", DecryptionBatch.from_obj, make_batch(EID, 2, ks.share[2], 2**40, BASES[:3]).to_obj()),
    ]


def test_q6_seeded_mutation_fuzz_only_documented_errors_and_one_encoding_per_object(w23, ks):
    rng = random.Random(6)
    for name, decode, wire in _decoders(w23, ks):
        assert decode(wire).to_obj() == wire
        assert canonical_loads(canonical_bytes(wire)) == wire
        rejected = accepted = 0
        for _ in range(700):
            mutant = _mutate(rng, wire)
            if rng.random() < 0.3:
                mutant = _mutate(rng, mutant)
            try:
                decoded = decode(mutant)
            except ValidationError:
                rejected += 1
                continue
            # Accepted: then it is the one encoding of what was decoded, and it survives
            # the canonical codec byte for byte.
            accepted += 1
            assert decoded.to_obj() == mutant, name
            assert type(decoded).from_obj(canonical_loads(canonical_bytes(mutant))) == decoded
        assert rejected > 400 and accepted > 0, (name, rejected, accepted)


def test_q6_byte_level_fuzz_through_the_canonical_codec(w23, ks):
    rng = random.Random(66)
    for name, decode, wire in _decoders(w23, ks):
        data = canonical_bytes(wire)
        survivors = 0
        for _ in range(500):
            mutated = bytearray(data)
            for _ in range(rng.choice([1, 1, 1, 2, 3])):
                choice = rng.randrange(4)
                at = rng.randrange(len(mutated))
                if choice == 0:
                    mutated[at] ^= 1 << rng.randrange(8)
                elif choice == 1:
                    del mutated[at]
                elif choice == 2:
                    mutated.insert(at, rng.choice(b' 0aA"{}[],:\\\n\x00\xff'))
                else:
                    mutated[at] = rng.choice(b'0123456789abcdef"')
            try:
                obj = canonical_loads(bytes(mutated))
            except EncodingError:
                continue
            try:
                decoded = decode(obj)
            except ValidationError:
                continue
            survivors += 1
            assert canonical_bytes(decoded.to_obj()) == bytes(mutated), name
        assert survivors > 0, name  # hex digits changed in place: a different, well-formed message


def test_q6_two_encodings_never_decode_to_the_same_message(w23, ks):
    """The classic malleability candidates, one by one."""
    for name, decode, wire in _decoders(w23, ks):
        original = decode(wire)

        def same(mutant: Any) -> bool:
            try:
                return bool(decode(mutant) == original)
            except ValidationError:
                return False

        hexes = [path for path in _paths(wire) if isinstance(_get(wire, path), str)]
        assert hexes
        for path in hexes:
            value = _get(wire, path)
            for variant in (value.upper(), value + " ", " " + value, "0x" + value, value[:-1] + " ", value + "\n", value.encode()):
                if variant != value:
                    assert not same(_set(wire, path, variant)), (name, path)
            # the other square root of a point, and a scalar plus the group order
            if len(value) == 66:
                flipped = ("03" if value[:2] == "02" else "02") + value[2:]
                assert not same(_set(wire, path, flipped))
            if len(value) == 64:
                lifted = int(value, 16) + N
                if lifted < 2**256:
                    assert not same(_set(wire, path, f"{lifted:064x}"))
        for path in _paths(wire):
            value = _get(wire, path)
            if isinstance(value, int):
                for variant in (float(value), str(value), value == 1 if value in (0, 1) else None, [value]):
                    assert not same(_set(wire, path, variant)), (name, path)
            if isinstance(value, list):
                assert not same(_set(wire, path, tuple(value))), (name, path)
        assert not same({**wire, "extra": 0})
        assert not same([wire])


def _get(obj: Any, path: tuple[Any, ...]) -> Any:
    for step in path:
        obj = obj[step]
    return obj


def _set(obj: Any, path: tuple[Any, ...], value: Any) -> Any:
    obj = copy.deepcopy(obj)
    parent = obj
    for step in path[:-1]:
        parent = parent[step]
    parent[path[-1]] = value
    return obj


# ---------------------------------------------------------------------------
# 7. What sections 1 to 6 left open
# ---------------------------------------------------------------------------


def r_commitment_ok(eid: bytes, t: int, n: int, obj: dict[str, Any]) -> bool:
    """verify_commitment_msg from the wire form of a commitment, by the documented hashes."""
    index, points = obj["index"], [r_dec(text) for text in obj["coefficients"]]
    if not 1 <= index <= n or len(points) != t:
        return False
    context = r_tagged(
        "medivote/threshold/dkg-pok",
        r_tagged("medivote/dkg/ceremony", eid),
        bytes([t, n, index]),
        *(r_enc(point) for point in points),
    )
    c, s = int(obj["proof"]["c"], 16), int(obj["proof"]["s"], 16)
    r = r_add(r_mul(s, _G), r_neg(r_mul(c, points[0])))
    return r is not None and c == r_challenge("schnorr", r_enc(_G), r_enc(points[0]), r_enc(r), context)


def commitment_ok(eid: bytes, t: int, n: int, commitment: DkgCommitment) -> bool:
    verdict = verify_commitment_msg(eid, t, n, commitment)
    assert verdict == r_commitment_ok(eid, t, n, commitment.to_obj())
    return verdict


def test_q7_the_proof_of_knowledge_binds_index_election_parameters_and_the_whole_vector(w23):
    w = w23
    last = w.commitments[2]
    c0, c1 = last.coefficients
    assert all(commitment_ok(w.eid, w.t, w.n, c) for c in w.commitments)
    forgeries = {
        "another index": replace(last, index=1),
        "another index again": replace(last, index=2),
        "constant term moved": replace(last, coefficients=(c0 + G, c1)),
        "higher coefficient moved": replace(last, coefficients=(c0, c1 + G)),
        "higher coefficient negated": replace(last, coefficients=(c0, -c1)),
        "coefficients swapped": replace(last, coefficients=(c1, c0)),
        "challenge off by one": replace(last, proof=SigmaProof((last.proof.c + 1) % N, last.proof.s)),
        "response off by one": replace(last, proof=SigmaProof(last.proof.c, (last.proof.s + 1) % N)),
        "zero proof": replace(last, proof=SigmaProof(0, 0)),
        # dealer 1's commitment and proof, copied whole under the last dealer's index
        "copied from dealer 1": replace(w.commitments[0], index=3),
        # ... and its mirror image, the cheapest attempt to cancel dealer 1's contribution
        "dealer 1 negated": DkgCommitment(
            3,
            tuple(-point for point in w.commitments[0].coefficients),
            SigmaProof(w.commitments[0].proof.c, (N - w.commitments[0].proof.s) % N),
        ),
    }
    for name, forged in forgeries.items():
        assert not commitment_ok(w.eid, w.t, w.n, forged), name
        transcript = w.commitments[:2] + [forged] if forged.index == 3 else [forged]
        with pytest.raises(ValidationError):
            ceremony_result(w.t, w.n, transcript, election_id=w.eid)
    # the same honest message under any other election or other parameters
    assert not commitment_ok(EID_B, w.t, w.n, last)
    assert not commitment_ok(w.eid, w.t, 4, last)  # n is in the proof's context
    assert not commitment_ok(w.eid, 1, w.n, replace(last, coefficients=(c0,)))  # so is the threshold
    for t, n in ((3, 3), (1, 3), (2, 2)):
        assert not verify_commitment_msg(w.eid, t, n, last)
    assert not verify_commitment_msg(w.eid, w.t, w.n, replace(last, coefficients=(c0, c1, c1)))
    assert not verify_commitment_msg(w.eid, w.t, w.n, replace(last, coefficients=(c0, INFINITY)))


def test_q7_a_late_dealer_can_neither_cancel_nor_take_over_the_key(w23):
    """The last dealer has seen every other commitment.  Whatever it derives from them,
    it needs a proof of knowledge that only its own secret can make."""
    w = w23
    params = dkg.dkg_params(w.eid, w.t, w.n)
    others = w.commitments[0].coefficients[0] + w.commitments[1].coefficients[0]
    own = w.polynomials[2]
    x = random_scalar()

    def attempt(constant: Point, witness: int) -> DkgCommitment:
        points = (constant, w.commitments[2].coefficients[1])
        return DkgCommitment(3, points, schnorr_prove(witness, threshold._pok_context(params, 3, points)))

    attempts = {
        "cancel everything": attempt(-others, own[0]),
        "cancel everything, prove x": attempt(-others, x),
        "joint key becomes x*G": attempt(G * x - others, x),
        "cancel one dealer": attempt(-w.commitments[0].coefficients[0], own[0]),
        "cancel the others and add its own": attempt(G * own[0] - others, own[0]),
    }
    for name, rogue in attempts.items():
        assert not commitment_ok(w.eid, w.t, w.n, rogue), name
        transcript = w.commitments[:2] + [rogue]
        with pytest.raises(ValidationError):
            ceremony_result(w.t, w.n, transcript, election_id=w.eid)
        for index in (1, 2):
            session = w.session(index)
            with pytest.raises(ValidationError):
                session.receive(transcript, w.shares)
            with pytest.raises(ValidationError):
                session.final_share()
    # two late dealers together are no better off: at least one of them lacks a witness
    second = DkgCommitment(2, (G * x - w.commitments[0].coefficients[0] - G * own[0], w.commitments[1].coefficients[1]), SigmaProof(1, 1))
    points = second.coefficients
    second = replace(second, proof=schnorr_prove(x, threshold._pok_context(params, 2, points)))
    assert not commitment_ok(w.eid, w.t, w.n, second)
    # the honest transcript is untouched by all of this
    assert ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)[0] == others + G * own[0]


def test_q7_one_result_per_transcript_whatever_the_order_and_only_in_its_own_election(w23):
    w = w23
    reference = ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)
    finals = set()
    for order in itertools.permutations(range(3)):
        commitments = [w.commitments[k] for k in order]
        shares = [w.shares[k] for k in reversed(order)]
        assert ceremony_result(w.t, w.n, commitments, election_id=w.eid) == reference
        assert ceremony_result(w.t, w.n, tuple(commitments), election_id=w.eid) == reference
        session = w.session(1)
        assert session.receive(commitments, shares) == []
        finals.add(session.final_share())
    assert len(finals) == 1 and G * finals.pop() == reference[1][0]
    # through the wire and back
    decoded = [DkgCommitment.from_obj(canonical_loads(canonical_bytes(c.to_obj()))) for c in w.commitments]
    assert ceremony_result(w.t, w.n, decoded, election_id=w.eid) == reference
    # The result is a function of the coefficients: the same polynomials with fresh
    # (randomised) proofs give the same key ...
    again = [w.session(index).commitment for index in w.indices]
    assert [c.proof for c in again] != [c.proof for c in w.commitments]
    assert ceremony_result(w.t, w.n, again, election_id=w.eid) == reference
    # ... but only in this election.  The same trustees with the same polynomials in
    # election B publish the same points, and no message of one election passes in the other.
    in_b = [
        TrusteeSession(EID_B, w.t, w.keys, index, w.transport_secrets[index - 1], w.polynomials[index - 1])
        for index in w.indices
    ]
    assert [s.commitment.coefficients for s in in_b] == [c.coefficients for c in w.commitments]
    assert ceremony_result(w.t, w.n, [s.commitment for s in in_b], election_id=EID_B) == reference
    with pytest.raises(ValidationError):
        ceremony_result(w.t, w.n, w.commitments, election_id=EID_B)
    for k in range(3):
        mixed = list(w.commitments)
        mixed[k] = in_b[k].commitment
        with pytest.raises(ValidationError):
            ceremony_result(w.t, w.n, mixed, election_id=w.eid)
        with pytest.raises(ValidationError):
            w.session(1 if k else 2).receive(mixed, w.shares)
        assert not verify_shares_msg(w.eid, w.keys, in_b[k].shares())


def test_q7_every_threshold_subset_opens_a_box_and_no_smaller_subset_does(w35):
    w = w35
    assert all(session.receive(w.commitments, w.shares) == [] for session in w.sessions)
    key, vks = ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)
    context = b"review/ballot/3of5"
    box = kem.seal(key, b"2>1>3", context)
    bases = [box.ephemeral]
    batches = {j: make_batch(w.eid, j, w.sessions[j - 1].final_share(), 0, bases) for j in w.indices}
    for subset in itertools.combinations(w.indices, 3):
        shared = combine_batches(w.eid, 3, vks, bases, [batches[j] for j in subset])[0]
        assert kem.open_with_shared_point(key, shared, box, context) == b"2>1>3"
    assert combine_batches(w.eid, 3, vks, bases, list(batches.values())) == [box.ephemeral * (sum(p[0] for p in w.polynomials) % N)]
    for size in (1, 2):
        for subset in itertools.combinations(w.indices, size):
            with pytest.raises(CryptoError):
                combine_batches(w.eid, 3, vks, bases, [batches[j] for j in subset])
            with pytest.raises(CryptoError):
                combine(3, {j: batches[j].points for j in subset})
            # pretending the threshold is lower gives a point that opens nothing
            guess = combine(size, {j: batches[j].points for j in subset})[0]
            with pytest.raises(CryptoError):
                kem.open_with_shared_point(key, guess, box, context)
            # and so do the shares themselves, interpolated as if they were enough
            wrong = shamir.combine([(j, w.sessions[j - 1].final_share()) for j in subset])
            with pytest.raises(CryptoError):
                kem.open_with_shared_point(key, box.ephemeral * wrong, box, context)


@pytest.fixture(scope="module")
def chunks(ks: Shares) -> dict[int, list[DecryptionBatch]]:
    """Three trustees cover the five BASES with different chunkings."""
    cuts = {1: [(0, 2), (2, 5)], 2: [(0, 5)], 3: [(0, 1), (1, 4), (4, 5)]}
    return {
        j: [make_batch(EID, j, ks.share[j], a, BASES[a:b]) for a, b in cuts[j]] for j in (1, 2, 3)
    }


def _vks(ks: Shares) -> list[Point]:
    return [ks.vk[1], ks.vk[2], ks.vk[3]]


def test_q7_combine_batches_gives_one_answer_for_any_order_chunking_and_subset(ks, chunks):
    expected = [base * ks.secret for base in BASES]
    rng = random.Random(7)
    everything = [batch for j in (1, 2, 3) for batch in chunks[j]]
    for subset in ((1, 2), (1, 3), (2, 3), (1, 2, 3)):
        batches = [batch for j in subset for batch in chunks[j]]
        for _ in range(2):
            rng.shuffle(batches)
            assert combine_batches(EID, 2, _vks(ks), BASES, batches) == expected
    assert combine_batches(EID, 2, tuple(_vks(ks)), tuple(BASES), iter(everything)) == expected
    assert combine_batches(EID, 3, _vks(ks), BASES, everything) == expected
    # it agrees with combine() on the points it has verified
    assert combine(2, {j: [b * ks.share[j] for b in BASES] for j in (1, 3)}) == expected
    # a position covered twice, and a whole batch delivered twice, change nothing
    overlap = make_batch(EID, 1, ks.share[1], 1, BASES[1:4])
    assert combine_batches(EID, 2, _vks(ks), BASES, everything + [overlap, chunks[2][0]]) == expected
    # a trustee that covers only part of the list is not used, and is not counted
    partial = [chunks[1][0]] + chunks[2]
    with pytest.raises(CryptoError):
        combine_batches(EID, 2, _vks(ks), BASES, partial)
    assert combine_batches(EID, 2, _vks(ks), BASES, partial + chunks[3]) == expected
    for subset in ((1,), (2,), (3,), ()):
        with pytest.raises(CryptoError):
            combine_batches(EID, 2, _vks(ks), BASES, [batch for j in subset for batch in chunks[j]])


def test_q7_combine_batches_refuses_batches_for_other_ciphertexts_offsets_trustees_or_elections(ks, chunks):
    good = chunks[2] + chunks[3]
    share = ks.share[1]
    other_bases = MORE[:2]
    hostile = {
        # true partial decryptions, honestly proven, of ciphertexts that are not in this tally
        "other ciphertexts": make_batch(EID, 1, share, 0, other_bases),
        "one other ciphertext": make_batch(EID, 1, share, 0, [BASES[0], MORE[0]]),
        # true partials of this tally's ciphertexts, at the wrong place
        "made for positions 1.., labelled 0..": replace(make_batch(EID, 1, share, 1, BASES[1:3]), first_position=0),
        "made for positions 0.., labelled 1..": replace(chunks[1][0], first_position=1),
        "the right bases in the wrong order": make_batch(EID, 1, share, 0, [BASES[1], BASES[0]]),
        "runs past the end": make_batch(EID, 1, share, 4, [BASES[4], MORE[0]]),
        "starts past the end": make_batch(EID, 1, share, 5, [MORE[0]]),
        "another election": make_batch(EID_B, 1, share, 0, BASES[:2]),
        "another trustee's name": replace(chunks[1][0], trustee=2),
        "another trustee's share": make_batch(EID, 1, ks.share[2], 0, BASES[:2]),
        "a trustee that does not exist": make_batch(EID, 4, share, 0, BASES[:2]),
        "a wrong point with the cheater's best proof": forge(EID, 1, share, 0, BASES[:2], [BASES[0] * share + G, BASES[1] * share]),
        "padded under the old proof": replace(chunks[1][0], points=chunks[1][0].points + (BASES[2] * share,)),
        "cut under the old proof": replace(chunks[1][1], points=chunks[1][1].points[:-1]),
        "another batch's proof": replace(chunks[1][0], proof=chunks[1][1].proof),
        "empty": replace(chunks[1][0], points=()),
        "an identity point": replace(chunks[1][0], points=(INFINITY, chunks[1][0].points[1])),
        "trustee zero": replace(chunks[1][0], trustee=0),
        "points in a list": replace(chunks[1][0], points=list(chunks[1][0].points)),  # type: ignore[arg-type]
        "not a batch": chunks[1][0].to_obj(),
    }
    for name, batch in hostile.items():
        # enough honest trustees are present: one unusable batch still refuses the tally
        with pytest.raises(CryptoError):
            combine_batches(EID, 2, _vks(ks), BASES, good + [batch])
        with pytest.raises(CryptoError):
            combine_batches(EID, 2, _vks(ks), BASES, [batch] + good)
    with pytest.raises(InvalidProof):
        combine_batches(EID, 2, _vks(ks), BASES, good + [hostile["other ciphertexts"]])
    for name in ("runs past the end", "starts past the end"):
        with pytest.raises(CryptoError) as caught:
            combine_batches(EID, 2, _vks(ks), BASES, good + [hostile[name]])
        assert not isinstance(caught.value, InvalidProof), name  # refused for its positions alone
    # combine() itself cannot see any of this: the same true partials of other ciphertexts
    # go straight into the "tally" of BASES[:2]
    stray = make_batch(EID, 1, share, 0, other_bases)
    assert verify_batch(EID, ks.vk[1], other_bases, stray) and not verify_batch(EID, ks.vk[1], BASES[:2], stray)
    silently_wrong = combine(2, {1: stray.points, 2: [b * ks.share[2] for b in BASES[:2]]})
    assert silently_wrong != [b * ks.secret for b in BASES[:2]]
    # the public inputs
    everything = chunks[1] + good
    assert combine_batches(EID, 2, _vks(ks), BASES, everything) == [b * ks.secret for b in BASES]
    swapped_keys = [ks.vk[2], ks.vk[1], ks.vk[3]]
    arguments: list[tuple[Any, ...]] = [
        (EID_B, 2, _vks(ks), BASES, everything),
        (EID, 2, swapped_keys, BASES, everything),
        (EID, 2, _vks(ks), BASES[::-1], everything),
        (EID, 2, _vks(ks), BASES[:4], everything),
        (EID, 2, _vks(ks), BASES + MORE[:1], everything),
        (EID, 2, _vks(ks), BASES[:4] + [INFINITY], everything),
        (EID, 2, [ks.vk[1], INFINITY, ks.vk[3]], BASES, everything),
        (EID, 2, _vks(ks)[:1], BASES, everything),
        (EID, 4, _vks(ks), BASES, everything),
        (EID, 0, _vks(ks), BASES, everything),
        (EID, True, _vks(ks), BASES, everything),
        (EID, 2, _vks(ks), [], everything),
        (EID, 2, _vks(ks), BASES, {1: everything}),
        (EID, 2, _vks(ks), BASES, b"batches"),
        (EID, 2, _vks(ks), BASES, 5),
        (b"", 2, _vks(ks), BASES, everything),
        ("election", 2, _vks(ks), BASES, everything),
        (EID, 2, iter(_vks(ks)), BASES, everything),
        (EID, 2, _vks(ks), iter(BASES), everything),
    ]
    for junk in JUNK:
        arguments += [(junk, 2, _vks(ks), BASES, everything), (EID, junk, _vks(ks), BASES, everything)]
        arguments += [(EID, 2, junk, BASES, everything), (EID, 2, _vks(ks), junk, everything)]
        arguments.append((EID, 2, _vks(ks), BASES, junk))
        arguments.append((EID, 2, _vks(ks), BASES, everything + [junk]))
    for case in arguments:  # (a threshold of one is refused too: next test)
        with pytest.raises(CryptoError):
            combine_batches(*case)


def test_q7_combine_batches_cannot_be_talked_into_a_lower_threshold(ks, chunks, w35):
    """combine() with a threshold below the ceremony's returns unrelated points and no error
    (section 4).  combine_batches sees the verification keys, which lie on a polynomial of
    degree threshold - 1 and on none of lower degree."""
    everything = chunks[1] + chunks[2] + chunks[3]
    expected = [b * ks.secret for b in BASES]
    for subset in ((1,), (2,), (3,), (1, 2), (1, 2, 3)):
        with pytest.raises(CryptoError):  # 1 of 3 claimed for a 2-of-3 key
            combine_batches(EID, 1, _vks(ks), BASES, [batch for j in subset for batch in chunks[j]])
    assert combine(1, {1: [b * ks.share[1] for b in BASES]}) != expected  # what it prevents
    assert combine_batches(EID, 2, _vks(ks), BASES, everything) == expected
    assert combine_batches(EID, 3, _vks(ks), BASES, everything) == expected  # too high: harmless
    # 3 of 5: every lower threshold is refused, every higher one gives the same points
    w = w35
    assert all(session.receive(w.commitments, w.shares) == [] for session in w.sessions)
    _, vks = ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)
    batches = [make_batch(w.eid, j, w.sessions[j - 1].final_share(), 0, BASES[:1]) for j in w.indices]
    secret = sum(p[0] for p in w.polynomials) % N
    for low in (1, 2):
        with pytest.raises(CryptoError):
            combine_batches(w.eid, low, vks, BASES[:1], batches)
    for enough in (3, 4, 5):
        assert combine_batches(w.eid, enough, vks, BASES[:1], batches) == [BASES[0] * secret]
    # keys that are not the ceremony's (two swapped) are caught by the same check or by the proofs
    with pytest.raises(CryptoError):
        combine_batches(w.eid, 3, [vks[1], vks[0], *vks[2:]], BASES[:1], batches[2:])


def test_q7_one_unverified_contribution_among_more_than_enough_refuses_the_tally(ks, chunks):
    """combine() uses or ignores it silently (section 4); combine_batches names the problem."""
    junk = forge(EID, 1, ks.share[1], 0, BASES, [G * (k + 2) for k in range(5)])
    with pytest.raises(InvalidProof):
        combine_batches(EID, 2, _vks(ks), BASES, chunks[2] + chunks[3] + [junk])
    stolen = DecryptionBatch(1, 0, chunks[2][0].points, chunks[2][0].proof)  # trustee 2's points as trustee 1's
    with pytest.raises(InvalidProof):
        combine_batches(EID, 2, _vks(ks), BASES, [stolen] + chunks[2])


def test_q7_chunk_boundaries_cannot_be_moved_merged_or_relabelled(ks):
    """Two adjacent chunks of one trustee.  No rearrangement of their points and proofs is
    accepted for any run of positions other than the two they were made for."""
    share, vk = ks.share[1], ks.vk[1]
    a = make_batch(EID, 1, share, 0, BASES[:3])
    b = make_batch(EID, 1, share, 3, BASES[3:])
    assert both(ks, 1, BASES[:3], a) and both(ks, 1, BASES[3:], b)
    candidates: list[tuple[list[Point], DecryptionBatch]] = []
    for proof in (a.proof, b.proof):
        # the boundary moved one to the left and one to the right
        candidates.append((BASES[:2], DecryptionBatch(1, 0, a.points[:2], proof)))
        candidates.append((BASES[2:], DecryptionBatch(1, 2, a.points[2:] + b.points, proof)))
        candidates.append((BASES[:4], DecryptionBatch(1, 0, a.points + b.points[:1], proof)))
        candidates.append((BASES[4:], DecryptionBatch(1, 4, b.points[1:], proof)))
        # merged into one batch, and each chunk under the other's proof
        candidates.append((BASES, DecryptionBatch(1, 0, a.points + b.points, proof)))
        candidates.append((BASES, DecryptionBatch(1, 0, b.points + a.points, proof)))
    candidates.append((BASES[:3], replace(a, proof=b.proof)))
    candidates.append((BASES[3:], replace(b, proof=a.proof)))
    for bases, candidate in candidates:
        assert not both(ks, 1, bases, candidate)
        with pytest.raises(CryptoError):
            combine_batches(EID, 1, [vk], BASES, [candidate] if len(bases) == 5 else [a, b, candidate])
    # The same ciphertext at two positions has the same partial decryption, and still each
    # proof stays at its own position: chunks cannot be relabelled even when it would be "true".
    twice = BASES[:2] + BASES[:2]
    first, second = make_batch(EID, 1, share, 0, twice[:2]), make_batch(EID, 1, share, 2, twice[2:])
    assert first.points == second.points and first.proof != second.proof
    assert combine_batches(EID, 1, [vk], twice, [first, second]) == [base * share for base in twice]
    for relabelled in (replace(first, first_position=2), replace(second, first_position=0), replace(first, proof=second.proof)):
        assert not both(ks, 1, twice[:2], relabelled)
        with pytest.raises(InvalidProof):
            combine_batches(EID, 1, [vk], twice, [first, second, relabelled])


def test_q7_the_largest_batch_and_one_more(ks):
    share, vk = ks.share[2], ks.vk[2]
    bases = [hash_to_point("review/trustee/max", k.to_bytes(2, "big")) for k in range(MAX_BATCH + 1)]
    full = make_batch(EID, 2, share, 0, bases[:MAX_BATCH])
    last = make_batch(EID, 2, share, MAX_BATCH, bases[MAX_BATCH:])
    assert len(full.points) == MAX_BATCH == 512
    assert verify_batch(EID, vk, bases[:MAX_BATCH], full)
    assert DecryptionBatch.from_obj(full.to_obj()) == full
    # one more: no way in
    with pytest.raises(CryptoError):
        make_batch(EID, 2, share, 0, bases)
    over = DecryptionBatch(2, 0, full.points + last.points, full.proof)
    assert not verify_batch(EID, vk, bases, over)
    with pytest.raises(ValidationError):
        DecryptionBatch.from_obj(over.to_obj())
    with pytest.raises(CryptoError):
        combine_batches(EID, 1, [vk, vk], bases, [over])
    # the last point of a full batch cannot be dropped, replaced, or handed to the next chunk
    assert not verify_batch(EID, vk, bases[: MAX_BATCH - 1], replace(full, points=full.points[:-1]))
    moved = full.points[:-1] + (full.points[-1] + G,)
    assert not verify_batch(EID, vk, bases[:MAX_BATCH], replace(full, points=moved))
    shifted = DecryptionBatch(2, MAX_BATCH - 1, full.points[-1:] + last.points, last.proof)
    assert not verify_batch(EID, vk, bases[MAX_BATCH - 1 :], shifted)
    # the two chunks together are the whole list, for this trustee alone (a 1-of-2 key set
    # in which both trustees hold the same share: only the chunking is under test here)
    assert combine_batches(EID, 1, [vk, vk], bases, [last, full]) == list(full.points + last.points)


@pytest.mark.slow
def test_q7_the_independent_verifier_agrees_on_a_full_batch(ks):
    bases = [hash_to_point("review/trustee/max", k.to_bytes(2, "big")) for k in range(MAX_BATCH)]
    full = make_batch(EID, 2, ks.share[2], 0, bases)
    assert both(ks, 2, bases, full)
    spoiled = full.points[:300] + (full.points[300] + G,) + full.points[301:]
    assert not both(ks, 2, bases, replace(full, points=spoiled))


class _Repeating(Mapping[int, list[Point]]):
    """A mapping that yields one index twice, which a dict cannot."""

    def __init__(self, items: list[tuple[int, list[Point]]]) -> None:
        self._items = items

    def __getitem__(self, key: int) -> list[Point]:
        return next(value for index, value in self._items if index == key)

    def __iter__(self) -> Iterator[int]:
        return iter([index for index, _ in self._items])

    def __len__(self) -> int:
        return len(self._items)


def test_q7_combine_refuses_repeated_zero_and_wrapped_indices(ks):
    points = {j: [BASES[0] * ks.share[j]] for j in (1, 2, 3)}
    expected = [BASES[0] * ks.secret]
    assert combine(2, _Repeating([(1, points[1]), (3, points[3])])) == expected
    with pytest.raises(CryptoError):  # the same trustee twice does not make a threshold
        combine(2, _Repeating([(1, points[1]), (1, points[1])]))
    with pytest.raises(CryptoError):
        combine(2, _Repeating([(2, points[2]), (2, points[2]), (3, points[3])]))
    # indices that are 0, or equal to a real index modulo the group order
    for wrapped in (0, N, N + 1, N + 2, 2 * N + 1, 1 - N, -N):
        with pytest.raises(CryptoError):
            combine(2, {1: points[1], wrapped: points[2]})
        with pytest.raises(CryptoError):
            combine(1, {wrapped: points[2]})
        assert not verify_batch(EID, ks.vk[1], BASES[:1], DecryptionBatch(wrapped, 0, tuple(points[1]), SigmaProof(1, 1)))
        with pytest.raises(CryptoError):
            make_batch(EID, wrapped, ks.share[1], 0, BASES[:1])
    # the same batch delivered under two names is refused by the proof, not by combine
    twin = replace(make_batch(EID, 1, ks.share[1], 0, BASES[:1]), trustee=2)
    with pytest.raises(InvalidProof):
        combine_batches(EID, 2, _vks(ks), BASES[:1], [make_batch(EID, 1, ks.share[1], 0, BASES[:1]), twin])


def test_q7_the_commitment_decoder_raises_only_crypto_errors_and_has_one_encoding(w23):
    """DkgCommitment lives in crypto/threshold.py but is a ceremony message like the others."""
    rng = random.Random(77)
    wire = w23.commitments[0].to_obj()
    assert DkgCommitment.from_obj(wire).to_obj() == wire
    rejected = accepted = 0
    for _ in range(500):
        mutant = _mutate(rng, wire)
        try:
            decoded = DkgCommitment.from_obj(mutant)
        except CryptoError:
            rejected += 1
            continue
        accepted += 1
        assert decoded.to_obj() == mutant
        assert DkgCommitment.from_obj(canonical_loads(canonical_bytes(mutant))) == decoded
        # decoding is not verification: a changed commitment decodes and is then refused
        if mutant != wire:
            assert not verify_commitment_msg(w23.eid, w23.t, w23.n, decoded)
    assert rejected > 250 and accepted > 0


def test_q7_a_complaint_judged_beside_another_dealers_messages_convicts_nobody(w23):
    """The judge must be given the accused dealer's own commitment and shares message.  If it
    took another dealer's commitment, a false complaint would convict an honest dealer."""
    w = w23
    false = raw_complaint(w, 2, 1, w.box(1, 2))
    assert w.judge(false) == "complainer"
    for other in (2, 3):
        assert judge_complaint(w.eid, w.t, w.keys, w.commitments[other - 1], w.shares[0], false) is None
        assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], w.shares[other - 1], false) is None
        assert judge_complaint(w.eid, w.t, w.keys, w.commitments[other - 1], w.shares[other - 1], false) is None
    # A complaint crafted for the wrong message: trustee 2 truly proves its shared point for
    # the box that sits in *dealer 3's* message at the slot the judge will look at.  Beside
    # dealer 1's commitment that box "does not open", which must not read as dealer 1's fault.
    crafted = raw_complaint(w, 2, 1, w.shares[2].boxes[dkg._slot(1, 2)])
    assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], w.shares[2], crafted) is None
    assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], w.shares[1], crafted) is None
    # FINDING (fixed): the same crafted complaint beside a shares message that carries dealer
    # 1's index but could never have passed the chain (dealer 3's boxes relabelled; dealer 1's
    # own message of another election).  The judge used to answer "dealer" for these, because
    # a box that fails verification "does not open".  It now runs verify_shares_msg itself.
    relabelled_shares = replace(w.shares[2], dealer=1)
    assert not verify_shares_msg(w.eid, w.keys, relabelled_shares)
    for complainer in (2, 3):
        crafted = raw_complaint(w, complainer, 1, relabelled_shares.boxes[dkg._slot(1, complainer)])
        assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], relabelled_shares, crafted) is None
    elsewhere = World(2, 3, eid=EID_B, transport_secrets=w.transport_secrets)
    foreign = elsewhere.shares[0]  # dealer 1's honest message in election B, shown in election A
    crafted = raw_complaint(w, 2, 1, foreign.boxes[dkg._slot(1, 2)])
    assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], foreign, crafted) is None
    # one bad box anywhere in the message is enough: it is not an accepted message
    spoiled = w.with_box(1, 3, w.box(2, 3))[0]
    assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], spoiled, false) is None
    # dealer 3's commitment relabelled as dealer 1's has no valid proof
    relabelled = replace(w.commitments[2], index=1)
    assert judge_complaint(w.eid, w.t, w.keys, relabelled, w.shares[0], false) is None
    # dealer 3's boxes relabelled as dealer 1's: trustee 2's box is another box, the proof is void
    assert judge_complaint(w.eid, w.t, w.keys, w.commitments[0], replace(w.shares[2], dealer=1), false) is None
    # a commitment of dealer 1 from another ceremony (another polynomial, valid proof): only the
    # chain knows which one it accepted, and that is why it must pass the accepted one
    stale = w.session(1, [random_scalar(), random_scalar()]).commitment
    assert verify_commitment_msg(w.eid, w.t, w.n, stale)
    assert judge_complaint(w.eid, w.t, w.keys, stale, w.shares[0], false) == "dealer"


def test_q7_a_box_from_another_slot_or_election_is_never_opened_for_the_public(w23):
    """A box that fails the chain's check must not make an honest trustee complain: the
    complaint would publish the shared point of a box made for somewhere else."""
    w = w23
    other = World(2, 3, eid=EID_B, transport_secrets=w.transport_secrets)
    planted = {
        "dealer 3's box for trustee 2, in dealer 1's message": w.box(3, 2),
        "dealer 1's box for trustee 3": w.box(1, 3),
        "the same slot of another election with the same keys": other.box(1, 2),
        "ciphertext of one box, ephemeral point of another": replace(w.box(1, 2), ephemeral=w.box(3, 2).ephemeral),
        "one bit of the ciphertext": replace(w.box(1, 2), ciphertext=bytes([w.box(1, 2).ciphertext[0] ^ 1]) + w.box(1, 2).ciphertext[1:]),
    }
    for name, box in planted.items():
        shares = w.with_box(1, 2, box)
        assert not verify_shares_msg(w.eid, w.keys, shares[0]), name  # the chain refuses it
        session = w.session(2)
        with pytest.raises(ValidationError):  # and a trustee shown it anyway says nothing
            session.receive(w.commitments, shares)
        with pytest.raises(ValidationError):
            session.final_share()
        with pytest.raises(CryptoError):
            make_complaint(w.eid, 2, 1, w.transport_secrets[1], box)


def test_q7_the_right_share_written_unreduced_is_a_bad_share(w23):
    """One share, one plaintext: the committed value plus the group order is refused by the
    recipient and by the judge alike (otherwise a dealer could send two encodings of a share)."""
    w, small = w23, 7
    slope = random_scalar()
    dealer = w.session(1, [(small - 2 * slope) % N, slope])  # f(2) == 7
    commitments = [dealer.commitment] + w.commitments[1:]
    shares = [dealer.shares()] + w.shares[1:]
    assert w.session(2).receive(commitments, shares) == []
    boxes = list(shares[0].boxes)
    boxes[dkg._slot(1, 2)] = w.seal(1, 2, (small + N).to_bytes(32, "big"))
    bad = [replace(shares[0], boxes=tuple(boxes))] + shares[1:]
    assert verify_shares_msg(w.eid, w.keys, bad[0])
    complaints = w.session(2).receive(commitments, bad)
    assert [(c.complainer, c.dealer) for c in complaints] == [(2, 1)]
    assert judge_complaint(w.eid, w.t, w.keys, commitments[0], bad[0], complaints[0]) == "dealer"
    keys_hex = [key.to_hex() for key in w.keys]
    assert r_judge(w.eid, keys_hex, commitments[0].to_obj(), bad[0].to_obj(), complaints[0].to_obj()) == "dealer"


# -- Findings that the frozen messages cannot fix (reported as BREAKING NEEDED) ----------


def test_fixed_the_last_dealer_cannot_choose_bits_of_the_election_key(w23):
    """Was a strict xfail ("BREAKING NEEDED: without a commit-then-reveal round the last
    dealer grinds the key").  Fixed by the hash round: every dealer publishes
    ``commitment_hash`` of its commitment and a salt before any commitment is visible, and a
    commitment is accepted only if it opens that hash.  The grinding below still finds a
    polynomial, and its commitment is still valid on its own; it just is not the one dealer
    3 is bound to.  (The chain's side: tests/unit/test_election_hardening.py.)"""
    w, bits = w23, 4
    sessions = [w.session(index, w.polynomials[index - 1]) for index in (1, 2, 3)]
    assert [s.commitment.coefficients for s in sessions] == [c.coefficients for c in w.commitments]
    hashes = [s.commit_hash for s in sessions]  # on the chain before the first commitment
    assert len(set(hashes)) == 3 and all(len(h) == dkg.COMMIT_HASH_BYTES for h in hashes)
    # dealers 1 and 2 open; dealer 3 looks at them and grinds
    others = w.commitments[0].coefficients[0] + w.commitments[1].coefficients[0]
    polynomial = list(w.polynomials[2])
    while (others + G * polynomial[0]).x % (1 << bits) != 0 or polynomial[0] == w.polynomials[2][0]:
        polynomial[0] += 1
    grinder = w.session(3, polynomial)
    assert verify_commitment_msg(w.eid, w.t, w.n, grinder.commitment)
    biased = ceremony_result(w.t, w.n, w.commitments[:2] + [grinder.commitment], election_id=w.eid)[0]
    assert biased.x % (1 << bits) == 0  # the attack itself still "works" on paper ...
    # ... but its commitment opens nothing dealer 3 published, with either salt,
    for salt in (grinder.commit_salt, sessions[2].commit_salt):
        assert not dkg.verify_commitment_opening(w.eid, hashes[2], grinder.commitment, salt)
    # nor anybody else's hash,
    for published in hashes[:2]:
        assert not dkg.verify_commitment_opening(w.eid, published, grinder.commitment, grinder.commit_salt)
    # while the polynomial it fixed blind does.
    assert dkg.verify_commitment_opening(w.eid, hashes[2], sessions[2].commitment, sessions[2].commit_salt)
    # The hash binds every part of the commitment, the salt and the election.
    honest = sessions[2]
    assert dkg.commitment_hash(w.eid, honest.commitment, honest.commit_salt) == hashes[2]
    assert dkg.commitment_hash(OTHER_EID_FOR_HASH, honest.commitment, honest.commit_salt) != hashes[2]
    assert dkg.commitment_hash(w.eid, honest.commitment, bytes(32)) != hashes[2]
    forged = replace(honest.commitment, proof=SigmaProof(honest.commitment.proof.c, (honest.commitment.proof.s + 1) % N))
    assert not dkg.verify_commitment_opening(w.eid, hashes[2], forged, honest.commit_salt)
    # hostile input: False, never an exception
    for bad_hash in (b"", hashes[2][:-1], hashes[2] + b"\x00", None, hashes[2].hex()):
        assert not dkg.verify_commitment_opening(w.eid, bad_hash, honest.commitment, honest.commit_salt)  # type: ignore[arg-type]
    for bad_salt in (b"", bytes(31), bytes(33), None, "00" * 32, bytearray(32)):
        assert not dkg.verify_commitment_opening(w.eid, hashes[2], honest.commitment, bad_salt)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            dkg.commitment_hash(w.eid, honest.commitment, bad_salt)  # type: ignore[arg-type]
    assert not dkg.verify_commitment_opening(w.eid, hashes[2], "commitment", honest.commit_salt)  # type: ignore[arg-type]
    assert not dkg.verify_commitment_opening(b"", hashes[2], honest.commitment, honest.commit_salt)


OTHER_EID_FOR_HASH = hashlib.sha256(b"another election, for the commitment hash").digest()


def test_the_commitment_salt_survives_a_restart_and_differs_per_session(w23):
    w = w23
    session = w.session(2, w.polynomials[1])
    again = TrusteeSession.restore(w.eid, w.t, w.keys, 2, w.transport_secrets[1], session.export_secret())
    assert again.commit_salt == session.commit_salt and again.commit_hash == session.commit_hash
    assert len(session.commit_salt) == dkg.COMMIT_SALT_BYTES
    other = w.session(2, [random_scalar() for _ in range(w.t)])  # another polynomial for the same seat
    assert other.commit_salt != session.commit_salt and other.commit_hash != session.commit_hash
    assert w.session(1, w.polynomials[1]).commit_salt != session.commit_salt  # another seat, same polynomial


def test_fixed_ceremony_result_never_skips_the_proofs_of_knowledge(w23):
    """Was a strict xfail ("BREAKING NEEDED: ceremony_result's election_id should be
    required").  The keyword has no default any more, and an election id that is absent or
    unusable is an error: there is no call that computes a key from unchecked commitments."""
    w = w23
    target, _, rogue = _rogue_commitment(w)
    transcript = w.commitments[:-1] + [rogue]
    assert threshold.joint_public_key(transcript) == target  # what skipping the proofs would give
    with pytest.raises(TypeError):
        ceremony_result(w.t, w.n, transcript)  # type: ignore[call-arg]
    for missing in (None, b"", bytes(129), "election", 0, False):
        with pytest.raises(ValidationError, match="election id"):
            ceremony_result(w.t, w.n, transcript, election_id=missing)  # type: ignore[arg-type]
        with pytest.raises(ValidationError, match="election id"):  # the honest transcript too
            ceremony_result(w.t, w.n, w.commitments, election_id=missing)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="failed verification"):
        ceremony_result(w.t, w.n, transcript, election_id=w.eid)
    assert ceremony_result(w.t, w.n, w.commitments, election_id=w.eid)[0] == threshold.joint_public_key(w.commitments)
