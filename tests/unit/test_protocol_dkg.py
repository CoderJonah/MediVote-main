import itertools
from dataclasses import FrozenInstanceError, replace

import pytest

from medivote.codec import canonical_bytes, canonical_loads, tagged_hash
from medivote.crypto import dlog, elgamal, kem, shamir, threshold
from medivote.crypto.group import (
    G,
    INFINITY,
    N,
    Point,
    hash_to_point,
    random_scalar,
    scalar_to_bytes,
)
from medivote.crypto.kem import SealedBox
from medivote.crypto.sigma import SigmaProof, dleq_prove, schnorr_prove
from medivote.crypto.threshold import DkgCommitment
from medivote.errors import CryptoError, EncodingError, MediVoteError, ValidationError
from medivote.protocol import decryption, dkg
from medivote.protocol.dkg import (
    SHARE_BOX_BYTES,
    DkgComplaint,
    DkgShares,
    TrusteeSession,
    ceremony_result,
    dkg_params,
    judge_complaint,
    make_complaint,
    share_context,
    simulate_ceremony,
    verify_commitment_msg,
    verify_shares_msg,
)

EID = bytes(range(32))
OTHER_EID = bytes(range(1, 33))
SHAPES = [(1, 1), (2, 3), (3, 5)]
JUNK = [None, 0, 1, True, "x", b"x", 1.5, [], (), {}, G, INFINITY, object()]


class Ceremony:
    """An honest ceremony driven through its public messages, secrets kept for checking."""

    def __init__(self, t: int, n: int, eid: bytes = EID, transport_secrets=None) -> None:
        self.t, self.n, self.eid = t, n, eid
        self.indices = list(range(1, n + 1))
        self.transport_secrets = transport_secrets or [random_scalar() for _ in self.indices]
        self.keys = [G * secret for secret in self.transport_secrets]
        self.polynomials = [[random_scalar() for _ in range(t)] for _ in self.indices]
        self.sessions = [self.session(index) for index in self.indices]
        # what the chain sees
        self.commitments = [session.commitment for session in self.sessions]
        self.shares = [session.shares() for session in self.sessions]
        # no trustee ever holds this
        self.secret = sum(p[0] for p in self.polynomials) % N

    def session(self, index: int) -> TrusteeSession:
        """A fresh session for trustee ``index`` with the ceremony's polynomial."""
        return TrusteeSession(
            self.eid,
            self.t,
            self.keys,
            index,
            self.transport_secrets[index - 1],
            self.polynomials[index - 1],
        )

    def share(self, dealer: int, recipient: int) -> int:
        return shamir.eval_polynomial(self.polynomials[dealer - 1], recipient)

    def box(self, dealer: int, recipient: int) -> SealedBox:
        return self.shares[dealer - 1].boxes[dkg._slot(dealer, recipient)]

    def with_box(self, dealer: int, recipient: int, box: SealedBox) -> list[DkgShares]:
        """The shares messages with one box of ``dealer`` replaced."""
        message = self.shares[dealer - 1]
        boxes = list(message.boxes)
        boxes[dkg._slot(dealer, recipient)] = box
        out = list(self.shares)
        out[dealer - 1] = replace(message, boxes=tuple(boxes))
        return out

    def sealed(self, dealer: int, recipient: int, plaintext: bytes) -> SealedBox:
        """What a dealer can seal into the slot (dealer, recipient): anything."""
        return kem.seal(self.keys[recipient - 1], plaintext, share_context(self.eid, dealer, recipient))

    def judge(self, complaint, shares=None, commitments=None, eid=None, keys=None, t=None):
        shares = self.shares if shares is None else shares
        commitments = self.commitments if commitments is None else commitments
        return judge_complaint(
            self.eid if eid is None else eid,
            self.t if t is None else t,
            self.keys if keys is None else keys,
            commitments[complaint.dealer - 1],
            shares[complaint.dealer - 1],
            complaint,
        )


def forged_box(recipient_key: Point, context: bytes, ciphertext: bytes) -> SealedBox:
    """A box with a genuine proof of knowledge around an arbitrary ciphertext."""
    r = random_scalar()
    pok = tagged_hash("medivote/kem/pok", recipient_key.to_bytes(), context, ciphertext)
    return SealedBox(G * r, ciphertext, schnorr_prove(r, pok))


def raw_complaint(c: Ceremony, complainer: int, dealer: int, box: SealedBox, secret=None) -> DkgComplaint:
    """A complaint built without make_complaint's safety check."""
    secret = c.transport_secrets[complainer - 1] if secret is None else secret
    proof = dleq_prove(secret, G, box.ephemeral, dkg._complaint_context(c.eid, dealer, complainer, box))
    return DkgComplaint(complainer, dealer, box.ephemeral * secret, proof)


@pytest.fixture(scope="module", params=SHAPES, ids=lambda p: f"{p[0]}-of-{p[1]}")
def ceremony(request):
    c = Ceremony(*request.param)
    c.complaints = [session.receive(c.commitments, c.shares) for session in c.sessions]
    c.result = ceremony_result(c.t, c.n, c.commitments, election_id=c.eid)
    return c


@pytest.fixture(scope="module")
def c23():
    c = Ceremony(2, 3)
    c.complaints = [session.receive(c.commitments, c.shares) for session in c.sessions]
    c.result = ceremony_result(c.t, c.n, c.commitments, election_id=c.eid)
    return c


@pytest.fixture(scope="module")
def other23(c23):
    """Another election with the same trustees (same transport keys)."""
    return Ceremony(2, 3, eid=OTHER_EID, transport_secrets=c23.transport_secrets)


# -- honest ceremonies ------------------------------------------------------------


def test_public_messages_of_an_honest_ceremony_pass_the_chain_checks(ceremony):
    c = ceremony
    for index, commitment, message in zip(c.indices, c.commitments, c.shares):
        assert commitment.index == index and len(commitment.coefficients) == c.t
        assert verify_commitment_msg(c.eid, c.t, c.n, commitment)
        assert message.dealer == index and len(message.boxes) == c.n - 1
        assert all(len(box.ciphertext) == SHARE_BOX_BYTES == 48 for box in message.boxes)
        assert verify_shares_msg(c.eid, c.keys, message)
        assert verify_shares_msg(c.eid, tuple(c.keys), message)


def test_honest_ceremony_agrees_on_one_key(ceremony):
    c = ceremony
    assert c.complaints == [[] for _ in c.indices]
    key, verification_keys = c.result
    assert key == G * c.secret
    assert key == threshold.joint_public_key(c.commitments)
    assert isinstance(verification_keys, tuple) and len(verification_keys) == c.n
    assert list(verification_keys) == [threshold.verification_key(c.commitments, j) for j in c.indices]
    # every trustee derives the same result from the same public messages
    assert ceremony_result(c.t, c.n, c.commitments, election_id=c.eid) == c.result
    assert ceremony_result(c.t, c.n, tuple(c.commitments[::-1]), election_id=c.eid) == c.result


def test_every_final_share_matches_its_verification_key(ceremony):
    c = ceremony
    finals = [session.final_share() for session in c.sessions]
    for index, final in zip(c.indices, finals):
        assert 0 < final < N
        assert G * final == c.result[1][index - 1]
        assert final == sum(c.share(dealer, index) for dealer in c.indices) % N
    # the final shares are a Shamir sharing of the joint secret with the right threshold
    for subset in itertools.combinations(c.indices, c.t):
        assert shamir.combine([(j, finals[j - 1]) for j in subset]) == c.secret
    if c.t > 1:
        short = [(j, finals[j - 1]) for j in c.indices[: c.t - 1]]
        assert shamir.combine(short) != c.secret


def test_any_threshold_of_trustees_can_decrypt_and_fewer_cannot(ceremony):
    """A sealed box and an ElGamal total under the election key, opened via decryption.py."""
    c = ceremony
    key, verification_keys = c.result
    box_context = b"test/dkg/ballot"
    box = kem.seal(key, b"ranking: 1 0 2", box_context)
    total = elgamal.sum_ciphertexts(elgamal.encrypt(key, m)[0] for m in (1, 0, 1, 1))
    bases = [box.ephemeral, total.a]

    points = {}
    for session in c.sessions:
        batch = decryption.make_batch(c.eid, session.index, session.final_share(), 0, bases)
        assert decryption.verify_batch(c.eid, verification_keys[batch.trustee - 1], bases, batch)
        points[batch.trustee] = batch.points

    for subset in itertools.combinations(c.indices, c.t):
        shared, mask = decryption.combine(c.t, {j: points[j] for j in subset})
        assert kem.open_with_shared_point(key, shared, box, box_context) == b"ranking: 1 0 2"
        assert dlog.solve(total.b - mask, 4) == 3

    for subset in itertools.combinations(c.indices, c.t - 1):
        short = {j: points[j] for j in subset}
        with pytest.raises(CryptoError):
            decryption.combine(c.t, short)
        if subset:
            shared, mask = decryption.combine(c.t - 1, short)
            with pytest.raises(CryptoError):
                kem.open_with_shared_point(key, shared, box, box_context)
            with pytest.raises(CryptoError):
                dlog.solve(total.b - mask, 4)


def test_receive_accepts_the_messages_in_any_order(c23):
    session = c23.session(2)
    assert session.receive(c23.commitments[::-1], tuple(c23.shares[1:] + c23.shares[:1])) == []
    assert session.final_share() == c23.sessions[1].final_share()


def test_a_sealed_share_is_readable_only_by_its_recipient(c23):
    for dealer, recipient in itertools.permutations(c23.indices, 2):
        box = c23.box(dealer, recipient)
        context = share_context(c23.eid, dealer, recipient)
        opened = kem.open_box(c23.transport_secrets[recipient - 1], box, context)
        assert opened == scalar_to_bytes(c23.share(dealer, recipient))
        assert threshold.verify_share(c23.commitments[dealer - 1], recipient, int.from_bytes(opened, "big"))
        for other in c23.indices:
            if other != recipient:
                with pytest.raises(CryptoError):
                    kem.open_box(c23.transport_secrets[other - 1], box, context)


@pytest.mark.parametrize("t,n", SHAPES)
def test_simulate_ceremony(t, n):
    sessions, (key, verification_keys) = simulate_ceremony(EID, t, n)
    assert [session.index for session in sessions] == list(range(1, n + 1))
    assert all(isinstance(session, TrusteeSession) for session in sessions)
    commitments = [session.commitment for session in sessions]
    assert (key, verification_keys) == ceremony_result(t, n, commitments, election_id=EID)
    keys = [session.transport_key for session in sessions]
    assert all(verify_shares_msg(EID, keys, session.shares()) for session in sessions)
    finals = [session.final_share() for session in sessions]
    assert [G * final for final in finals] == list(verification_keys)
    assert G * shamir.combine(list(enumerate(finals, start=1))[:t]) == key


def test_simulate_ceremony_with_given_transport_secrets():
    secrets_ = [random_scalar() for _ in range(3)]
    sessions, result = simulate_ceremony(EID, 2, 3, secrets_)
    assert [session.transport_key for session in sessions] == [G * secret for secret in secrets_]
    again, other = simulate_ceremony(EID, 2, 3, tuple(secrets_))
    assert other[0] != result[0]  # fresh polynomials every time


def test_simulate_ceremony_rejects_bad_arguments():
    one = random_scalar()
    bad = [
        (EID, 0, 1, None),
        (EID, 2, 1, None),
        (EID, 1, 256, None),
        (EID, True, 1, None),
        (EID, 1, "1", None),
        (b"", 1, 1, None),
        ("election", 1, 1, None),
        (EID, 1, 2, [one]),
        (EID, 1, 2, [one, 0]),
        (EID, 1, 2, [one, N]),
        (EID, 1, 2, [one, True]),
        (EID, 1, 2, [one, one]),  # two trustees with one transport key
        (EID, 1, 2, "ab"),
    ]
    for eid, t, n, secrets_ in bad:
        with pytest.raises(CryptoError):
            simulate_ceremony(eid, t, n, secrets_)


# -- contexts ---------------------------------------------------------------------


def test_share_context_is_unique_per_election_dealer_and_recipient():
    contexts = {
        share_context(eid, dealer, recipient)
        for eid in (EID, OTHER_EID, b"e")
        for dealer, recipient in itertools.permutations([1, 2, 3, 255], 2)
    }
    assert len(contexts) == 3 * 12 and all(len(context) == 32 for context in contexts)
    assert share_context(EID, 1, 2) == share_context(EID, 1, 2)
    assert share_context(EID, 1, 2) != share_context(EID, 2, 1)


def test_share_context_rejects_bad_arguments():
    for eid in (b"", bytes(129), "election", bytearray(b"e"), None):
        with pytest.raises(CryptoError):
            share_context(eid, 1, 2)
    for bad in (0, 256, -1, True, "1", 1.0, None):
        with pytest.raises(CryptoError):
            share_context(EID, bad, 2)
        with pytest.raises(CryptoError):
            share_context(EID, 2, bad)
    with pytest.raises(CryptoError):
        share_context(EID, 3, 3)


def test_dkg_params_bind_the_election():
    params = dkg_params(EID, 2, 3)
    assert isinstance(params, threshold.DkgParams) and (params.threshold, params.n) == (2, 3)
    assert params.context == dkg_params(EID, 3, 5).context
    assert params.context != dkg_params(OTHER_EID, 2, 3).context
    assert params.context not in (share_context(EID, 1, 2), EID)
    assert dkg_params(bytes(128), 1, 1).n == 1
    for eid in (b"", bytes(129), "election", bytearray(b"e"), None):
        with pytest.raises(CryptoError):
            dkg_params(eid, 2, 3)
    for t, n in [(0, 1), (2, 1), (1, 256), (True, 1), (1, "3")]:
        with pytest.raises(CryptoError):
            dkg_params(EID, t, n)


# -- commitments and the rogue key ------------------------------------------------


def test_commitment_from_another_election_or_seat_is_rejected(c23, other23):
    commitment = c23.commitments[0]
    assert verify_commitment_msg(c23.eid, 2, 3, commitment)
    assert not verify_commitment_msg(OTHER_EID, 2, 3, commitment)
    assert not verify_commitment_msg(c23.eid, 2, 3, other23.commitments[0])
    # another seat, another ceremony size, another threshold
    assert not verify_commitment_msg(c23.eid, 2, 3, replace(commitment, index=2))
    assert not verify_commitment_msg(c23.eid, 2, 4, commitment)
    assert not verify_commitment_msg(c23.eid, 1, 3, commitment)
    assert not verify_commitment_msg(c23.eid, 3, 3, commitment)
    assert not verify_commitment_msg(c23.eid, 2, 3, replace(commitment, index=4))
    shorter = replace(commitment, coefficients=commitment.coefficients[:1])
    assert not verify_commitment_msg(c23.eid, 1, 3, shorter)
    tampered = replace(commitment, coefficients=(commitment.coefficients[0], G))
    assert not verify_commitment_msg(c23.eid, 2, 3, tampered)


def test_verify_commitment_msg_never_raises(c23):
    commitment = c23.commitments[0]
    for junk in JUNK:
        assert verify_commitment_msg(junk, 2, 3, commitment) is False
        assert verify_commitment_msg(c23.eid, junk, 3, commitment) is False
        assert verify_commitment_msg(c23.eid, 2, junk, commitment) is False
        assert verify_commitment_msg(c23.eid, 2, 3, junk) is False
    assert verify_commitment_msg(b"", 2, 3, commitment) is False
    assert verify_commitment_msg(bytes(129), 2, 3, commitment) is False


def _rogue(c: Ceremony, with_proof_for_target: bool):
    """The last dealer aims the joint key at X = x*G, a key it alone holds."""
    x = random_scalar()
    target = G * x
    others = INFINITY
    for commitment in c.commitments[:-1]:
        others = others + commitment.coefficients[0]
    rogue_constant = target - others  # the dealer does not know its discrete log
    honest = c.commitments[-1]
    points = (rogue_constant,) + honest.coefficients[1:]
    if with_proof_for_target:
        # the best it can do: a proof of the only secret it knows, in the right context
        proof = schnorr_prove(x, threshold._pok_context(dkg_params(c.eid, c.t, c.n), c.n, points))
    else:
        proof = honest.proof
    return target, DkgCommitment(c.n, points, proof)


@pytest.mark.parametrize("with_proof_for_target", [True, False])
def test_rogue_key_attempt_fails(c23, with_proof_for_target):
    c = c23
    target, rogue = _rogue(c, with_proof_for_target)
    commitments = c.commitments[:-1] + [rogue]
    # the chain refuses the commitment
    assert not verify_commitment_msg(c.eid, c.t, c.n, rogue)
    # the result is refused when the proofs are checked
    with pytest.raises(ValidationError):
        ceremony_result(c.t, c.n, commitments, election_id=c.eid)
    # and no honest trustee goes along with it
    for index in (1, 2):
        session = c.session(index)
        with pytest.raises(ValidationError):
            session.receive(commitments, c.shares)
        with pytest.raises(ValidationError):
            session.final_share()
    # Why all of that matters: summed without checking the proofs, the "joint" key is the
    # attacker's own.
    assert threshold.joint_public_key(commitments) == target
    # ceremony_result has no way to leave the proofs out: the election id is required,
    # and "no election id" is an error, never "skip the check".
    with pytest.raises(TypeError):
        ceremony_result(c.t, c.n, commitments)  # type: ignore[call-arg]
    with pytest.raises(ValidationError, match="election id"):
        ceremony_result(c.t, c.n, commitments, election_id=None)  # type: ignore[arg-type]


def test_a_copied_commitment_cannot_be_republished_under_another_index(c23):
    copied = replace(c23.commitments[0], index=2)
    assert not verify_commitment_msg(c23.eid, 2, 3, copied)
    with pytest.raises(ValidationError):
        ceremony_result(2, 3, [c23.commitments[0], copied, c23.commitments[2]], election_id=c23.eid)


def test_ceremony_result_needs_exactly_one_commitment_per_trustee(c23):
    good = c23.commitments
    extra = Ceremony(2, 4, eid=c23.eid).commitments[3]
    bad_sets = [
        good[:2],
        good + [good[0]],
        [good[0], good[0], good[2]],
        [good[0], good[1], extra],
        [good[0], good[1], replace(good[2], index=4)],
        [good[0], good[1], replace(good[2], index=0)],
        [good[0], good[1], replace(good[2], index=True)],
        [good[0], good[1], None],
        [good[0], good[1], good[2].to_obj()],
        [],
        None,
        iter(good),
        {1: good[0], 2: good[1], 3: good[2]},
    ]
    for commitments in bad_sets:
        for eid in (None, c23.eid):
            with pytest.raises(ValidationError):
                ceremony_result(2, 3, commitments, election_id=eid)
    for t, n in [(0, 3), (4, 3), (2, 0), (2, 256), (True, 3), (2, "3"), (2, 2), (2, 4), (1, 3), (3, 3)]:
        for eid in (None, c23.eid):
            with pytest.raises(ValidationError):
                ceremony_result(t, n, good, election_id=eid)
    for eid in (b"", bytes(129), "election", OTHER_EID):
        with pytest.raises(ValidationError):
            ceremony_result(2, 3, good, election_id=eid)


def test_ceremony_result_refuses_malformed_and_degenerate_commitments(c23):
    good = c23.commitments
    with_identity = replace(good[2], coefficients=(good[2].coefficients[0], INFINITY))
    with_a_list = replace(good[2], coefficients=list(good[2].coefficients))
    with_junk = replace(good[2], coefficients=(good[2].coefficients[0], "point"))
    cancelling = replace(good[2], coefficients=(-(good[0].coefficients[0] + good[1].coefficients[0]),) + good[2].coefficients[1:])
    flat = replace(good[2], coefficients=(good[2].coefficients[0], -(good[0].coefficients[1] + good[1].coefficients[1])))
    for bad in (with_identity, with_a_list, with_junk, cancelling, flat):
        with pytest.raises(ValidationError):
            ceremony_result(2, 3, good[:2] + [bad], election_id=c23.eid)


def test_ceremony_result_refuses_a_verification_key_that_is_the_identity():
    """Dealers who (together) make the joint polynomial vanish at a trustee's index leave
    that trustee with a zero share.  Every commitment is valid; the ceremony is not."""
    params = dkg_params(EID, 2, 2)
    a, b, c_ = random_scalar(), random_scalar(), random_scalar()
    d = (-(a + c_) - b) % N  # joint polynomial (a + c) + (b + d) x is zero at x = 1
    commitments = [
        threshold.DkgDealer(params, 1, [a, b]).commitment,
        threshold.DkgDealer(params, 2, [c_, d]).commitment,
    ]
    assert all(verify_commitment_msg(EID, 2, 2, commitment) for commitment in commitments)
    assert threshold.joint_public_key(commitments) == G * ((a + c_) % N)
    with pytest.raises(CryptoError):
        threshold.verification_key(commitments, 1)
    with pytest.raises(ValidationError, match="verification key is the identity"):
        ceremony_result(2, 2, commitments, election_id=EID)
    with pytest.raises(ValidationError, match="election id"):
        ceremony_result(2, 2, commitments, election_id=None)


def test_ceremony_result_refuses_bad_parameters_before_checking_any_proof(c23, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("a proof was checked")

    monkeypatch.setattr(dkg, "verify_commitment_msg", boom)
    for eid in (b"", bytes(129), "election", 7, None):
        with pytest.raises(ValidationError, match="election id"):
            ceremony_result(2, 3, c23.commitments, election_id=eid)
    for t, n in [(0, 3), (True, 3), (4, 3), (2, 256), (2, "3"), (2, None)]:
        with pytest.raises(ValidationError, match="1 <= threshold <= n"):
            ceremony_result(t, n, c23.commitments, election_id=c23.eid)
    with pytest.raises(TypeError):
        ceremony_result(2, 3, c23.commitments)
    with pytest.raises(AssertionError):
        ceremony_result(2, 3, c23.commitments, election_id=c23.eid)


def test_ceremony_result_matches_the_threshold_module_for_random_ceremonies():
    for t, n in [(1, 2), (2, 2), (4, 6)]:
        params = dkg_params(EID, t, n)
        commitments = [threshold.DkgDealer(params, i).commitment for i in range(1, n + 1)]
        key, verification_keys = ceremony_result(t, n, commitments, election_id=EID)
        assert key == threshold.joint_public_key(commitments)
        assert list(verification_keys) == [threshold.verification_key(commitments, j) for j in range(1, n + 1)]


# -- shares messages: shape and replays -------------------------------------------


def test_boxes_replayed_from_another_election_are_rejected(c23, other23):
    # same trustees, same transport keys, same dealer and recipient: only the election differs
    for message in other23.shares:
        assert verify_shares_msg(OTHER_EID, c23.keys, message)
        assert not verify_shares_msg(c23.eid, c23.keys, message)
    mixed = c23.with_box(1, 3, other23.box(1, 3))[0]
    assert not verify_shares_msg(c23.eid, c23.keys, mixed)


def test_boxes_replayed_from_another_dealer_or_recipient_slot_are_rejected(c23):
    c = c23
    # dealer 2 passes off dealer 1's box for trustee 3 as its own
    assert not verify_shares_msg(c.eid, c.keys, c.with_box(2, 3, c.box(1, 3))[1])
    # a dealer's two boxes swapped, or one box used for both recipients
    message = c.shares[0]
    assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=message.boxes[::-1]))
    assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=(message.boxes[0],) * 2))
    # a whole message republished under another dealer's index
    for dealer in (2, 3):
        assert not verify_shares_msg(c.eid, c.keys, replace(message, dealer=dealer))
    # the right boxes checked against the trustees in another order
    assert not verify_shares_msg(c.eid, c.keys[::-1], message)
    assert not verify_shares_msg(c.eid, [c.keys[0], c.keys[2], c.keys[1]], message)


def test_shares_message_shape_is_enforced(c23):
    c = c23
    message = c.shares[0]
    box = message.boxes[0]
    assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=message.boxes[:1]))
    assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=()))
    assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=message.boxes + (box,)))
    assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=list(message.boxes)))
    for dealer in (0, 4, 256, True, "1", None):
        assert not verify_shares_msg(c.eid, c.keys, replace(message, dealer=dealer))
    # fewer or more trustees than the message was made for
    assert not verify_shares_msg(c.eid, c.keys[:2], message)
    assert not verify_shares_msg(c.eid, c.keys + [G], message)
    # a tampered box
    for bad in (
        replace(box, ephemeral=box.ephemeral + G),
        replace(box, ciphertext=bytes([box.ciphertext[0] ^ 1]) + box.ciphertext[1:]),
        replace(box, proof=SigmaProof(box.proof.c, (box.proof.s + 1) % N)),
        replace(box, ephemeral=INFINITY),
        replace(box, ciphertext=bytearray(box.ciphertext)),
        None,
    ):
        assert not verify_shares_msg(c.eid, c.keys, replace(message, boxes=(bad, message.boxes[1])))


@pytest.mark.parametrize("size", [0, 16, 31, 33, 64])
def test_a_box_that_is_not_the_size_of_a_share_is_rejected_by_everyone(c23, size):
    """Properly sealed for the slot, proof and all, but not 32 bytes of plaintext."""
    c = c23
    box = c.sealed(1, 2, bytes(size))
    assert kem.verify_box(c.keys[1], box, share_context(c.eid, 1, 2))
    messages = c.with_box(1, 2, box)
    assert not verify_shares_msg(c.eid, c.keys, messages[0])
    with pytest.raises(ValidationError):
        c.session(2).receive(c.commitments, messages)
    assert c.judge(raw_complaint(c, 2, 1, box), shares=messages) is None
    with pytest.raises(ValidationError):
        DkgShares.from_obj(replace(messages[0], boxes=(box, messages[0].boxes[1])).to_obj())


def test_a_complaint_about_a_malformed_box_cannot_be_judged(c23):
    """Such a message is never on the chain; judging it is refused, not guessed."""
    c = c23
    complaint = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))
    assert c.judge(complaint) == "complainer"
    defects = (
        lambda box: replace(box, ciphertext=bytearray(box.ciphertext)),
        lambda box: replace(box, ciphertext=box.ciphertext + b"\x00"),
        lambda box: replace(box, proof=SigmaProof(N, 1)),
        lambda box: replace(box, proof=SigmaProof(1, 0 - 1)),
        lambda box: replace(box, proof=None),
        lambda box: replace(box, ephemeral=INFINITY),
        lambda box: None,
    )
    # the box complained about, and the dealer's other box: the message as a whole is
    # not one the chain accepted
    for recipient in (2, 3):
        for defect in defects:
            shares = c.with_box(1, recipient, defect(c.box(1, recipient)))
            assert c.judge(complaint, shares=shares) is None


def test_share_plaintext_must_be_exactly_the_committed_scalar(c23):
    commitment = c23.commitments[0]
    share = c23.share(1, 2)
    good = scalar_to_bytes(share)
    assert dkg._share_from_plaintext(commitment, 2, good) == share
    assert dkg._share_from_plaintext(commitment, 3, good) is None
    assert dkg._share_from_plaintext(c23.commitments[2], 2, good) is None
    assert dkg._share_from_plaintext(commitment, 2, scalar_to_bytes((share + 1) % N)) is None
    # other encodings of the same number are not shares
    assert dkg._share_from_plaintext(commitment, 2, b"\x00" + good) is None
    assert dkg._share_from_plaintext(commitment, 2, good.lstrip(b"\x00")[1:]) is None
    assert dkg._share_from_plaintext(commitment, 2, b"") is None


def test_an_unreduced_share_is_not_a_share(monkeypatch):
    """5 and 5 + N are the same residue; only the first is the canonical 32 bytes."""
    secrets_ = [random_scalar(), random_scalar()]
    keys = [G * secret for secret in secrets_]
    dealer = TrusteeSession(EID, 1, keys, 1, secrets_[0], [5])
    commitment = dealer.commitment
    assert dkg._share_from_plaintext(commitment, 2, scalar_to_bytes(5)) == 5
    unreduced = (5 + N).to_bytes(32, "big")
    assert dkg._share_from_plaintext(commitment, 2, unreduced) is None
    # ... and that does not depend on the layer below refusing it
    real = threshold.verify_share
    monkeypatch.setattr(threshold, "verify_share", lambda c, r, v: real(c, r, v % N))
    assert dkg._share_from_plaintext(commitment, 2, unreduced) is None
    assert dkg._share_from_plaintext(commitment, 2, scalar_to_bytes(5)) == 5


def test_verify_shares_msg_never_raises(c23):
    message = c23.shares[0]
    for junk in JUNK:
        assert verify_shares_msg(junk, c23.keys, message) is False
        assert verify_shares_msg(c23.eid, junk, message) is False
        assert verify_shares_msg(c23.eid, c23.keys, junk) is False
        assert verify_shares_msg(c23.eid, c23.keys, replace(message, boxes=junk)) is False
        assert verify_shares_msg(c23.eid, c23.keys, replace(message, boxes=(junk, junk))) is False
        assert verify_shares_msg(c23.eid, [c23.keys[0], junk, c23.keys[2]], message) is False
    assert verify_shares_msg(c23.eid, [c23.keys[0], INFINITY, c23.keys[2]], message) is False
    assert verify_shares_msg(c23.eid, [c23.keys[0], c23.keys[0], c23.keys[2]], message) is False


def test_transport_key_lists_are_validated(c23):
    assert dkg._keys_ok(c23.keys) and dkg._keys_ok(tuple(c23.keys)) and dkg._keys_ok([G])
    many = [G * k for k in range(1, 257)]
    assert dkg._keys_ok(many[:255]) and not dkg._keys_ok(many)
    for bad in ([], (), None, "keys", iter(c23.keys), {1: G}, [G, None], [G, INFINITY], [G, G], [G.to_bytes()]):
        assert not dkg._keys_ok(bad)


def test_transport_keys_must_be_distinct(c23):
    """One key in two seats would let one secret open two trustees' shares."""
    twice = [c23.keys[0], c23.keys[0], c23.keys[2]]
    assert not verify_shares_msg(c23.eid, twice, c23.shares[2])
    with pytest.raises(CryptoError):
        TrusteeSession(c23.eid, 2, twice, 1, c23.transport_secrets[0])
    complaint = make_complaint(c23.eid, 1, 3, c23.transport_secrets[0], c23.box(3, 1))
    assert c23.judge(complaint) == "complainer"
    assert c23.judge(complaint, keys=twice) is None


# -- a dealer who cheats ----------------------------------------------------------


def _bad_plaintexts(c: Ceremony, dealer: int, recipient: int):
    share = c.share(dealer, recipient)
    other = next(j for j in c.indices if j not in (dealer, recipient))
    yield "off by one", scalar_to_bytes((share + 1) % N)
    yield "random scalar", scalar_to_bytes(random_scalar())
    yield "negated", scalar_to_bytes(N - share)
    yield "another recipient's share", scalar_to_bytes(c.share(dealer, other))
    yield "another dealer's share", scalar_to_bytes(c.share(other, recipient))
    yield "zero", bytes(32)
    yield "the group order", N.to_bytes(32, "big")
    yield "not below the group order", b"\xff" * 32


@pytest.mark.parametrize("dealer,recipient", [(1, 3), (3, 1), (2, 3)])
def test_one_bad_share_is_caught_by_exactly_its_recipient(c23, dealer, recipient):
    c = c23
    for name, plaintext in _bad_plaintexts(c, dealer, recipient):
        box = c.sealed(dealer, recipient, plaintext)
        messages = c.with_box(dealer, recipient, box)
        # nothing public gives the dealer away
        assert verify_shares_msg(c.eid, c.keys, messages[dealer - 1]), name
        if name not in ("off by one", "zero"):
            continue  # the remaining kinds are judged in the test below
        for index in c.indices:
            session = c.session(index)
            complaints = session.receive(c.commitments, messages)
            if index != recipient:
                assert complaints == []
                assert session.final_share() == c.sessions[index - 1].final_share()
                continue
            assert len(complaints) == 1
            complaint = complaints[0]
            assert (complaint.complainer, complaint.dealer) == (recipient, dealer)
            assert complaint.shared == box.ephemeral * c.transport_secrets[recipient - 1]
            with pytest.raises(ValidationError):
                session.final_share()
            assert c.judge(complaint, shares=messages) == "dealer"
            # against what an honest dealer would have sent, the same complaint proves nothing
            assert c.judge(complaint) is None


def test_every_kind_of_bad_share_judges_dealer(c23):
    c = c23
    dealer, recipient = 3, 2
    for name, plaintext in _bad_plaintexts(c, dealer, recipient):
        box = c.sealed(dealer, recipient, plaintext)
        messages = c.with_box(dealer, recipient, box)
        complaints = c.session(recipient).receive(c.commitments, messages)
        assert [(x.complainer, x.dealer) for x in complaints] == [(recipient, dealer)], name
        assert c.judge(complaints[0], shares=messages) == "dealer", name
        # the complaint really does open the box for everyone
        opened = kem.open_with_shared_point(
            c.keys[recipient - 1], complaints[0].shared, box, share_context(c.eid, dealer, recipient)
        )
        assert opened == plaintext


def test_a_garbage_box_with_a_valid_proof_judges_dealer(c23):
    """The proof of knowledge is fine, so the chain accepts it; nothing decrypts."""
    c = c23
    dealer, recipient = 1, 2
    context = share_context(c.eid, dealer, recipient)
    for ciphertext in (bytes(48), bytes(range(48)), c.box(dealer, 3).ciphertext, c.box(3, recipient).ciphertext):
        box = forged_box(c.keys[recipient - 1], context, ciphertext)
        messages = c.with_box(dealer, recipient, box)
        assert verify_shares_msg(c.eid, c.keys, messages[dealer - 1])
        with pytest.raises(CryptoError):
            kem.open_box(c.transport_secrets[recipient - 1], box, context)
        assert c.session(3).receive(c.commitments, messages) == []
        complaints = c.session(recipient).receive(c.commitments, messages)
        assert [(x.complainer, x.dealer) for x in complaints] == [(recipient, dealer)]
        assert c.judge(complaints[0], shares=messages) == "dealer"


def test_a_dealer_who_cheats_everyone_gets_a_complaint_from_everyone(c23):
    c = c23
    messages = list(c.shares)
    boxes = tuple(c.sealed(2, j, scalar_to_bytes(random_scalar())) for j in (1, 3))
    messages[1] = DkgShares(2, boxes)
    assert verify_shares_msg(c.eid, c.keys, messages[1])
    for index in (1, 3):
        complaints = c.session(index).receive(c.commitments, messages)
        assert [(x.complainer, x.dealer) for x in complaints] == [(index, 2)]
        assert c.judge(complaints[0], shares=messages) == "dealer"
    assert c.session(2).receive(c.commitments, messages) == []


@pytest.mark.parametrize("shape", [(2, 3), (3, 5)], ids=lambda p: f"{p[0]}-of-{p[1]}")
def test_two_bad_dealers_get_one_complaint_each_in_dealer_order(shape):
    c = Ceremony(*shape)
    for session in c.sessions:
        assert session.receive(c.commitments, c.shares) == []
    recipient, bad = c.n, [2, 1]
    messages = list(c.shares)
    for dealer in bad:
        box = c.sealed(dealer, recipient, scalar_to_bytes(random_scalar()))
        boxes = list(messages[dealer - 1].boxes)
        boxes[dkg._slot(dealer, recipient)] = box
        messages[dealer - 1] = DkgShares(dealer, tuple(boxes))
    session = c.session(recipient)
    complaints = session.receive(c.commitments, messages)
    assert [(x.complainer, x.dealer) for x in complaints] == [(recipient, 1), (recipient, 2)]
    for complaint in complaints:
        assert c.judge(complaint, shares=messages) == "dealer"
    with pytest.raises(ValidationError):
        session.final_share()
    # the outcome follows the transcript: with honest messages the same session succeeds
    assert session.receive(c.commitments, c.shares) == []
    assert session.final_share() == c.sessions[recipient - 1].final_share()
    assert session.receive(c.commitments, messages) != []
    with pytest.raises(ValidationError):
        session.final_share()


def test_a_dealer_cannot_commit_to_one_polynomial_and_deal_another(c23):
    """Shares of a second polynomial are valid shares of *something*, not of the commitment."""
    c = c23
    impostor = TrusteeSession(c.eid, c.t, c.keys, 1, c.transport_secrets[0])
    messages = list(c.shares)
    messages[0] = impostor.shares()
    assert verify_shares_msg(c.eid, c.keys, messages[0])
    for index in (2, 3):
        complaints = c.session(index).receive(c.commitments, messages)
        assert [(x.complainer, x.dealer) for x in complaints] == [(index, 1)]
        assert c.judge(complaints[0], shares=messages) == "dealer"


def test_final_consistency_check_backs_up_the_share_check(c23, monkeypatch):
    """Even if the per-share check were broken, a wrong sum never becomes a final share."""
    c = c23
    messages = c.with_box(1, 2, c.sealed(1, 2, scalar_to_bytes((c.share(1, 2) + 1) % N)))
    session = c.session(2)
    monkeypatch.setattr(threshold, "verify_share", lambda *args: True)
    with pytest.raises(ValidationError):
        session.receive(c.commitments, messages)
    with pytest.raises(ValidationError):
        session.final_share()


# -- complaints -------------------------------------------------------------------


def test_a_false_complaint_judges_complainer(c23):
    c = c23
    for dealer, complainer in itertools.permutations(c.indices, 2):
        complaint = make_complaint(c.eid, complainer, dealer, c.transport_secrets[complainer - 1], c.box(dealer, complainer))
        assert (complaint.complainer, complaint.dealer) == (complainer, dealer)
        assert c.judge(complaint) == "complainer"
        # the same complaint assembled by hand from the sigma layer
        by_hand = raw_complaint(c, complainer, dealer, c.box(dealer, complainer))
        assert by_hand.shared == complaint.shared and c.judge(by_hand) == "complainer"
    # it has also published the share it complained about
    complaint = make_complaint(c.eid, 3, 1, c.transport_secrets[2], c.box(1, 3))
    opened = kem.open_with_shared_point(c.keys[2], complaint.shared, c.box(1, 3), share_context(c.eid, 1, 3))
    assert int.from_bytes(opened, "big") == c.share(1, 3)


def test_judging_is_deterministic_and_survives_encoding(c23):
    c = c23
    box = c.sealed(1, 2, scalar_to_bytes(random_scalar()))
    messages = c.with_box(1, 2, box)
    bad = c.session(2).receive(c.commitments, messages)[0]
    false = make_complaint(c.eid, 2, 3, c.transport_secrets[1], c.box(3, 2))
    for complaint, shares, verdict in ((bad, messages, "dealer"), (false, c.shares, "complainer")):
        decoded = DkgComplaint.from_obj(canonical_loads(canonical_bytes(complaint.to_obj())))
        decoded_shares = [DkgShares.from_obj(canonical_loads(canonical_bytes(m.to_obj()))) for m in shares]
        decoded_commitments = [DkgCommitment.from_obj(m.to_obj()) for m in c.commitments]
        assert decoded == complaint and decoded_shares == shares
        for _ in range(2):
            assert c.judge(decoded, shares=decoded_shares, commitments=decoded_commitments) == verdict


def test_complaint_with_wrong_shared_point_is_invalid(c23):
    c = c23
    box = c.sealed(1, 2, scalar_to_bytes(random_scalar()))
    messages = c.with_box(1, 2, box)
    complaint = c.session(2).receive(c.commitments, messages)[0]
    assert c.judge(complaint, shares=messages) == "dealer"
    false = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))
    assert c.judge(false) == "complainer"
    wrong_points = [
        complaint.shared + G,
        -complaint.shared,
        box.ephemeral,
        c.keys[1],
        G,
        hash_to_point("test/dkg/wrong"),
        false.shared,  # a genuine shared point, of another box
        INFINITY,
    ]
    for shared in wrong_points:
        assert c.judge(replace(complaint, shared=shared), shares=messages) is None
    # in particular: a made-up point that would turn a good share into a "bad" one
    for shared in (false.shared + G, complaint.shared):
        assert c.judge(replace(false, shared=shared)) is None


def test_complaint_with_wrong_proof_is_invalid(c23):
    c = c23
    false = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))
    assert c.judge(false) == "complainer"
    proof = false.proof
    other = make_complaint(c.eid, 2, 3, c.transport_secrets[1], c.box(3, 2)).proof
    bad_proofs = [
        SigmaProof((proof.c + 1) % N, proof.s),
        SigmaProof(proof.c, (proof.s + 1) % N),
        SigmaProof(proof.s, proof.c),
        SigmaProof(0, 0),
        SigmaProof(proof.c + N, proof.s),
        SigmaProof(proof.c, proof.s + N),
        SigmaProof(-proof.c, proof.s),
        SigmaProof(True, proof.s),
        SigmaProof("c", proof.s),
        other,
        None,
    ]
    for bad in bad_proofs:
        assert c.judge(replace(false, proof=bad)) is None


def test_only_the_recipient_can_complain(c23):
    """The dealer knows the shared point too (it made the box) but not the recipient's secret."""
    c = c23
    dealer, recipient = 1, 2
    box = c.box(dealer, recipient)
    context = dkg._complaint_context(c.eid, dealer, recipient, box)
    shared = box.ephemeral * c.transport_secrets[recipient - 1]
    for secret in (c.transport_secrets[0], c.transport_secrets[2], random_scalar()):
        impostor = DkgComplaint(recipient, dealer, shared, dleq_prove(secret, G, box.ephemeral, context))
        assert c.judge(impostor) is None
        own_point = DkgComplaint(recipient, dealer, box.ephemeral * secret, dleq_prove(secret, G, box.ephemeral, context))
        assert c.judge(own_point) is None
    # the complaint of another trustee about its own box, relabelled
    theirs = make_complaint(c.eid, 3, dealer, c.transport_secrets[2], c.box(dealer, 3))
    assert c.judge(theirs) == "complainer"
    assert c.judge(replace(theirs, complainer=recipient)) is None


def test_complaint_with_wrong_indices_is_invalid(c23):
    c = c23
    complaint = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))
    assert c.judge(complaint) == "complainer"
    for complainer in (0, 1, 3, 4, 255, 256, -1, True, "2", None):
        bad = replace(complaint, complainer=complainer)
        assert judge_complaint(c.eid, c.t, c.keys, c.commitments[0], c.shares[0], bad) is None
    for dealer in (0, 2, 3, 4, 256, -1, True, "1", None):
        bad = replace(complaint, dealer=dealer)
        # against the messages of the dealer the complaint was made about ...
        assert judge_complaint(c.eid, c.t, c.keys, c.commitments[0], c.shares[0], bad) is None
        # ... and against those of the dealer it now names
        if isinstance(dealer, int) and not isinstance(dealer, bool) and 1 <= dealer <= c.n:
            assert c.judge(bad) is None
    swapped = replace(complaint, complainer=1, dealer=2)
    assert c.judge(swapped) is None


def test_complaint_judged_against_the_wrong_messages_is_invalid(c23, other23):
    c = c23
    complaint = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))
    args = (c.eid, c.t, c.keys, c.commitments[0], c.shares[0])
    assert judge_complaint(*args, complaint) == "complainer"
    # another dealer's commitment or shares
    assert judge_complaint(c.eid, c.t, c.keys, c.commitments[2], c.shares[0], complaint) is None
    assert judge_complaint(c.eid, c.t, c.keys, c.commitments[0], c.shares[2], complaint) is None
    # a commitment the chain would not have accepted
    for bad in (
        replace(c.commitments[0], coefficients=c.commitments[0].coefficients[:1]),
        replace(c.commitments[0], coefficients=(c.commitments[0].coefficients[0], G)),
        other23.commitments[0],
        None,
    ):
        assert judge_complaint(c.eid, c.t, c.keys, bad, c.shares[0], complaint) is None
    # a shares message of the wrong shape
    for bad in (
        replace(c.shares[0], boxes=c.shares[0].boxes[:1]),
        replace(c.shares[0], boxes=list(c.shares[0].boxes)),
        replace(c.shares[0], dealer=3),
        None,
    ):
        assert judge_complaint(c.eid, c.t, c.keys, c.commitments[0], bad, complaint) is None
    # the wrong threshold, trustees or election
    assert judge_complaint(c.eid, 1, c.keys, c.commitments[0], c.shares[0], complaint) is None
    assert judge_complaint(c.eid, 3, c.keys, c.commitments[0], c.shares[0], complaint) is None
    rotated = c.keys[1:] + c.keys[:1]
    assert judge_complaint(c.eid, c.t, rotated, c.commitments[0], c.shares[0], complaint) is None
    assert judge_complaint(c.eid, c.t, c.keys + [G], c.commitments[0], c.shares[0], complaint) is None
    assert judge_complaint(OTHER_EID, c.t, c.keys, c.commitments[0], c.shares[0], complaint) is None


def test_a_complaint_cannot_be_replayed_in_another_election(c23, other23):
    """Same trustees, same transport keys: the complaint stays in its own election."""
    c = c23
    box = c.sealed(1, 2, scalar_to_bytes(random_scalar()))
    messages = c.with_box(1, 2, box)
    complaint = c.session(2).receive(c.commitments, messages)[0]
    assert c.judge(complaint, shares=messages) == "dealer"
    assert other23.judge(complaint) is None
    # not even if the cheating dealer's whole message is carried over as well
    assert other23.judge(complaint, shares=messages) is None
    assert judge_complaint(OTHER_EID, 2, c.keys, c.commitments[0], messages[0], complaint) is None


def test_a_complaint_is_bound_to_the_box_it_opens(c23):
    c = c23
    first = c.sealed(1, 2, scalar_to_bytes(random_scalar()))
    complaint = c.session(2).receive(c.commitments, c.with_box(1, 2, first))[0]
    # the dealer's honest box in the same slot: a different ephemeral point and ciphertext
    assert c.judge(complaint) is None
    # same ephemeral point, another ciphertext (only the dealer could prove such a box)
    r = random_scalar()
    context = share_context(c.eid, 1, 2)
    twins = []
    for ciphertext in (bytes(48), bytes(range(48))):
        pok = tagged_hash("medivote/kem/pok", c.keys[1].to_bytes(), context, ciphertext)
        twins.append(SealedBox(G * r, ciphertext, schnorr_prove(r, pok)))
    complaint = raw_complaint(c, 2, 1, twins[0])
    assert c.judge(complaint, shares=c.with_box(1, 2, twins[0])) == "dealer"
    assert c.judge(complaint, shares=c.with_box(1, 2, twins[1])) is None


def test_judge_complaint_never_raises(c23):
    c = c23
    complaint = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))
    args = [c.eid, c.t, c.keys, c.commitments[0], c.shares[0], complaint]
    assert judge_complaint(*args) == "complainer"
    for position in range(len(args)):
        for junk in JUNK:
            hostile = list(args)
            hostile[position] = junk
            assert judge_complaint(*hostile) is None
    for field in ("complainer", "dealer", "shared", "proof"):
        for junk in JUNK:
            if type(junk) is int and junk == getattr(complaint, field):
                continue  # not junk: the true value
            assert judge_complaint(*args[:5], replace(complaint, **{field: junk})) is None
    assert judge_complaint(c.eid, c.t, [c.keys[0], INFINITY, c.keys[2]], *args[3:]) is None
    assert judge_complaint(b"", *args[1:]) is None


def test_malformed_complaints_are_rejected_before_any_proof_is_checked(c23, monkeypatch):
    """A complaint that cannot be valid costs the chain no curve arithmetic."""
    c = c23
    complaint = make_complaint(c.eid, 2, 1, c.transport_secrets[1], c.box(1, 2))

    def boom(*args, **kwargs):
        raise AssertionError("a proof was checked for a malformed complaint")

    monkeypatch.setattr(dkg, "verify_commitment_msg", boom)
    monkeypatch.setattr(dkg, "dleq_verify", boom)
    good = (c.eid, c.t, c.keys, c.commitments[0], c.shares[0])
    with pytest.raises(AssertionError):
        judge_complaint(*good, complaint)  # a well-formed one does get that far
    for eid in (b"", bytes(129), "election", None):
        assert judge_complaint(eid, *good[1:], complaint) is None
    for keys in ([], c.keys[:1] + [INFINITY, c.keys[2]], [c.keys[0]] * 3, None):
        assert judge_complaint(c.eid, c.t, keys, *good[3:], complaint) is None
    for bad in (
        replace(complaint, shared=INFINITY),
        replace(complaint, shared=None),
        replace(complaint, proof=SigmaProof(N, 1)),
        replace(complaint, proof=SigmaProof(1, N)),
        replace(complaint, proof=None),
        replace(complaint, complainer=4),
        replace(complaint, complainer=1),
        replace(complaint, complainer=True),
    ):
        assert judge_complaint(*good, bad) is None
    # a dealer index outside the ceremony, even with messages that carry the same index
    outsider = replace(complaint, dealer=4)
    stray_commitment = replace(c.commitments[0], index=4)
    stray_shares = replace(c.shares[0], dealer=4)
    assert judge_complaint(c.eid, c.t, c.keys, stray_commitment, stray_shares, outsider) is None
    assert judge_complaint(c.eid, c.t, c.keys, stray_commitment, c.shares[0], outsider) is None


def test_a_complaint_is_the_documented_construction(c23):
    """Build a complaint from the specification alone and have it judged."""
    c = c23
    dealer, complainer = 3, 1
    box, secret = c.box(dealer, complainer), c.transport_secrets[0]
    assert share_context(c.eid, dealer, complainer) == tagged_hash("medivote/dkg/share", c.eid, bytes([dealer, complainer]))
    assert dkg_params(c.eid, 2, 3).context == tagged_hash("medivote/dkg/ceremony", c.eid)
    shared = box.ephemeral * secret

    def complaint_with(*parts):
        context = tagged_hash("medivote/dkg/complaint", *parts)
        return DkgComplaint(complainer, dealer, shared, dleq_prove(secret, G, box.ephemeral, context))

    slot = bytes([dealer, complainer])
    assert c.judge(complaint_with(c.eid, slot, box.ciphertext)) == "complainer"
    # every part of the context is needed
    assert c.judge(complaint_with(slot, box.ciphertext)) is None
    assert c.judge(complaint_with(c.eid, box.ciphertext)) is None
    assert c.judge(complaint_with(c.eid, slot)) is None
    assert c.judge(complaint_with(c.eid, slot[::-1], box.ciphertext)) is None
    assert c.judge(complaint_with(OTHER_EID, slot, box.ciphertext)) is None
    # and the proof is a proof about (G, transport key; ephemeral point, shared point)
    backwards = dleq_prove(secret, box.ephemeral, G, tagged_hash("medivote/dkg/complaint", c.eid, slot, box.ciphertext))
    assert c.judge(DkgComplaint(complainer, dealer, shared, backwards)) is None


def test_single_trustee_ceremony_has_nothing_to_complain_about():
    c = Ceremony(1, 1)
    assert c.shares[0] == DkgShares(1, ())
    for complainer, dealer in [(1, 1), (1, 2), (2, 1)]:
        complaint = DkgComplaint(complainer, dealer, G, SigmaProof(1, 1))
        assert judge_complaint(c.eid, 1, c.keys, c.commitments[0], c.shares[0], complaint) is None


# -- boxes that must never be opened in public --------------------------------------


def test_a_replayed_box_is_never_complained_about(c23, other23):
    """Why verify_shares_msg matters.  Dealer 1 puts honest dealer 3's box for trustee 2 into
    its own slot.  If trustee 2 answered with a complaint, the shared point it revealed would
    open dealer 3's real box: everyone would learn the share f_3(2)."""
    c = c23
    for stolen, origin in ((c.box(3, 2), share_context(c.eid, 3, 2)), (other23.box(1, 2), share_context(OTHER_EID, 1, 2))):
        messages = c.with_box(1, 2, stolen)
        assert not verify_shares_msg(c.eid, c.keys, messages[0])
        # the trustee refuses the whole transcript and reveals nothing
        session = c.session(2)
        with pytest.raises(ValidationError):
            session.receive(c.commitments, messages)
        with pytest.raises(ValidationError):
            session.final_share()
        with pytest.raises(CryptoError):
            make_complaint(c.eid, 2, 1, c.transport_secrets[1], stolen)
        # what a careless trustee would have given away
        leaked = stolen.ephemeral * c.transport_secrets[1]
        assert len(kem.open_with_shared_point(c.keys[1], leaked, stolen, origin)) == 32
        # Had such a message been shown to the judge anyway, nobody is convicted on it.
        # (Changed by the security review: this used to answer "dealer", which let a
        # complaint crafted for a box from another slot or election convict the dealer
        # named.  The judge now runs verify_shares_msg itself, as it already ran
        # verify_commitment_msg.)
        assert c.judge(raw_complaint(c, 2, 1, stolen), shares=messages) is None


def test_receive_checks_only_its_own_boxes_and_complains_about_none_of_the_others(c23):
    """A bad box for somebody else is that trustee's to catch (and the chain's to refuse)."""
    c = c23
    messages = c.with_box(1, 3, c.box(2, 3))
    assert not verify_shares_msg(c.eid, c.keys, messages[0])
    session = c.session(2)
    assert session.receive(c.commitments, messages) == []
    with pytest.raises(ValidationError):
        c.session(3).receive(c.commitments, messages)


def test_make_complaint_rejects_bad_arguments(c23):
    c = c23
    box, secret = c.box(1, 2), c.transport_secrets[1]
    assert c.judge(make_complaint(c.eid, 2, 1, secret, box)) == "complainer"
    bad_calls = [
        (b"", 2, 1, secret, box),
        ("election", 2, 1, secret, box),
        (OTHER_EID, 2, 1, secret, box),
        (c.eid, 0, 1, secret, box),
        (c.eid, 2, 256, secret, box),
        (c.eid, True, 1, secret, box),
        (c.eid, 2, 2, secret, box),
        (c.eid, 1, 2, secret, box),
        (c.eid, 3, 1, secret, box),
        (c.eid, 2, 3, secret, box),
        (c.eid, 2, 1, c.transport_secrets[0], box),
        (c.eid, 2, 1, 0, box),
        (c.eid, 2, 1, N, box),
        (c.eid, 2, 1, True, box),
        (c.eid, 2, 1, "1", box),
        (c.eid, 2, 1, secret, None),
        (c.eid, 2, 1, secret, replace(box, ephemeral=INFINITY)),
        (c.eid, 2, 1, secret, replace(box, ciphertext=box.ciphertext[::-1])),
    ]
    for args in bad_calls:
        with pytest.raises(CryptoError):
            make_complaint(*args)


# -- the session ------------------------------------------------------------------


def test_session_exposes_public_facts_only(c23):
    session = c23.session(2)
    assert (session.election_id, session.threshold, session.n, session.index) == (c23.eid, 2, 3, 2)
    assert session.transport_key == c23.keys[1]
    assert session.commitment is session.commitment and session.shares() is session.shares()
    assert session.commitment.coefficients == tuple(G * a for a in c23.polynomials[1])
    text = repr(session)
    assert text == "TrusteeSession(index=2, n=3, threshold=2)"
    with pytest.raises(AttributeError):
        session.__dict__
    with pytest.raises(AttributeError):
        session.extra = 1  # type: ignore[attr-defined]


def test_session_draws_fresh_coefficients_by_default(c23):
    one = TrusteeSession(c23.eid, 2, c23.keys, 1, c23.transport_secrets[0])
    two = TrusteeSession(c23.eid, 2, c23.keys, 1, c23.transport_secrets[0])
    assert one.commitment.coefficients != two.commitment.coefficients
    assert len(set(one.commitment.coefficients)) == 2
    assert verify_commitment_msg(c23.eid, 2, 3, one.commitment)


def test_session_rejects_bad_arguments(c23):
    c = c23
    secret, poly = c.transport_secrets[0], c.polynomials[0]
    good = (c.eid, 2, c.keys, 1, secret, poly)
    TrusteeSession(*good)
    bad_calls = [
        (b"", 2, c.keys, 1, secret, poly),
        (bytes(129), 2, c.keys, 1, secret, poly),
        ("election", 2, c.keys, 1, secret, poly),
        (c.eid, 0, c.keys, 1, secret, None),
        (c.eid, 4, c.keys, 1, secret, None),
        (c.eid, True, c.keys, 1, secret, None),
        (c.eid, "2", c.keys, 1, secret, None),
        (c.eid, 2, [], 1, secret, poly),
        (c.eid, 2, None, 1, secret, poly),
        (c.eid, 2, iter(c.keys), 1, secret, poly),
        (c.eid, 2, [c.keys[0], INFINITY, c.keys[2]], 1, secret, poly),
        (c.eid, 2, [c.keys[0], None, c.keys[2]], 1, secret, poly),
        (c.eid, 2, [c.keys[0], c.keys[0].to_bytes(), c.keys[2]], 1, secret, poly),
        (c.eid, 2, c.keys, 0, secret, poly),
        (c.eid, 2, c.keys, 4, secret, poly),
        (c.eid, 2, c.keys, True, secret, poly),
        (c.eid, 2, c.keys, "1", secret, poly),
        (c.eid, 2, c.keys, 2, secret, poly),  # another trustee's seat
        (c.eid, 2, c.keys, 1, c.transport_secrets[1], poly),  # another trustee's secret
        (c.eid, 2, c.keys, 1, 0, poly),
        (c.eid, 2, c.keys, 1, N, poly),
        (c.eid, 2, c.keys, 1, secret + N, poly),
        (c.eid, 2, c.keys, 1, True, poly),
        (c.eid, 2, c.keys, 1, None, poly),
        (c.eid, 2, c.keys, 1, secret, poly[:1]),
        (c.eid, 2, c.keys, 1, secret, poly + [1]),
        (c.eid, 2, c.keys, 1, secret, [poly[0], 0]),
        (c.eid, 2, c.keys, 1, secret, [0, poly[1]]),
        (c.eid, 2, c.keys, 1, secret, [poly[0], N]),
        (c.eid, 2, c.keys, 1, secret, [poly[0], True]),
        (c.eid, 2, c.keys, 1, secret, "ab"),
        (c.eid, 2, c.keys, 1, secret, iter(poly)),
    ]
    for args in bad_calls:
        with pytest.raises(CryptoError):
            TrusteeSession(*args)


def test_final_share_needs_a_successful_receive(c23):
    session = c23.session(1)
    with pytest.raises(ValidationError):
        session.final_share()
    session.shares()
    with pytest.raises(ValidationError):
        session.final_share()
    assert session.receive(c23.commitments, c23.shares) == []
    assert session.final_share() == c23.sessions[0].final_share()


def test_receive_refuses_an_incomplete_or_invalid_transcript_and_changes_nothing(c23, other23):
    c = c23
    session = c.session(2)
    assert session.receive(c.commitments, c.shares) == []
    final = session.final_share()
    blob = session.export_secret()
    good_c, good_s = c.commitments, c.shares
    second_polynomial = TrusteeSession(c.eid, 2, c.keys, 2, c.transport_secrets[1]).commitment
    bad_transcripts = [
        (good_c[:2], good_s),
        (good_c + [good_c[0]], good_s),
        ([good_c[0], good_c[1], good_c[1]], good_s),
        ([good_c[0], good_c[1], other23.commitments[2]], good_s),
        ([good_c[0], good_c[1], replace(good_c[2], index=1)], good_s),
        ([good_c[0], good_c[1], replace(good_c[2], coefficients=good_c[2].coefficients[:1])], good_s),
        ([good_c[0], good_c[1], None], good_s),
        (None, good_s),
        (iter(good_c), good_s),
        # a valid commitment in this trustee's own seat that is not this session's
        ([good_c[0], second_polynomial, good_c[2]], good_s),
        (good_c, good_s[:2]),
        (good_c, good_s + [good_s[0]]),
        (good_c, [good_s[0], good_s[0], good_s[2]]),
        (good_c, [good_s[0], good_s[1], replace(good_s[2], dealer=4)]),
        (good_c, [good_s[0], good_s[1], replace(good_s[2], boxes=good_s[2].boxes[:1])]),
        (good_c, [good_s[0], good_s[1], replace(good_s[2], boxes=list(good_s[2].boxes))]),
        (good_c, [good_s[0], good_s[1], None]),
        (good_c, None),
        (good_c, iter(good_s)),
        # a malformed box, even one addressed to somebody else
        (good_c, c.with_box(1, 3, replace(c.box(1, 3), ephemeral=INFINITY))),
        (good_c, c.with_box(1, 3, replace(c.box(1, 3), ciphertext=bytearray(c.box(1, 3).ciphertext)))),
        (good_c, c.with_box(1, 3, replace(c.box(1, 3), ciphertext=c.box(1, 3).ciphertext[:-1]))),
        (good_c, c.with_box(1, 3, replace(c.box(1, 3), proof=SigmaProof(N, 1)))),
        (good_c, c.with_box(1, 3, replace(c.box(1, 3), proof=SigmaProof(1, -1)))),
        (good_c, c.with_box(1, 3, replace(c.box(1, 3), proof=None))),
        (good_c, c.with_box(1, 3, None)),
        # boxes for this trustee that the chain could not have accepted
        (good_c, other23.shares),
        (good_c, c.with_box(1, 2, replace(c.box(1, 2), ephemeral=c.box(1, 2).ephemeral + G))),
        (good_c, c.with_box(3, 2, replace(c.box(3, 2), ephemeral=INFINITY))),
    ]
    for commitments, shares in bad_transcripts:
        with pytest.raises(ValidationError):
            session.receive(commitments, shares)
        assert session.final_share() == final and session.export_secret() == blob


def test_receive_refuses_another_polynomial_in_its_own_seat(c23):
    """If the chain shows a commitment in this seat that this session did not make, the
    trustee's polynomial is not the one the others received shares of."""
    c = c23
    other = TrusteeSession(c.eid, 2, c.keys, 2, c.transport_secrets[1])
    assert verify_commitment_msg(c.eid, 2, 3, other.commitment)
    session = c.session(2)
    with pytest.raises(ValidationError, match="not this session's"):
        session.receive([c.commitments[0], other.commitment, c.commitments[2]], c.shares)
    with pytest.raises(ValidationError):
        session.final_share()


def test_receive_rejects_a_commitment_set_whose_proofs_fail(c23):
    c = c23
    forged = replace(c.commitments[0], proof=SigmaProof(1, 1))
    for index in (2, 3):
        with pytest.raises(ValidationError):
            c.session(index).receive([forged] + c.commitments[1:], c.shares)


def test_a_session_accepts_its_own_commitment_with_a_fresh_proof(c23):
    """After a restart from the bare coefficients the proof differs; the polynomial does not."""
    c = c23
    session = c.session(1)
    assert session.commitment != c.commitments[0]
    assert session.commitment.coefficients == c.commitments[0].coefficients
    assert session.receive(c.commitments, c.shares) == []


# -- restart ----------------------------------------------------------------------


def _restore(c: Ceremony, index: int, blob, **changes):
    args = {"election_id": c.eid, "threshold": c.t, "transport_keys": c.keys, "index": index}
    args.update(changes)
    if "transport_secret" not in args:
        args["transport_secret"] = c.transport_secrets[index - 1]
    return TrusteeSession.restore(secret_blob=blob, **args)


def test_restart_mid_ceremony_gives_the_same_messages_and_final_share(ceremony):
    c = ceremony
    for index in c.indices:
        original = c.sessions[index - 1]
        fresh = TrusteeSession(c.eid, c.t, c.keys, index, c.transport_secrets[index - 1], c.polynomials[index - 1])
        # stop right after the commitment was made, before anything else happened
        blob = fresh.export_secret()
        assert isinstance(blob, bytes) and len(blob) == 8 + 32 + 1 + 32 * c.t + 64 + 1
        restored = _restore(c, index, blob)
        assert restored.commitment == fresh.commitment
        assert canonical_bytes(restored.commitment.to_obj()) == canonical_bytes(fresh.commitment.to_obj())
        assert restored.export_secret() == blob
        with pytest.raises(ValidationError):
            restored.final_share()
        # the sealed shares are the same shares (the encryption is fresh)
        message = restored.shares()
        assert verify_shares_msg(c.eid, c.keys, message)
        for recipient in c.indices:
            if recipient != index:
                box = message.boxes[dkg._slot(index, recipient)]
                opened = kem.open_box(c.transport_secrets[recipient - 1], box, share_context(c.eid, index, recipient))
                assert opened == scalar_to_bytes(c.share(index, recipient))
        # and the ceremony finishes exactly as it would have
        assert restored.receive(c.commitments, c.shares) == []
        assert restored.final_share() == original.final_share()


def test_restart_after_the_ceremony_keeps_the_final_share(ceremony):
    c = ceremony
    for index in c.indices:
        original = c.sessions[index - 1]
        blob = original.export_secret()
        assert len(blob) == 8 + 32 + 1 + 32 * c.t + 64 + 1 + 32
        restored = _restore(c, index, bytearray(blob))
        assert restored.final_share() == original.final_share()
        assert restored.commitment == original.commitment == c.commitments[index - 1]
        assert restored.export_secret() == blob
        assert restored.receive(c.commitments, c.shares) == []
        assert restored.final_share() == original.final_share()
        assert restored.export_secret() == blob


def test_restart_after_complaints_has_no_final_share_and_complains_again(c23):
    c = c23
    box = c.sealed(1, 2, scalar_to_bytes(random_scalar()))
    messages = c.with_box(1, 2, box)
    session = c.session(2)
    before = session.export_secret()
    first = session.receive(c.commitments, messages)
    assert session.export_secret() == before
    restored = _restore(c, 2, session.export_secret())
    with pytest.raises(ValidationError):
        restored.final_share()
    again = restored.receive(c.commitments, messages)
    assert [(x.complainer, x.dealer, x.shared) for x in again] == [(x.complainer, x.dealer, x.shared) for x in first]
    assert c.judge(again[0], shares=messages) == "dealer"


def test_secret_blob_holds_the_polynomial_and_never_the_transport_secret(c23):
    c = c23
    session = c.sessions[0]
    blob = session.export_secret()
    assert blob[:8] == b"MVDKG\x00\x00\x01" and blob[40] == c.t
    assert blob[41:105] == b"".join(scalar_to_bytes(a) for a in c.polynomials[0])
    assert blob[105:169] == scalar_to_bytes(session.commitment.proof.c) + scalar_to_bytes(session.commitment.proof.s)
    assert blob[169] == 1 and blob[170:] == scalar_to_bytes(session.final_share())
    # every byte but the binding is accounted for above ...
    assert len(blob) == 202
    transport = scalar_to_bytes(c.transport_secrets[0])
    assert transport not in blob
    # ... and the binding is a hash of public values only
    assert blob[8:40] == tagged_hash(
        "medivote/dkg/session", c.eid, bytes([c.t, c.n, 1]), *(key.to_bytes() for key in c.keys)
    )


def test_largest_secret_blob_fits_in_the_keystore():
    from medivote.crypto import keystore

    assert 8 + 32 + 1 + 32 * threshold.MAX_TRUSTEES + 64 + 1 + 32 == 8298 <= keystore.MAX_SECRET_BYTES


def test_restore_needs_the_same_election_and_seat(c23, other23):
    c = c23
    blob = c.sessions[1].export_secret()
    assert _restore(c, 2, blob).final_share() == c.sessions[1].final_share()
    with pytest.raises(ValidationError):
        _restore(c, 2, blob, election_id=OTHER_EID)
    with pytest.raises(ValidationError):
        _restore(c, 1, blob)
    with pytest.raises(ValidationError):
        _restore(c, 2, c.sessions[0].export_secret())
    with pytest.raises(ValidationError):
        _restore(c, 2, other23.session(2).export_secret())
    # other trustees: one more, or the same seat in a ceremony with a replaced colleague
    with pytest.raises(ValidationError):
        _restore(c, 2, blob, transport_keys=c.keys + [G])
    with pytest.raises(ValidationError):
        _restore(c, 2, blob, transport_keys=[c.keys[0], c.keys[1], G])
    with pytest.raises(ValidationError):
        _restore(c, 2, blob, transport_keys=[c.keys[2], c.keys[1], c.keys[0]])
    # the constructor's own checks still apply
    with pytest.raises(CryptoError):
        _restore(c, 2, blob, transport_secret=c.transport_secrets[0])
    with pytest.raises(CryptoError):
        _restore(c, 4, blob, transport_secret=c.transport_secrets[1])
    with pytest.raises(CryptoError):
        _restore(c, 2, blob, election_id=b"")
    with pytest.raises(CryptoError):
        _restore(c, 2, blob, threshold=4)


def test_restore_is_strict_about_the_blob(c23):
    c = c23
    done = c.sessions[1].export_secret()
    open_ = c.session(2).export_secret()
    assert len(done) == 202 and len(open_) == 170
    order = N.to_bytes(32, "big")

    def patched(blob: bytes, offset: int, data: bytes) -> bytes:
        return blob[:offset] + data + blob[offset + len(data) :]

    malformed = [
        b"",
        done[:-1],
        done + b"\x00",
        open_ + b"\x00",
        open_[:-1],
        done[:170],  # state says "final share follows" and nothing does
        open_ + scalar_to_bytes(5),  # state says "no final share" and one follows
        patched(done, 0, b"MVDKG\x00\x00\x02"),
        patched(done, 0, b"XVDKG\x00\x00\x01"),
        patched(done, 40, b"\x01"),
        patched(done, 40, b"\x03"),
        patched(done, 41, bytes(32)),
        patched(done, 73, bytes(32)),
        patched(done, 41, order),
        patched(done, 73, b"\xff" * 32),
        patched(done, 105, order),
        patched(done, 137, order),
        patched(done, 169, b"\x00"),
        patched(done, 169, b"\x02"),
        patched(done, 169, b"\xff"),
        patched(open_, 169, b"\x01"),
        patched(open_, 169, b"\x02"),
        patched(done, 170, bytes(32)),
        patched(done, 170, order),
    ]
    for blob in malformed:
        with pytest.raises(EncodingError):
            _restore(c, 2, blob)
    for junk in (None, "blob", 5, [1, 2], done.hex()):
        with pytest.raises(EncodingError):
            _restore(c, 2, junk)
    # a threshold-3 blob offered to a threshold-2 seat, with the length made to fit
    with pytest.raises(EncodingError):
        _restore(c, 2, patched(done, 40, b"\x03"))

    inconsistent = [
        patched(done, 8, bytes(32)),  # binding
        patched(done, 39, bytes([done[39] ^ 1])),
        patched(done, 41, scalar_to_bytes(random_scalar())),  # a coefficient the proof does not cover
        patched(done, 73, scalar_to_bytes(random_scalar())),
        patched(done, 105, scalar_to_bytes(random_scalar())),  # proof c
        patched(done, 137, scalar_to_bytes(random_scalar())),  # proof s
        patched(done, 105, bytes(64)),
    ]
    for blob in inconsistent:
        with pytest.raises(ValidationError):
            _restore(c, 2, blob)
    # exactly one byte string per state
    for blob in (done, open_):
        assert _restore(c, 2, blob).export_secret() == blob


def test_every_flipped_bit_of_a_blob_is_rejected_or_changes_only_the_final_share(c23):
    """Nothing but the final share (which only the keystore's tag protects) can be altered."""
    c = c23
    blob = c.sessions[1].export_secret()
    for offset in range(0, len(blob), 7):
        flipped = blob[:offset] + bytes([blob[offset] ^ 0x10]) + blob[offset + 1 :]
        try:
            restored = _restore(c, 2, flipped)
        except (EncodingError, ValidationError):
            assert offset < 202
            continue
        assert offset >= 170
        assert restored.commitment == c.sessions[1].commitment
        assert restored.final_share() != c.sessions[1].final_share()
        # ... and a transcript puts it right again
        assert restored.receive(c.commitments, c.shares) == []
        assert restored.final_share() == c.sessions[1].final_share()


# -- encoding ---------------------------------------------------------------------


def test_shares_encode_decode_round_trip(ceremony):
    c = ceremony
    for message in c.shares:
        obj = message.to_obj()
        assert set(obj) == {"boxes", "dealer"} and obj["dealer"] == message.dealer
        assert obj["boxes"] == [box.to_obj() for box in message.boxes]
        decoded = DkgShares.from_obj(canonical_loads(canonical_bytes(obj)))
        assert decoded == message and isinstance(decoded.boxes, tuple)
        assert verify_shares_msg(c.eid, c.keys, decoded)
        assert canonical_bytes(decoded.to_obj()) == canonical_bytes(obj)


def test_messages_are_immutable(c23):
    with pytest.raises(FrozenInstanceError):
        c23.shares[0].dealer = 2  # type: ignore[misc]
    complaint = make_complaint(c23.eid, 2, 1, c23.transport_secrets[1], c23.box(1, 2))
    with pytest.raises(FrozenInstanceError):
        complaint.dealer = 3  # type: ignore[misc]


def test_largest_shares_message_fits_in_a_transaction(c23):
    box = c23.box(1, 2)
    largest = DkgShares(255, (box,) * 254)
    encoded = canonical_bytes(largest.to_obj())
    assert len(encoded) < 100_000  # chain.tx.MAX_TX_BYTES is 262144
    assert DkgShares.from_obj(canonical_loads(encoded)) == largest
    with pytest.raises(ValidationError):
        DkgShares.from_obj({"boxes": [box.to_obj()] * 255, "dealer": 1})


def _shares_mutations(obj):
    box = obj["boxes"][0]
    ct = box["ct"]
    yield "none", None
    yield "a list", [obj]
    yield "missing dealer", {"boxes": obj["boxes"]}
    yield "missing boxes", {"dealer": obj["dealer"]}
    yield "extra key", {**obj, "extra": 1}
    for bad in (0, 256, -1, True, "1", 1.0, None):
        yield f"dealer {bad!r}", {**obj, "dealer": bad}
    yield "boxes a tuple", {**obj, "boxes": tuple(obj["boxes"])}
    yield "boxes a dict", {**obj, "boxes": {"0": box}}
    yield "boxes a string", {**obj, "boxes": "boxes"}
    yield "boxes none", {**obj, "boxes": None}
    yield "box none", {**obj, "boxes": [None, obj["boxes"][1]]}
    yield "box a list", {**obj, "boxes": [[box], obj["boxes"][1]]}
    yield "box missing proof", {**obj, "boxes": [{k: v for k, v in box.items() if k != "proof"}]}
    yield "box extra key", {**obj, "boxes": [{**box, "extra": 1}]}
    yield "ciphertext one byte short", {**obj, "boxes": [{**box, "ct": ct[:-2]}]}
    yield "ciphertext one byte long", {**obj, "boxes": [{**box, "ct": ct + "00"}]}
    yield "ciphertext empty", {**obj, "boxes": [{**box, "ct": ""}]}
    yield "ciphertext huge", {**obj, "boxes": [{**box, "ct": "00" * 70000}]}
    yield "ciphertext upper case", {**obj, "boxes": [{**box, "ct": ct.upper() if ct != ct.upper() else "AB" * 48}]}
    yield "ciphertext odd length", {**obj, "boxes": [{**box, "ct": ct[:-1]}]}
    yield "ciphertext bytes", {**obj, "boxes": [{**box, "ct": bytes.fromhex(ct)}]}
    yield "ephemeral bad", {**obj, "boxes": [{**box, "ephemeral": "02" + "00" * 31 + "05"}]}
    yield "ephemeral short", {**obj, "boxes": [{**box, "ephemeral": box["ephemeral"][:-2]}]}
    yield "ephemeral none", {**obj, "boxes": [{**box, "ephemeral": None}]}
    yield "proof none", {**obj, "boxes": [{**box, "proof": None}]}
    yield "proof too large", {**obj, "boxes": [{**box, "proof": {"c": "ff" * 32, "s": box["proof"]["s"]}}]}
    yield "proof missing s", {**obj, "boxes": [{**box, "proof": {"c": box["proof"]["c"]}}]}


def test_shares_from_obj_is_strict(c23):
    obj = c23.shares[0].to_obj()
    seen = 0
    for name, bad in _shares_mutations(obj):
        try:
            DkgShares.from_obj(bad)
        except ValidationError:
            seen += 1
        else:
            pytest.fail(f"from_obj accepted: {name}")
    assert seen >= 30
    assert DkgShares.from_obj(obj) == c23.shares[0]
    assert DkgShares.from_obj({"boxes": [], "dealer": 255}) == DkgShares(255, ())


def test_shares_from_obj_bounds_the_ciphertext_before_decoding_it(c23):
    obj = c23.shares[0].to_obj()
    box = obj["boxes"][0]
    for extra in (1, 100, 60000):
        bad = {**obj, "boxes": [{**box, "ct": box["ct"] + "00" * extra}, obj["boxes"][1]]}
        with pytest.raises(ValidationError, match="malformed sealed share"):
            DkgShares.from_obj(bad)
    for size in (16, 47):
        bad = {**obj, "boxes": [{**box, "ct": "00" * size}, obj["boxes"][1]]}
        with pytest.raises(ValidationError, match="exactly 48 bytes"):
            DkgShares.from_obj(bad)


def test_decoding_shares_does_not_imply_validity(c23, other23):
    decoded = DkgShares.from_obj(other23.shares[0].to_obj())
    assert not verify_shares_msg(c23.eid, c23.keys, decoded)


def test_complaint_encode_decode_round_trip(c23):
    complaint = make_complaint(c23.eid, 2, 1, c23.transport_secrets[1], c23.box(1, 2))
    obj = complaint.to_obj()
    assert set(obj) == {"complainer", "dealer", "proof", "shared"}
    assert (obj["complainer"], obj["dealer"], obj["shared"]) == (2, 1, complaint.shared.to_hex())
    decoded = DkgComplaint.from_obj(canonical_loads(canonical_bytes(obj)))
    assert decoded == complaint
    assert canonical_bytes(decoded.to_obj()) == canonical_bytes(obj)
    assert c23.judge(decoded) == "complainer"


def _complaint_mutations(obj):
    proof = obj["proof"]
    yield "none", None
    yield "a list", [obj]
    for key in ("complainer", "dealer", "proof", "shared"):
        yield f"missing {key}", {k: v for k, v in obj.items() if k != key}
    yield "extra key", {**obj, "extra": 1}
    for bad in (0, 256, -1, True, "2", 2.0, None):
        yield f"complainer {bad!r}", {**obj, "complainer": bad}
        yield f"dealer {bad!r}", {**obj, "dealer": bad}
    yield "complains about itself", {**obj, "complainer": obj["dealer"]}
    yield "shared upper case", {**obj, "shared": obj["shared"].upper()}
    yield "shared short", {**obj, "shared": obj["shared"][:-2]}
    yield "shared off curve", {**obj, "shared": "02" + "00" * 31 + "05"}
    yield "shared bad prefix", {**obj, "shared": "00" + obj["shared"][2:]}
    yield "shared bytes", {**obj, "shared": bytes.fromhex(obj["shared"])}
    yield "shared none", {**obj, "shared": None}
    yield "proof none", {**obj, "proof": None}
    yield "proof a list", {**obj, "proof": [proof["c"], proof["s"]]}
    yield "proof missing c", {**obj, "proof": {"s": proof["s"]}}
    yield "proof extra", {**obj, "proof": {**proof, "x": proof["c"]}}
    yield "proof too large", {**obj, "proof": {**proof, "s": "ff" * 32}}
    yield "proof short", {**obj, "proof": {**proof, "c": proof["c"][2:]}}
    yield "proof an int", {**obj, "proof": {**proof, "c": 1}}


def test_complaint_from_obj_is_strict(c23):
    complaint = make_complaint(c23.eid, 2, 1, c23.transport_secrets[1], c23.box(1, 2))
    obj = complaint.to_obj()
    seen = 0
    for name, bad in _complaint_mutations(obj):
        try:
            DkgComplaint.from_obj(bad)
        except ValidationError:
            seen += 1
        else:
            pytest.fail(f"from_obj accepted: {name}")
    assert seen >= 30
    assert DkgComplaint.from_obj(obj) == complaint


def test_to_obj_refuses_what_has_no_encoding(c23):
    complaint = make_complaint(c23.eid, 2, 1, c23.transport_secrets[1], c23.box(1, 2))
    with pytest.raises(CryptoError):
        replace(complaint, shared=INFINITY).to_obj()
    with pytest.raises(CryptoError):
        replace(complaint, proof=SigmaProof(N, 0)).to_obj()


def test_every_error_is_a_medivote_error():
    assert issubclass(ValidationError, MediVoteError) and issubclass(EncodingError, MediVoteError)
    assert issubclass(CryptoError, MediVoteError)
    assert not issubclass(ValidationError, CryptoError)
