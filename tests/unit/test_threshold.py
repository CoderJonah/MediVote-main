import itertools
from dataclasses import FrozenInstanceError, replace

import pytest

from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto import shamir, threshold
from medivote.crypto.group import G, INFINITY, N, hash_to_point, multi_mul, random_scalar
from medivote.crypto.sigma import SigmaProof, schnorr_prove
from medivote.crypto.threshold import (
    MAX_TRUSTEES,
    DkgCommitment,
    DkgDealer,
    DkgParams,
    PartialDecryption,
    combine_partials,
    final_share,
    joint_public_key,
    partial_decrypt,
    run_local_dkg,
    verification_key,
    verify_commitment,
    verify_partial,
    verify_share,
)
from medivote.errors import CryptoError

CTX = b"election-7/attempt-1"
DEC = b"election-7/tally/ciphertext-3"
H = hash_to_point("test/threshold")
H2 = hash_to_point("test/threshold/other")
NOT_INTS = [True, "1", 1.0, None]


class Ceremony:
    """An honest ceremony run step by step through the public API, secrets kept for checking."""

    def __init__(self, t: int, n: int, context: bytes = CTX) -> None:
        self.t, self.n = t, n
        self.params = DkgParams(t, n, context)
        self.indices = list(range(1, n + 1))
        self.polynomials = [[random_scalar() for _ in range(t)] for _ in self.indices]
        self.dealers = [DkgDealer(self.params, i, p) for i, p in zip(self.indices, self.polynomials)]
        self.commitments = [dealer.commitment for dealer in self.dealers]
        self.shares = [final_share([d.share_for(j) for d in self.dealers]) for j in self.indices]
        self.joint = joint_public_key(self.commitments)
        self.keys = [verification_key(self.commitments, j) for j in self.indices]
        self.secret = sum(p[0] for p in self.polynomials) % N

    def partials(self, base, context=DEC):
        return [partial_decrypt(i, s, base, context) for i, s in zip(self.indices, self.shares)]


@pytest.fixture(scope="module", params=[(1, 1), (2, 3), (3, 5)], ids=lambda p: f"{p[0]}-of-{p[1]}")
def ceremony(request):
    return Ceremony(*request.param)


@pytest.fixture(scope="module")
def c23():
    return Ceremony(2, 3)


@pytest.fixture(scope="module")
def c35():
    return Ceremony(3, 5)


def _forged_params(t, n, context):
    """A DkgParams object that skipped its own validation."""
    params = object.__new__(DkgParams)
    for name, value in (("threshold", t), ("n", n), ("context", context)):
        object.__setattr__(params, name, value)
    return params


def _forge(params, index, scalars):
    """What a cheating dealer who knows its coefficients can publish: any index, any length,
    with a proof of knowledge that is valid for exactly what it hashes."""
    points = tuple(G * a for a in scalars)
    proof = schnorr_prove(scalars[0], threshold._pok_context(params, index, points))
    return DkgCommitment(index, points, proof)


# -- parameters ---------------------------------------------------------------


def test_params_accept_the_documented_range():
    assert MAX_TRUSTEES == 255
    for t, n in [(1, 1), (1, 255), (255, 255), (2, 3)]:
        params = DkgParams(t, n, b"")
        assert (params.threshold, params.n, params.context) == (t, n, b"")
    with pytest.raises(FrozenInstanceError):
        DkgParams(2, 3, CTX).threshold = 1  # type: ignore[misc]


@pytest.mark.parametrize(
    "t,n,context",
    [
        (0, 1, CTX),
        (2, 1, CTX),
        (1, 0, CTX),
        (-1, 3, CTX),
        (1, 256, CTX),
        (256, 256, CTX),
        (True, 1, CTX),
        (1, True, CTX),
        ("1", 1, CTX),
        (1, "1", CTX),
        (1.0, 1, CTX),
        (1, 1, "ctx"),
        (1, 1, None),
        (1, 1, bytearray(b"ctx")),
    ],
)
def test_params_rejections(t, n, context):
    with pytest.raises(CryptoError):
        DkgParams(t, n, context)


# -- dealer -------------------------------------------------------------------


def test_dealer_commits_to_its_polynomial():
    params = DkgParams(3, 5, CTX)
    polynomial = [random_scalar() for _ in range(3)]
    dealer = DkgDealer(params, 4, polynomial)
    commitment = dealer.commitment
    assert commitment.index == 4
    assert commitment.coefficients == tuple(G * a for a in polynomial)
    assert dealer.commitment is commitment  # one proof, not a new one per access
    assert verify_commitment(params, commitment)
    shares = [dealer.share_for(j) for j in range(1, 6)]
    assert shares == [shamir.eval_polynomial(polynomial, j) for j in range(1, 6)]
    assert shamir.combine([(2, shares[1]), (4, shares[3]), (5, shares[4])]) == polynomial[0]
    assert DkgDealer(params, 4, tuple(polynomial)).commitment.coefficients == commitment.coefficients
    text = repr(dealer)
    assert all(format(a, "x") not in text and str(a) not in text for a in polynomial)


def test_dealer_draws_fresh_coefficients_from_the_csprng(monkeypatch):
    params = DkgParams(2, 3, CTX)
    first, second = DkgDealer(params, 1).commitment, DkgDealer(params, 1).commitment
    assert len(first.coefficients) == 2
    assert not set(first.coefficients) & set(second.coefficients)
    drawn = iter([11, 22])
    monkeypatch.setattr(threshold, "random_scalar", lambda: next(drawn))
    assert DkgDealer(params, 1).commitment.coefficients == (G * 11, G * 22)


def test_dealer_rejections():
    params = DkgParams(2, 3, CTX)
    for index in [0, 4, -1, 256] + NOT_INTS:
        with pytest.raises(CryptoError):
            DkgDealer(params, index)
    bad_polynomials = [
        [], [1], [1, 2, 3], [0, 2], [1, 0], [N, 2], [1, N], [-1, 2], [True, 2], [1, "2"],
        [1, 2.0], "12", {1, 2}, {1: 1, 2: 2},
    ]
    for coefficients in bad_polynomials:
        with pytest.raises(CryptoError):
            DkgDealer(params, 1, coefficients)
    for bad_params in [None, (2, 3, CTX), _forged_params(3, 2, CTX), _forged_params(2, 3, "ctx")]:
        with pytest.raises(CryptoError):
            DkgDealer(bad_params, 1)
    dealer = DkgDealer(params, 1)
    for recipient in [0, 4, -1, 256] + NOT_INTS:
        with pytest.raises(CryptoError):
            dealer.share_for(recipient)


# -- commitments and the proof of knowledge -----------------------------------


def test_honest_commitments_verify(ceremony):
    assert all(verify_commitment(ceremony.params, c) for c in ceremony.commitments)
    assert all(len(c.coefficients) == ceremony.t for c in ceremony.commitments)


def test_commitment_verification_rejects_every_alteration(c23):
    params, commitment = c23.params, c23.commitments[0]
    assert verify_commitment(params, commitment)
    # another ceremony, or the same ceremony with other parameters
    assert not verify_commitment(DkgParams(2, 3, b"election-7/attempt-2"), commitment)
    assert not verify_commitment(DkgParams(2, 3, b""), commitment)
    assert not verify_commitment(DkgParams(2, 4, CTX), commitment)
    assert not verify_commitment(DkgParams(3, 3, CTX), commitment)
    assert not verify_commitment(DkgParams(1, 3, CTX), commitment)
    # another dealer replaying it under its own index
    assert not verify_commitment(params, replace(commitment, index=2))
    assert not verify_commitment(params, replace(commitment, index=3))
    # any coefficient, not only the one the proof is about
    for k in range(2):
        altered = list(commitment.coefficients)
        altered[k] = altered[k] + G
        assert not verify_commitment(params, replace(commitment, coefficients=tuple(altered)))
    assert not verify_commitment(params, replace(commitment, coefficients=commitment.coefficients[::-1]))
    # the proof
    proof = commitment.proof
    bad_proofs = [
        SigmaProof((proof.c + 1) % N, proof.s),
        SigmaProof(proof.c, (proof.s + 1) % N),
        SigmaProof(proof.s, proof.c),
        SigmaProof(proof.c + N, proof.s),
        SigmaProof(proof.c, proof.s + N),
        SigmaProof(0, 0),
        c23.commitments[1].proof,
    ]
    for bad in bad_proofs:
        assert not verify_commitment(params, replace(commitment, proof=bad))


def test_commitment_index_must_be_a_trustee_of_this_ceremony(c23):
    polynomial = [random_scalar(), random_scalar()]
    assert verify_commitment(c23.params, _forge(c23.params, 3, polynomial))
    assert not verify_commitment(c23.params, _forge(c23.params, 4, polynomial))


def test_wrong_degree_commitments_are_rejected(c23):
    params = c23.params  # 2 of 3
    polynomial = [random_scalar() for _ in range(3)]
    assert verify_commitment(params, _forge(params, 1, polynomial[:2]))
    longer = _forge(params, 1, polynomial)  # would quietly need three trustees to decrypt
    shorter = _forge(params, 1, polynomial[:1])  # hands its secret to every trustee
    assert not verify_commitment(params, longer)
    assert not verify_commitment(params, shorter)
    for bad in (longer, shorter):
        mixed = [bad] + c23.commitments[1:]
        with pytest.raises(CryptoError):
            joint_public_key(mixed)
        with pytest.raises(CryptoError):
            verification_key(mixed, 1)
    # more coefficients than there are trustees is never a ceremony
    lone = _forge(DkgParams(1, 1, CTX), 1, polynomial[:2])
    with pytest.raises(CryptoError):
        joint_public_key([lone])
    with pytest.raises(CryptoError):
        verification_key([lone], 1)
    # an honest commitment made for other parameters verifies under those only
    other_params = DkgParams(3, 3, CTX)
    other = DkgDealer(other_params, 1).commitment
    assert verify_commitment(other_params, other) and not verify_commitment(params, other)


def test_rogue_key_attack_is_stopped_by_the_proof_of_knowledge():
    params = DkgParams(2, 3, CTX)
    honest = [DkgDealer(params, 1).commitment, DkgDealer(params, 2).commitment]
    x = random_scalar()
    target = G * x  # the key the attacker wants everybody to encrypt to
    rogue_c0 = target - honest[0].coefficients[0] - honest[1].coefficients[0]
    points = (rogue_c0, G * random_scalar())
    context = threshold._pok_context(params, 3, points)
    attempts = [
        schnorr_prove(x, context),  # knowledge of log(target), which is not log(C_0)
        schnorr_prove(random_scalar(), context),
        honest[0].proof,  # replay of an honest dealer's proof
        DkgDealer(params, 3).commitment.proof,  # a valid proof for another commitment
        SigmaProof(0, 0),
        SigmaProof(1, 1),
    ]
    for proof in attempts:
        assert not verify_commitment(params, DkgCommitment(3, points, proof))
    # Why the check is not optional: without it the "joint" key is the attacker's own.
    rogue = DkgCommitment(3, points, attempts[0])
    assert joint_public_key(honest + [rogue]) == target


# -- Feldman share check ------------------------------------------------------


def test_feldman_check_accepts_honest_shares_and_rejects_one_off(ceremony):
    for dealer in ceremony.dealers:
        for recipient in ceremony.indices:
            share = dealer.share_for(recipient)
            assert verify_share(dealer.commitment, recipient, share)
            assert not verify_share(dealer.commitment, recipient, (share + 1) % N)
            assert not verify_share(dealer.commitment, recipient, (share - 1) % N)


def test_feldman_check_rejections(c23):
    dealer, other = c23.dealers[0], c23.dealers[1]
    commitment = dealer.commitment
    share = dealer.share_for(2)
    assert verify_share(commitment, 2, share)
    assert not verify_share(commitment, 1, share)  # a share meant for somebody else
    assert not verify_share(commitment, 3, share)
    assert not verify_share(other.commitment, 2, share)  # or dealt by somebody else
    assert not verify_share(commitment, 2, share + N)  # the same value, not reduced
    assert not verify_share(commitment, 2, share - N)
    for bad_share in NOT_INTS:
        assert not verify_share(commitment, 2, bad_share)
    # index 0 would check the dealer's secret itself against C_0
    assert not verify_share(commitment, 0, c23.polynomials[0][0])
    assert not verify_share(commitment, True, dealer.share_for(1))
    assert not verify_share(commitment, 1.0, dealer.share_for(1))
    for bad_recipient in [256, -2, "2", None]:
        assert not verify_share(commitment, bad_recipient, share)
    for k in range(2):
        altered = list(commitment.coefficients)
        altered[k] = altered[k] + G
        assert not verify_share(replace(commitment, coefficients=tuple(altered)), 2, share)


def test_feldman_check_with_a_zero_share():
    # A polynomial may have a root at a trustee's index; zero is then the right share.
    params = DkgParams(2, 3, CTX)
    a0 = random_scalar()
    dealer = DkgDealer(params, 1, [a0, (-a0 * pow(2, -1, N)) % N])
    assert dealer.share_for(2) == 0
    assert verify_share(dealer.commitment, 2, 0)
    assert not verify_share(dealer.commitment, 1, 0)
    assert not verify_share(dealer.commitment, 2, N)


def test_feldman_check_bounds_the_number_of_coefficients():
    scalars = [random_scalar(), random_scalar()] + [1] * 254
    points = (G * scalars[0], G * scalars[1]) + (G,) * 254

    def on_polynomial(count):
        return sum(a * pow(2, k, N) for k, a in enumerate(scalars[:count])) % N

    # 256 coefficients: the share really is on the committed polynomial, and is still refused
    share = on_polynomial(256)
    assert G * share == multi_mul((pow(2, k, N), point) for k, point in enumerate(points))
    assert verify_share(DkgCommitment(1, points, SigmaProof(1, 1)), 2, share) is False
    # 255 is the documented maximum
    assert verify_share(DkgCommitment(1, points[:255], SigmaProof(1, 1)), 2, on_polynomial(255))
    # no coefficients at all: the empty sum is the identity, which a zero share would "match"
    assert verify_share(DkgCommitment(1, (), SigmaProof(1, 1)), 2, 0) is False


def test_feldman_check_with_powers_that_wrap_modulo_the_group_order():
    params = DkgParams(40, 255, CTX)
    assert 255**39 > N
    dealer = DkgDealer(params, 255)
    commitment = dealer.commitment
    assert verify_commitment(params, commitment)
    for recipient in (2, 255):
        assert verify_share(commitment, recipient, dealer.share_for(recipient))
    assert not verify_share(commitment, 255, (dealer.share_for(255) + 1) % N)
    assert not verify_share(commitment, 254, dealer.share_for(255))


# -- joint key, verification keys, final shares -------------------------------


def test_joint_key_is_the_sum_of_the_constant_terms_times_g(ceremony):
    assert ceremony.joint == G * ceremony.secret
    assert not ceremony.joint.is_infinity
    assert joint_public_key(tuple(reversed(ceremony.commitments))) == ceremony.joint


def test_verification_key_of_each_trustee_is_its_final_share_times_g(ceremony):
    for index, share, key in zip(ceremony.indices, ceremony.shares, ceremony.keys):
        assert key == G * share
        received = [dealer.share_for(index) for dealer in ceremony.dealers]
        assert share == sum(received) % N
    assert len(set(ceremony.keys)) == ceremony.n
    reordered = list(reversed(ceremony.commitments))
    assert [verification_key(reordered, j) for j in ceremony.indices] == ceremony.keys


def test_final_shares_are_a_sharing_of_the_joint_secret(ceremony):
    indexed = list(zip(ceremony.indices, ceremony.shares))
    for subset in itertools.combinations(indexed, ceremony.t):
        assert shamir.combine(list(subset)) == ceremony.secret
    for subset in itertools.combinations(indexed, ceremony.t - 1):
        if subset:
            assert shamir.combine(list(subset)) != ceremony.secret


def test_joint_key_needs_exactly_one_commitment_per_dealer(c35):
    commitments = c35.commitments
    for missing in range(4):  # any dealer but the last is missing
        with pytest.raises(CryptoError):
            joint_public_key(commitments[:missing] + commitments[missing + 1 :])
    bad_sets = [
        [],
        None,
        commitments[0],
        iter(commitments),
        {c.index: c for c in commitments},
        commitments + [commitments[0]],
        commitments[:-1] + [commitments[0]],
        commitments[:-1] + [replace(commitments[-1], index=6)],
        commitments[:-1] + [None],
        commitments[:-1] + [commitments[-1].to_obj()],
        commitments[:-1] + [replace(commitments[-1], index=True)],
        commitments[:-1] + [replace(commitments[-1], coefficients=list(commitments[-1].coefficients))],
        commitments[:-1]
        + [replace(commitments[-1], coefficients=commitments[-1].coefficients[:2] + (INFINITY,))],
        commitments[:-1] + [replace(commitments[-1], proof=None)],
        [replace(c, coefficients=()) for c in commitments],
        commitments * 60,
    ]
    for bad in bad_sets:
        with pytest.raises(CryptoError):
            joint_public_key(bad)
        with pytest.raises(CryptoError):
            verification_key(bad, 1)
    # Known limit of a signature without the parameters: n is the number of
    # commitments, so a ceremony cut short after dealer 4 looks like a 4-dealer
    # ceremony.  The caller must compare the count with the ceremony's n.
    assert joint_public_key(commitments[:-1]) != c35.joint


def test_verification_key_index_must_be_a_trustee(c23):
    for index in [0, 4, -1, 256] + NOT_INTS:
        with pytest.raises(CryptoError):
            verification_key(c23.commitments, index)


def test_degenerate_ceremonies_are_rejected():
    params = DkgParams(2, 2, CTX)
    a0, a1, b0, b1 = (random_scalar() for _ in range(4))
    first = DkgDealer(params, 1, [a0, a1])

    def ceremony_with(second_polynomial):
        second = DkgDealer(params, 2, second_polynomial)
        commitments = [first.commitment, second.commitment]
        assert all(verify_commitment(params, c) for c in commitments)
        return second, commitments

    # constant terms cancel: the joint secret would be zero
    _, zero_key = ceremony_with([N - a0, b1])
    with pytest.raises(CryptoError):
        joint_public_key(zero_key)
    with pytest.raises(CryptoError):
        verification_key(zero_key, 1)
    # top coefficients cancel: the joint polynomial has a lower degree than declared
    _, low_degree = ceremony_with([b0, N - a1])
    with pytest.raises(CryptoError):
        joint_public_key(low_degree)
    with pytest.raises(CryptoError):
        verification_key(low_degree, 2)
    # trustee 1's final share is zero: no usable verification key, no usable share
    second, flat = ceremony_with([b0, (-(a0 + a1 + b0)) % N])
    assert joint_public_key(flat) == G * (a0 + b0)
    assert not verification_key(flat, 2).is_infinity
    with pytest.raises(CryptoError):
        verification_key(flat, 1)
    with pytest.raises(CryptoError):
        final_share([first.share_for(1), second.share_for(1)])


def test_final_share():
    assert final_share([5]) == 5
    assert final_share((3, 4)) == 7
    assert final_share([N - 1, 2]) == 1
    assert final_share([0, 9]) == 9
    bad_inputs = [[], None, "12", {1, 2}, [N], [-1], [True], ["1"], [1.0], [1] * 256, [5, N - 5], [0]]
    for bad in bad_inputs:
        with pytest.raises(CryptoError):
            final_share(bad)


@pytest.mark.parametrize("t,n", [(1, 1), (2, 3), (3, 5)])
def test_run_local_dkg(t, n):
    params = DkgParams(t, n, CTX)
    joint, shares, keys, commitments = run_local_dkg(params)
    assert len(shares) == len(keys) == len(commitments) == n
    assert [c.index for c in commitments] == list(range(1, n + 1))
    assert all(verify_commitment(params, c) for c in commitments)
    assert not joint.is_infinity and joint == joint_public_key(commitments)
    assert keys == [verification_key(commitments, j) for j in range(1, n + 1)]
    assert keys == [G * share for share in shares]
    indexed = list(zip(range(1, n + 1), shares))
    for subset in itertools.combinations(indexed, t):
        assert G * shamir.combine(list(subset)) == joint
    for subset in itertools.combinations(indexed, t - 1):
        if subset:
            assert G * shamir.combine(list(subset)) != joint


def test_run_local_dkg_is_fresh_each_time_and_checks_its_parameters():
    params = DkgParams(2, 2, CTX)
    assert run_local_dkg(params)[0] != run_local_dkg(params)[0]
    for bad in [None, (2, 2, CTX), _forged_params(3, 2, CTX)]:
        with pytest.raises(CryptoError):
            run_local_dkg(bad)


def test_run_local_dkg_really_checks_commitments_and_shares(monkeypatch):
    params = DkgParams(2, 3, CTX)
    honest_share_for = DkgDealer.share_for
    with monkeypatch.context() as patch:
        patch.setattr(DkgDealer, "share_for", lambda self, j: (honest_share_for(self, j) + 1) % N)
        with pytest.raises(CryptoError):
            run_local_dkg(params)
    with monkeypatch.context() as patch:
        patch.setattr(threshold, "schnorr_prove", lambda secret, context: SigmaProof(1, 1))
        with pytest.raises(CryptoError):
            run_local_dkg(params)
    assert len(run_local_dkg(params)[1]) == 3


# -- partial decryption -------------------------------------------------------


def test_partial_decryption_proofs_verify(ceremony):
    for partial, share, key in zip(ceremony.partials(H), ceremony.shares, ceremony.keys):
        assert partial.point == H * share
        assert verify_partial(key, H, partial, DEC)
    assert [p.index for p in ceremony.partials(H)] == ceremony.indices


def test_partial_verification_rejects_everything_else(c23):
    share, key = c23.shares[0], c23.keys[0]
    partial = partial_decrypt(1, share, H, DEC)
    assert verify_partial(key, H, partial, DEC)
    # wrong key
    for wrong_key in [c23.keys[1], c23.joint, G * random_scalar(), H * share]:
        assert not verify_partial(wrong_key, H, partial, DEC)
    # wrong base
    for wrong_base in [H2, G, -H, partial.point]:
        assert not verify_partial(key, wrong_base, partial, DEC)
    # wrong context
    for wrong_context in [b"", DEC + b"x", DEC[:-1], CTX]:
        assert not verify_partial(key, H, partial, wrong_context)
    # altered point
    other_point = partial_decrypt(2, c23.shares[1], H, DEC).point
    for point in [partial.point + G, -partial.point, H * (share + 1), H, other_point]:
        assert not verify_partial(key, H, replace(partial, point=point), DEC)
    # altered index: the proof is bound to the trustee it names
    for index in (2, 3):
        assert not verify_partial(key, H, replace(partial, index=index), DEC)
    # altered proof
    proof = partial.proof
    bad_proofs = [
        SigmaProof((proof.c + 1) % N, proof.s),
        SigmaProof(proof.c, (proof.s + 1) % N),
        SigmaProof(proof.s, proof.c),
        SigmaProof(proof.c + N, proof.s),
        SigmaProof(0, 0),
        partial_decrypt(1, share, H2, DEC).proof,
        partial_decrypt(1, share, H, CTX).proof,
    ]
    for bad in bad_proofs:
        assert not verify_partial(key, H, replace(partial, proof=bad), DEC)


def test_partial_must_be_checked_against_the_key_of_the_index_it_names(c23):
    # Trustee 2 labels its own, correctly computed, work as trustee 1's.
    mislabelled = partial_decrypt(1, c23.shares[1], H, DEC)
    assert not verify_partial(c23.keys[0], H, mislabelled, DEC)  # key looked up by partial.index
    # Checking against the deliverer's key instead would pass, and poison the result.
    assert verify_partial(c23.keys[1], H, mislabelled, DEC)
    honest = partial_decrypt(3, c23.shares[2], H, DEC)
    assert combine_partials([mislabelled, honest], 2) != H * c23.secret


def test_partial_decrypt_is_randomised_and_accepts_bytearray_context():
    share = random_scalar()
    first, second = partial_decrypt(1, share, H, DEC), partial_decrypt(1, share, H, DEC)
    assert first.point == second.point and first.proof != second.proof
    partial = partial_decrypt(1, share, H, bytearray(DEC))
    assert verify_partial(G * share, H, partial, DEC)
    assert verify_partial(G * share, H, first, bytearray(DEC))


def test_partial_decrypt_rejections():
    share = random_scalar()
    for index in [0, 256, -1] + NOT_INTS:
        with pytest.raises(CryptoError):
            partial_decrypt(index, share, H, DEC)
    for bad_share in [0, N, N + share, -1] + NOT_INTS:
        with pytest.raises(CryptoError):
            partial_decrypt(1, bad_share, H, DEC)
    for base in [INFINITY, None, H.to_bytes(), H.to_hex()]:
        with pytest.raises(CryptoError):
            partial_decrypt(1, share, base, DEC)
    for context in ["ctx", None, 5]:
        with pytest.raises(CryptoError):
            partial_decrypt(1, share, H, context)


# -- threshold decryption -----------------------------------------------------


def test_threshold_decryption_of_a_hand_built_elgamal_pair(ceremony):
    t = ceremony.t
    message = G * random_scalar()
    r = random_scalar()
    a, b = G * r, message + ceremony.joint * r
    partials = ceremony.partials(a)
    assert all(verify_partial(ceremony.keys[p.index - 1], a, p, DEC) for p in partials)
    for subset in itertools.combinations(partials, t):  # any t trustees
        assert b - combine_partials(list(subset), t) == message
    for subset in itertools.combinations(partials, t - 1):  # t - 1 are not enough
        with pytest.raises(CryptoError):
            combine_partials(list(subset), t)
        if subset:  # and claiming a lower threshold recovers something else
            assert b - combine_partials(list(subset), t - 1) != message
    assert b - combine_partials(partials, t) == message
    assert b - combine_partials(tuple(reversed(partials)), t) == message
    assert combine_partials(partials, t) == ceremony.joint * r  # the sealed-box shared point


def test_combine_uses_exactly_the_first_threshold_partials_by_index(c35):
    expected = H * c35.secret
    partials = c35.partials(H)
    bad_last = replace(partials[4], point=partials[4].point + G)
    assert combine_partials(partials[:4] + [bad_last], 3) == expected
    assert combine_partials([bad_last] + partials[:4], 3) == expected  # wherever it sits
    bad_first = replace(partials[0], point=partials[0].point + G)
    assert combine_partials([bad_first] + partials[1:], 3) != expected
    assert combine_partials([partials[4], partials[3], bad_first, partials[1]], 3) != expected
    assert combine_partials([partials[4], partials[3], partials[1]], 3) == expected


def test_combine_does_not_verify_proofs(c23):
    expected = H * c23.secret
    partials = c23.partials(H)
    unproven = [replace(p, proof=SigmaProof(1, 1)) for p in partials[:2]]
    assert not verify_partial(c23.keys[0], H, unproven[0], DEC)
    assert combine_partials(unproven, 2) == expected  # the contract: callers verify first
    wrong = replace(partials[0], point=H * random_scalar())
    assert not verify_partial(c23.keys[0], H, wrong, DEC)
    assert combine_partials([wrong, partials[1]], 2) != expected  # and this is why they must


def test_combine_partials_rejections(c23):
    partials = c23.partials(H)
    first, second, third = partials
    for bad_threshold in [0, -1, 256] + NOT_INTS:
        with pytest.raises(CryptoError):
            combine_partials(partials, bad_threshold)
    bad_sets = [
        None,
        "pp",
        iter(partials),
        {p.index: p for p in partials},
        [],
        [first],
        [first, first],
        [first, first, second],
        [first, second, replace(third, index=1)],
        [first, second, third, third],  # a duplicate is refused even beyond the first two
        [first, second, third, replace(third, point=third.point + G)],
        [first, replace(second, index=1)],
        [first, None],
        [first, second.to_obj()],
        [first, replace(second, index=0)],
        [first, replace(second, index=256)],
        [first, replace(second, index=True)],
        [first, replace(second, index="2")],
        [first, replace(second, point=INFINITY)],
        [first, second, replace(third, point=INFINITY)],
        [first, replace(second, point=None)],
        [first, replace(second, point=second.point.to_hex())],
        partials * 100,
        # 2*H - 2*H: a combination that cancels is never a decryption
        [replace(first, point=H), replace(second, point=H * 2)],
    ]
    for bad in bad_sets:
        with pytest.raises(CryptoError):
            combine_partials(bad, 2)


# -- encoding -----------------------------------------------------------------


def test_commitment_encoding_round_trip(ceremony):
    for commitment in ceremony.commitments:
        obj = commitment.to_obj()
        assert set(obj) == {"coefficients", "index", "proof"}
        assert obj["index"] == commitment.index and isinstance(obj["coefficients"], list)
        assert all(isinstance(h, str) and len(h) == 66 for h in obj["coefficients"])
        wire = canonical_bytes(obj)
        decoded = DkgCommitment.from_obj(canonical_loads(wire))
        assert decoded == commitment and isinstance(decoded.coefficients, tuple)
        assert verify_commitment(ceremony.params, decoded)
        assert canonical_bytes(decoded.to_obj()) == wire


def test_commitment_decoding_is_strict(c23):
    obj = c23.commitments[0].to_obj()
    hexes, proof = obj["coefficients"], obj["proof"]
    assert DkgCommitment.from_obj(obj) == c23.commitments[0]
    without = lambda key: {k: v for k, v in obj.items() if k != key}  # noqa: E731
    bad_objects = [
        None, [], "x", 7, list(obj.items()),
        without("index"), without("coefficients"), without("proof"),
        {**obj, "extra": 1}, {**without("index"), "Index": 1},
        {**obj, "index": True}, {**obj, "index": "1"}, {**obj, "index": 1.0},
        {**obj, "index": None}, {**obj, "index": 0}, {**obj, "index": -1}, {**obj, "index": 256},
        {**obj, "coefficients": tuple(hexes)}, {**obj, "coefficients": "".join(hexes)},
        {**obj, "coefficients": {}}, {**obj, "coefficients": []}, {**obj, "coefficients": None},
        {**obj, "coefficients": hexes * 128},
        {**obj, "coefficients": [hexes[0].upper(), hexes[1]]},
        {**obj, "coefficients": [hexes[0][:-2], hexes[1]]},
        {**obj, "coefficients": [hexes[0] + "00", hexes[1]]},
        {**obj, "coefficients": ["04" + hexes[0][2:], hexes[1]]},
        {**obj, "coefficients": ["02" + "00" * 31 + "05", hexes[1]]},  # x = 5 is not on the curve
        {**obj, "coefficients": ["00" * 33, hexes[1]]},
        {**obj, "coefficients": [hexes[0], 5]},
        {**obj, "coefficients": [hexes[0], None]},
        {**obj, "coefficients": [hexes[0], bytes.fromhex(hexes[1])]},
        {**obj, "coefficients": [hexes[0], [hexes[1]]]},
        {**obj, "proof": None}, {**obj, "proof": {}}, {**obj, "proof": [proof["c"], proof["s"]]},
        {**obj, "proof": {"c": proof["c"]}}, {**obj, "proof": {**proof, "x": "00"}},
        {**obj, "proof": {"c": proof["c"].upper(), "s": proof["s"]}},
        {**obj, "proof": {"c": "ff" * 32, "s": proof["s"]}},
        {**obj, "proof": {"c": proof["c"], "s": 5}},
        {**obj, "proof": {"c": proof["c"], "s": proof["s"][:-2]}},
    ]
    for bad in bad_objects:
        with pytest.raises(CryptoError):
            DkgCommitment.from_obj(bad)
    # 255 coefficients is the documented maximum and still decodes
    assert len(DkgCommitment.from_obj({**obj, "coefficients": [hexes[0]] * 255}).coefficients) == 255


def test_partial_encoding_round_trip(ceremony):
    for partial, key in zip(ceremony.partials(H), ceremony.keys):
        obj = partial.to_obj()
        assert set(obj) == {"index", "point", "proof"} and obj["index"] == partial.index
        wire = canonical_bytes(obj)
        decoded = PartialDecryption.from_obj(canonical_loads(wire))
        assert decoded == partial and verify_partial(key, H, decoded, DEC)
        assert canonical_bytes(decoded.to_obj()) == wire


def test_partial_decoding_is_strict(c23):
    partial = partial_decrypt(1, c23.shares[0], H, DEC)
    obj = partial.to_obj()
    point, proof = obj["point"], obj["proof"]
    assert PartialDecryption.from_obj(obj) == partial
    without = lambda key: {k: v for k, v in obj.items() if k != key}  # noqa: E731
    bad_objects = [
        None, [], "x", 7, list(obj.items()),
        without("index"), without("point"), without("proof"),
        {**obj, "extra": 1}, {**without("point"), "Point": point},
        {**obj, "index": True}, {**obj, "index": "1"}, {**obj, "index": 1.0},
        {**obj, "index": None}, {**obj, "index": 0}, {**obj, "index": -1}, {**obj, "index": 256},
        {**obj, "point": point.upper()}, {**obj, "point": point[:-2]}, {**obj, "point": point + "00"},
        {**obj, "point": "04" + point[2:]}, {**obj, "point": "02" + "00" * 31 + "05"},
        {**obj, "point": "00" * 33}, {**obj, "point": 5}, {**obj, "point": None},
        {**obj, "point": [point]}, {**obj, "point": bytes.fromhex(point)},
        {**obj, "proof": None}, {**obj, "proof": {}}, {**obj, "proof": [proof["c"], proof["s"]]},
        {**obj, "proof": {"s": proof["s"]}}, {**obj, "proof": {**proof, "x": "00"}},
        {**obj, "proof": {"c": proof["c"], "s": proof["s"].upper()}},
        {**obj, "proof": {"c": proof["c"], "s": "ff" * 32}},
        {**obj, "proof": {"c": 5, "s": proof["s"]}},
    ]
    for bad in bad_objects:
        with pytest.raises(CryptoError):
            PartialDecryption.from_obj(bad)


def test_the_identity_has_no_encoding(c23):
    commitment = c23.commitments[0]
    with pytest.raises(CryptoError):
        replace(commitment, coefficients=(commitment.coefficients[0], INFINITY)).to_obj()
    with pytest.raises(CryptoError):
        PartialDecryption(1, INFINITY, SigmaProof(1, 1)).to_obj()


# -- hostile input never makes a verifier raise --------------------------------


def test_verifiers_return_false_on_malformed_commitments(c23):
    good = c23.commitments[0]
    c0, c1 = good.coefficients
    share = c23.dealers[0].share_for(2)
    assert verify_commitment(c23.params, good) and verify_share(good, 2, share)
    malformed = [
        None, "x", 5, good.to_obj(),
        replace(good, index=0), replace(good, index=-1), replace(good, index=256),
        replace(good, index=True), replace(good, index="1"), replace(good, index=1.0),
        replace(good, index=None),
        replace(good, coefficients=()), replace(good, coefficients=None),
        replace(good, coefficients=[c0, c1]),
        replace(good, coefficients=(c0, INFINITY)), replace(good, coefficients=(INFINITY, c1)),
        replace(good, coefficients=(c0, None)), replace(good, coefficients=(c0, c1.to_hex())),
        replace(good, coefficients=good.coefficients * 200),
        replace(good, proof=None), replace(good, proof=(good.proof.c, good.proof.s)),
        replace(good, proof=SigmaProof(N, 1)), replace(good, proof=SigmaProof(1, N)),
        replace(good, proof=SigmaProof(-1, 1)), replace(good, proof=SigmaProof(1, -1)),
        replace(good, proof=SigmaProof("1", 1)), replace(good, proof=SigmaProof(True, 1)),
        replace(good, proof=SigmaProof(1, True)), replace(good, proof=SigmaProof(1.0, 1)),
    ]
    for bad in malformed:
        assert verify_commitment(c23.params, bad) is False
        assert verify_share(bad, 2, share) is False
    bad_params = [
        None, (2, 3, CTX), _forged_params(3, 2, CTX), _forged_params(0, 3, CTX),
        _forged_params(2, 256, CTX), _forged_params(True, 3, CTX), _forged_params(2, 3, "ctx"),
        _forged_params(2, 3, None),
    ]
    for params in bad_params:
        assert verify_commitment(params, good) is False


def test_verify_partial_returns_false_on_malformed_input(c23):
    key = c23.keys[0]
    good = partial_decrypt(1, c23.shares[0], H, DEC)
    assert verify_partial(key, H, good, DEC)
    malformed = [
        None, "x", good.to_obj(),
        replace(good, index=0), replace(good, index=256), replace(good, index=-1),
        replace(good, index=True), replace(good, index="1"), replace(good, index=None),
        replace(good, point=INFINITY), replace(good, point=None),
        replace(good, point=good.point.to_hex()),
        replace(good, proof=None), replace(good, proof=SigmaProof(N, 1)),
        replace(good, proof=SigmaProof(1, -1)), replace(good, proof=SigmaProof(True, 1)),
        replace(good, proof=SigmaProof(1, True)), replace(good, proof=SigmaProof(1, "1")),
    ]
    for bad in malformed:
        assert verify_partial(key, H, bad, DEC) is False
    assert verify_partial(INFINITY, H, good, DEC) is False
    assert verify_partial(None, H, good, DEC) is False
    assert verify_partial(key.to_hex(), H, good, DEC) is False
    assert verify_partial(key, INFINITY, good, DEC) is False
    assert verify_partial(key, None, good, DEC) is False
    assert verify_partial(key, H, good, "ctx") is False
    assert verify_partial(key, H, good, None) is False


# -- larger sizes -------------------------------------------------------------


@pytest.mark.slow
def test_larger_ceremony_end_to_end():
    t, n = 7, 12
    params = DkgParams(t, n, CTX)
    joint, shares, keys, commitments = run_local_dkg(params)
    message, r = G * random_scalar(), random_scalar()
    a, b = G * r, message + joint * r
    partials = [partial_decrypt(i + 1, share, a, DEC) for i, share in enumerate(shares)]
    assert all(verify_partial(keys[p.index - 1], a, p, DEC) for p in partials)
    for chosen in ([0, 1, 2, 3, 4, 5, 6], [5, 6, 7, 8, 9, 10, 11], [0, 2, 4, 6, 8, 10, 11]):
        assert b - combine_partials([partials[i] for i in chosen], t) == message
    with pytest.raises(CryptoError):
        combine_partials(partials[:6], t)
    assert b - combine_partials(partials[:6], 6) != message
    assert joint == joint_public_key([DkgCommitment.from_obj(c.to_obj()) for c in commitments])


@pytest.mark.slow
def test_combine_at_the_maximum_number_of_trustees():
    secret = random_scalar()
    sharing = shamir.split(secret, MAX_TRUSTEES, MAX_TRUSTEES)
    partials = [PartialDecryption(i, H * value, SigmaProof(1, 1)) for i, value in sharing]
    assert combine_partials(partials, MAX_TRUSTEES) == H * secret
    with pytest.raises(CryptoError):
        combine_partials(partials[:-1], MAX_TRUSTEES)
