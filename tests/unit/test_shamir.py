import itertools
import secrets

import pytest

from medivote.crypto import shamir
from medivote.crypto.group import N
from medivote.crypto.shamir import (
    MAX_SHARES,
    combine,
    eval_polynomial,
    lagrange_coefficient,
    split,
)
from medivote.errors import CryptoError

SMALL = [(1, 1), (1, 3), (2, 2), (2, 3), (3, 5), (4, 6), (5, 5)]


def _secret() -> int:
    return secrets.randbelow(N)


def _subsets(shares, size):
    return [list(subset) for subset in itertools.combinations(shares, size)]


# -- eval_polynomial ----------------------------------------------------------


def test_eval_polynomial_known_values():
    assert [eval_polynomial([5, 3, 2], x) for x in range(4)] == [5, 10, 19, 32]
    assert eval_polynomial([7], 123456) == 7
    assert eval_polynomial((7, 1), 2) == 9  # tuples are fine
    assert eval_polynomial([N - 1, 1], 1) == 0  # wraps modulo N
    assert eval_polynomial([0, 0, 1], N - 1) == 1  # (-1)**2
    assert eval_polynomial([0, 0, 0, 1], N - 1) == N - 1  # (-1)**3


def test_eval_polynomial_matches_naive_sum():
    for degree in range(0, 8):
        coefficients = [_secret() for _ in range(degree + 1)]
        for x in [0, 1, 2, 255, _secret()]:
            naive = sum(c * pow(x, k, N) for k, c in enumerate(coefficients)) % N
            assert eval_polynomial(coefficients, x) == naive


@pytest.mark.parametrize(
    "coefficients,x",
    [
        ([], 1),
        ([1] * (MAX_SHARES + 1), 1),
        ([N], 1),
        ([-1], 1),
        ([1, True], 1),
        ([1, "2"], 1),
        ([1, 2.0], 1),
        ({1: 2}, 1),
        ({1, 2}, 1),
        ("12", 1),
        (None, 1),
        ([1, 2], N),
        ([1, 2], -1),
        ([1, 2], True),
        ([1, 2], "1"),
        ([1, 2], 1.0),
    ],
)
def test_eval_polynomial_rejections(coefficients, x):
    with pytest.raises(CryptoError):
        eval_polynomial(coefficients, x)


# -- split / combine ----------------------------------------------------------


@pytest.mark.parametrize("threshold,n", SMALL)
def test_split_shape(threshold, n):
    shares = split(_secret(), threshold, n)
    assert [index for index, _ in shares] == list(range(1, n + 1))
    assert all(isinstance(value, int) and 0 <= value < N for _, value in shares)
    assert all(isinstance(item, tuple) for item in shares)


@pytest.mark.parametrize("threshold,n", SMALL)
def test_every_threshold_subset_reconstructs(threshold, n):
    secret = _secret()
    shares = split(secret, threshold, n)
    for size in range(threshold, n + 1):  # exactly the threshold, and any larger set
        for subset in _subsets(shares, size):
            assert combine(subset) == secret


@pytest.mark.parametrize("threshold,n", [(2, 2), (2, 3), (3, 5), (4, 6), (5, 5)])
def test_fewer_than_threshold_shares_give_a_wrong_value(threshold, n):
    secret = _secret()
    shares = split(secret, threshold, n)
    for size in range(1, threshold):
        for subset in _subsets(shares, size):
            assert combine(subset) != secret


def test_threshold_minus_one_shares_fit_every_possible_secret():
    # Information-theoretic secrecy: for two real shares of a 3-of-5 sharing and
    # ANY candidate secret there is a third share that makes it reconstruct.
    shares = split(_secret(), 3, 5)
    known = shares[:2]
    for candidate in [0, 1, N - 1, _secret(), _secret()]:
        indices = [1, 2, 3]
        partial = sum(lagrange_coefficient(i, indices) * v for i, v in known) % N
        third = (candidate - partial) * pow(lagrange_coefficient(3, indices), -1, N) % N
        assert combine(known + [(3, third)]) == candidate


def test_threshold_one_hands_the_secret_to_everyone():
    secret = _secret()
    assert split(secret, 1, 4) == [(i, secret) for i in range(1, 5)]


@pytest.mark.parametrize("threshold,n", [(2, 3), (3, 5), (4, 6)])
def test_shares_lie_on_one_polynomial_of_degree_below_threshold(threshold, n):
    shares = split(_secret(), threshold, n)
    basis = shares[:threshold]
    indices = [index for index, _ in basis]
    for index, value in shares:
        predicted = sum(lagrange_coefficient(i, indices, at=index) * v for i, v in basis) % N
        assert predicted == value


def test_split_draws_its_polynomial_from_secrets(monkeypatch):
    drawn = iter([11, 22])
    calls = []

    def fake_randbelow(bound):
        calls.append(bound)
        return next(drawn)

    monkeypatch.setattr(shamir.secrets, "randbelow", fake_randbelow)
    shares = split(5, 3, 4)
    assert calls == [N, N]  # threshold - 1 coefficients, uniform over the whole field
    assert shares == [(x, 5 + 11 * x + 22 * x * x) for x in range(1, 5)]


def test_split_is_randomised():
    secret = _secret()
    assert split(secret, 2, 3) != split(secret, 2, 3)


@pytest.mark.parametrize("secret", [0, 1, N - 1])
def test_edge_secrets_round_trip(secret):
    shares = split(secret, 3, 5)
    assert combine(shares[1:4]) == secret
    assert combine(shares) == secret


@pytest.mark.parametrize(
    "secret,threshold,n",
    [
        (N, 1, 1),
        (N + 5, 2, 3),
        (-1, 1, 1),
        (True, 1, 1),
        ("5", 1, 1),
        (5.0, 1, 1),
        (None, 1, 1),
        (5, 0, 3),
        (5, -1, 3),
        (5, 4, 3),
        (5, 1, 0),
        (5, 1, MAX_SHARES + 1),
        (5, MAX_SHARES + 1, MAX_SHARES + 1),
        (5, True, 1),
        (5, 1, True),
        (5, "2", 3),
        (5, 2, "3"),
        (5, 2.0, 3),
    ],
)
def test_split_rejections(secret, threshold, n):
    with pytest.raises(CryptoError):
        split(secret, threshold, n)


def test_combine_ignores_order_and_notices_any_change():
    secret = _secret()
    shares = split(secret, 3, 5)
    chosen = [shares[4], shares[0], shares[2]]
    assert combine(chosen) == combine(sorted(chosen)) == combine(tuple(chosen)) == secret
    index, value = chosen[1]
    assert combine([chosen[0], (index, (value + 1) % N), chosen[2]]) != secret
    # A share relabelled with another index is as wrong as an altered one.
    assert combine([chosen[0], (2, value), chosen[2]]) != secret


@pytest.mark.parametrize(
    "shares",
    [
        [],
        None,
        "shares",
        {(1, 5)},
        [(1, 5), (1, 5)],
        [(1, 5), (1, 6), (2, 7)],
        [(0, 5)],
        [(0, 5), (1, 6)],
        [(-1, 5)],
        [(MAX_SHARES + 1, 5)],
        [(True, 5)],
        [("1", 5)],
        [(1.0, 5)],
        [(1, N)],
        [(1, -1)],
        [(1, True)],
        [(1, "5")],
        [(1, 5.0)],
        [(1, 5, 6)],
        [(1,)],
        [[1, 5]],
        [1, 5],
        [(i % MAX_SHARES + 1, 5) for i in range(MAX_SHARES + 1)],
    ],
)
def test_combine_rejections(shares):
    with pytest.raises(CryptoError):
        combine(shares)


def test_shares_are_additively_homomorphic():
    # What the distributed key generation relies on: adding shares index by
    # index shares the sum of the secrets.
    a, b = _secret(), _secret()
    shares_a, shares_b = split(a, 3, 5), split(b, 3, 5)
    summed = [(i, (va + vb) % N) for (i, va), (_, vb) in zip(shares_a, shares_b)]
    for subset in _subsets(summed, 3):
        assert combine(subset) == (a + b) % N


def test_maximum_size_sharing():
    secret = _secret()
    shares = split(secret, MAX_SHARES, MAX_SHARES)
    assert len(shares) == MAX_SHARES and shares[-1][0] == MAX_SHARES
    assert combine(shares) == secret
    assert combine(shares[:-1]) != secret
    shares = split(secret, 128, MAX_SHARES)
    assert combine(shares[100:228]) == secret
    assert combine(shares[100:227]) != secret


# -- lagrange_coefficient -----------------------------------------------------


def test_lagrange_known_values():
    # f(0) = 2*f(1) - f(2) for a line; f(0) = 3*f(1) - 3*f(2) + f(3) for a parabola.
    assert lagrange_coefficient(1, [1, 2]) == 2
    assert lagrange_coefficient(2, [1, 2]) == N - 1
    assert [lagrange_coefficient(i, [1, 2, 3]) for i in (1, 2, 3)] == [3, N - 3, 1]
    assert lagrange_coefficient(7, [7]) == 1
    assert lagrange_coefficient(2, (3, 2, 1)) == N - 3  # order of the set is irrelevant


def test_lagrange_identities():
    indices = [2, 5, 9, 200, 255]
    for at in [0, 1, 77, N - 1, _secret()]:
        assert sum(lagrange_coefficient(i, indices, at) for i in indices) % N == 1
    for i in indices:
        for j in indices:  # the basis polynomial is 1 at its own index, 0 at the others
            assert lagrange_coefficient(i, indices, at=j) == (1 if i == j else 0)
        assert lagrange_coefficient(i, indices) != 0


def test_lagrange_recovers_a_share_at_another_index():
    shares = split(_secret(), 3, 6)
    basis = shares[:3]
    indices = [i for i, _ in basis]
    rebuilt = sum(lagrange_coefficient(i, indices, at=6) * v for i, v in basis) % N
    assert rebuilt == shares[5][1]


@pytest.mark.parametrize(
    "index,indices,at",
    [
        (1, [], 0),
        (1, None, 0),
        (1, "12", 0),
        (1, {1, 2}, 0),
        (3, [1, 2], 0),
        (1, [1, 1, 2], 0),
        (2, [1, 1, 2], 0),
        (1, [1, 2, 2], 0),
        (0, [0, 1], 0),
        (1, [0, 1], 0),
        (1, [1, MAX_SHARES + 1], 0),
        (1, [1, -2], 0),
        (1, [1, True], 0),
        (True, [1, 2], 0),
        (1, [1, "2"], 0),
        ("1", [1, 2], 0),
        (1, [1, 2.0], 0),
        (1, [1, 2], N),
        (1, [1, 2], -1),
        (1, [1, 2], True),
        (1, [1, 2], "0"),
        (1, list(range(1, MAX_SHARES + 1)) + [1], 0),
    ],
)
def test_lagrange_rejections(index, indices, at):
    with pytest.raises(CryptoError):
        lagrange_coefficient(index, indices, at)
