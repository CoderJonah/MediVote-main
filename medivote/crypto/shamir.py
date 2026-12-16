"""Shamir secret sharing over the scalar field of secp256k1 (integers mod ``N``).

A secret ``s`` is hidden as the constant term of a random polynomial ``f`` of
degree ``threshold - 1``; trustee ``i`` (``i = 1..n``) receives the share
``f(i)``.  Any ``threshold`` shares determine ``f`` and therefore ``s``;
``threshold - 1`` shares are consistent with *every* possible secret, so they
reveal nothing at all (information-theoretic secrecy).

The same arithmetic drives the distributed key generation and the threshold
decryption in :mod:`medivote.crypto.threshold`, which interpolates "in the
exponent" with :func:`lagrange_coefficient`.

Security notes
--------------
* Polynomial coefficients come from :mod:`secrets` and are uniform over the
  whole field, which is what the secrecy argument needs.
* A share by itself carries no integrity: :func:`combine` returns *a* value
  for any well-formed input.  Fewer than ``threshold`` shares, or one altered
  share, give an unrelated value and no error.  Callers that need to detect a
  bad share use the Feldman commitments in :mod:`medivote.crypto.threshold`.
* Index 0 is never a share index: ``f(0)`` is the secret itself.
* Python integers are not constant time (see :mod:`medivote.crypto.group`).
"""

from __future__ import annotations

import secrets
from typing import Sequence

from ..errors import CryptoError
from .group import N

MAX_SHARES = 255


def _is_scalar(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < N


def _is_index(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_SHARES


def _checked_indices(indices: Sequence[int]) -> list[int]:
    """Validate a set of share indices: 1..255 each, no duplicates, not empty."""
    if not isinstance(indices, (list, tuple)) or not 1 <= len(indices) <= MAX_SHARES:
        raise CryptoError("need between 1 and 255 share indices")
    seen: set[int] = set()
    for index in indices:
        if not _is_index(index):
            raise CryptoError("a share index is an integer in 1..255")
        if index in seen:
            raise CryptoError("duplicate share index")
        seen.add(index)
    return list(indices)


def _lagrange(index: int, indices: Sequence[int], at: int) -> int:
    """Lagrange basis value for already validated, distinct ``indices``."""
    numerator, denominator = 1, 1
    for other in indices:
        if other != index:
            numerator = numerator * (at - other) % N
            denominator = denominator * (index - other) % N
    # Indices are distinct and below N, so the denominator is never zero.
    return numerator * pow(denominator, -1, N) % N


def eval_polynomial(coefficients: Sequence[int], x: int) -> int:
    """Return ``sum(coefficients[k] * x**k) mod N`` (constant term first).

    Coefficients and ``x`` must already be reduced modulo ``N``; anything else
    raises :class:`CryptoError` rather than being silently reduced.
    """
    if not isinstance(coefficients, (list, tuple)) or not 1 <= len(coefficients) <= MAX_SHARES:
        raise CryptoError("a polynomial has between 1 and 255 coefficients")
    if not all(_is_scalar(c) for c in coefficients):
        raise CryptoError("polynomial coefficients must be integers in [0, N)")
    if not _is_scalar(x):
        raise CryptoError("evaluation point must be an integer in [0, N)")
    result = 0
    for coefficient in reversed(coefficients):  # Horner's rule
        result = (result * x + coefficient) % N
    return result


def split(secret: int, threshold: int, n: int) -> list[tuple[int, int]]:
    """Split ``secret`` into ``n`` shares, any ``threshold`` of which recover it.

    Returns ``[(1, f(1)), ..., (n, f(n))]`` for a fresh random polynomial ``f``
    of degree ``threshold - 1`` with ``f(0) = secret``.  Requires
    ``1 <= threshold <= n <= 255`` and ``0 <= secret < N``.
    """
    if not _is_scalar(secret):
        raise CryptoError("secret must be an integer in [0, N)")
    if not _is_index(threshold) or not _is_index(n) or threshold > n:
        raise CryptoError("need 1 <= threshold <= n <= 255")
    coefficients = [secret] + [secrets.randbelow(N) for _ in range(threshold - 1)]
    return [(index, eval_polynomial(coefficients, index)) for index in range(1, n + 1)]


def lagrange_coefficient(index: int, indices: Sequence[int], at: int = 0) -> int:
    """Lagrange basis polynomial of ``index`` over ``indices``, evaluated at ``at``.

    ``sum(lagrange_coefficient(i, indices, at) * f(i) for i in indices)`` equals
    ``f(at)`` for every polynomial ``f`` of degree below ``len(indices)``.
    ``indices`` must be distinct integers in 1..255 and contain ``index``.
    """
    checked = _checked_indices(indices)
    if not _is_index(index) or index not in checked:
        raise CryptoError("index is not one of the indices")
    if not _is_scalar(at):
        raise CryptoError("evaluation point must be an integer in [0, N)")
    return _lagrange(index, checked, at)


def combine(shares: Sequence[tuple[int, int]]) -> int:
    """Interpolate the secret ``f(0)`` from ``(index, share)`` pairs.

    Every share given is used.  The indices must be distinct; the caller is
    responsible for supplying at least ``threshold`` shares of the *same*
    sharing.  With fewer shares, or with a wrong share, the result is an
    unrelated value: this function cannot tell and does not raise.
    """
    if not isinstance(shares, (list, tuple)) or not 1 <= len(shares) <= MAX_SHARES:
        raise CryptoError("need between 1 and 255 shares")
    for item in shares:
        if not isinstance(item, tuple) or len(item) != 2:
            raise CryptoError("a share is an (index, value) tuple")
        if not _is_scalar(item[1]):
            raise CryptoError("share values must be integers in [0, N)")
    indices = _checked_indices([item[0] for item in shares])
    secret = 0
    for index, value in shares:
        secret = (secret + _lagrange(index, indices, 0) * value) % N
    return secret
