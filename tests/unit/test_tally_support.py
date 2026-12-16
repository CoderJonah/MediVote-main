"""Shared material for the tally tests: published profiles, generators and
slow reference code written independently of ``medivote.tally``.

Nothing in this file is a test.  The reference functions deliberately avoid
importing anything from the package under test.
"""

import hashlib
import random

# -- Published examples --------------------------------------------------------

# "Where should the capital of Tennessee be?"  The example Wikipedia uses for
# instant-runoff voting, the Borda count and the Condorcet methods.  100 voters.
MEMPHIS, NASHVILLE, CHATTANOOGA, KNOXVILLE = 0, 1, 2, 3
TENNESSEE = (
    [(MEMPHIS, NASHVILLE, CHATTANOOGA, KNOXVILLE)] * 42
    + [(NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)] * 26
    + [(CHATTANOOGA, KNOXVILLE, NASHVILLE, MEMPHIS)] * 15
    + [(KNOXVILLE, CHATTANOOGA, NASHVILLE, MEMPHIS)] * 17
)
TENNESSEE_PAIRWISE = [
    [0, 42, 42, 42],
    [58, 0, 68, 68],
    [58, 32, 0, 83],
    [58, 32, 17, 0],
]


def letters(text):
    """'ACB' -> (0, 2, 1)."""
    return tuple("ABCDEFGH".index(ch) for ch in text)


A, B, C, D, E = 0, 1, 2, 3, 4

# The 45-voter example from the Wikipedia article on the Schulze method, with
# the pairwise matrix d[*,*] and the strongest-path strengths p[*,*] printed there.
SCHULZE_45 = (
    [letters("ACBED")] * 5
    + [letters("ADECB")] * 5
    + [letters("BEDAC")] * 8
    + [letters("CABED")] * 3
    + [letters("CAEBD")] * 7
    + [letters("CBADE")] * 2
    + [letters("DCEBA")] * 7
    + [letters("EBADC")] * 8
)
SCHULZE_45_PAIRWISE = [
    [0, 20, 26, 30, 22],
    [25, 0, 16, 33, 18],
    [19, 29, 0, 17, 24],
    [15, 12, 28, 0, 14],
    [23, 27, 21, 31, 0],
]
SCHULZE_45_STRENGTHS = [
    [0, 28, 28, 30, 24],
    [25, 0, 28, 33, 24],
    [25, 29, 0, 29, 24],
    [25, 28, 28, 0, 24],
    [25, 28, 28, 31, 0],
]

# Seeds used throughout.  The empty seed is not among them: it is refused
# unless the caller passes allow_unseeded=True (see test_tally_review.py).  It
# happens to give the order 0, 1, 2, 3, 4 for five candidates, so a test that
# used only b"" could not tell "the tie-break order" from "the lowest index".
SEEDS = [b"\x00\x00", b"seed", b"a", b"b", b"\x00", b"medivote", b"7", b"\xff" * 32]


# -- Independent reference code -------------------------------------------------


def reference_tie_order(n, seed):
    """The documented formula, straight from hashlib."""
    tag = hashlib.sha256(b"medivote/tally/tie").digest()
    keyed = []
    for index in range(n):
        h = hashlib.sha256(tag + tag)
        h.update(len(seed).to_bytes(8, "big") + seed)
        h.update((4).to_bytes(8, "big") + index.to_bytes(4, "big"))
        keyed.append((h.digest(), index))
    return tuple(index for _, index in sorted(keyed))


def naive_pairwise(rankings, n):
    """Straight from the definition, one pair of candidates at a time."""
    m = [[0] * n for _ in range(n)]
    for ballot in rankings:
        for i in range(n):
            for j in range(n):
                if i == j or i not in ballot:
                    continue
                if j not in ballot or ballot.index(i) < ballot.index(j):
                    m[i][j] += 1
    return m


def naive_condorcet_winner(m):
    n = len(m)
    winners = [i for i in range(n) if all(m[i][j] > m[j][i] for j in range(n) if j != i)]
    assert len(winners) <= 1
    return winners[0] if winners else None


# -- Generators -----------------------------------------------------------------


def random_ranking(rng, n, truncate=True):
    ballot = list(range(n))
    rng.shuffle(ballot)
    if truncate:
        ballot = ballot[: rng.randint(0, n)]
    return tuple(ballot)


def random_profile(rng, n, voters, truncate=True):
    """Random ballots; a small pool of distinct ballots makes exact ties common."""
    pool = [random_ranking(rng, n, truncate) for _ in range(rng.randint(1, max(1, voters)))]
    return [rng.choice(pool) for _ in range(voters)]


def random_single_peaked_ranking(rng, axis):
    """Start at a random peak and keep stepping to the nearest unranked candidate on either side."""
    low = high = rng.randrange(len(axis))
    ballot = [axis[low]]
    while len(ballot) < len(axis):
        go_left = low > 0 and (high == len(axis) - 1 or rng.random() < 0.5)
        if go_left:
            low -= 1
            ballot.append(axis[low])
        else:
            high += 1
            ballot.append(axis[high])
    return tuple(ballot)


def random_single_peaked_profile(rng, n, voters):
    axis = list(range(n))
    rng.shuffle(axis)
    return tuple(axis), [random_single_peaked_ranking(rng, axis) for _ in range(voters)]


def relabel(rankings, mapping):
    return [tuple(mapping[c] for c in ballot) for ballot in rankings]


def rng_for(name):
    """A reproducible generator per test."""
    return random.Random(name)
