import itertools
import random
import re

import pytest

from medivote.backup import secretshare as ss
from medivote.backup.secretshare import (
    recover_secret,
    share_from_text,
    share_to_text,
    split_secret,
)
from medivote.codec import tagged_hash
from medivote.errors import BackupError

RNG = random.Random(20261216)
SECRET = bytes(range(32))
BASE32 = "abcdefghijklmnopqrstuvwxyz234567"


def slow_mul(a: int, b: int) -> int:
    """GF(2^8) multiplication straight from the definition, independent of the module's tables."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return result


def reseal(share: bytes, **changes: object) -> bytes:
    """Rewrite fields of a share and give it a valid checksum again (what a liar could do)."""
    body = bytearray(share[:-4])
    if "version" in changes:
        body[0] = changes["version"]  # type: ignore[call-overload]
    if "set_id" in changes:
        body[1:9] = changes["set_id"]  # type: ignore[assignment]
    if "threshold" in changes:
        body[9] = changes["threshold"]  # type: ignore[call-overload]
    if "index" in changes:
        body[10] = changes["index"]  # type: ignore[call-overload]
    if "payload" in changes:
        body[11:] = changes["payload"]  # type: ignore[assignment]
    return bytes(body) + tagged_hash("medivote/backup/share/checksum", bytes(body))[:4]


# -- the field ---------------------------------------------------------------


def test_field_multiplication_matches_the_definition():
    assert ss._mul(0x57, 0x83) == 0xC1 and ss._mul(0x57, 0x13) == 0xFE  # FIPS-197 section 4.2
    for a in range(256):
        for b in range(256):
            assert ss._mul(a, b) == slow_mul(a, b)


def test_field_inverse_and_bulk_helpers():
    for a in range(1, 256):
        assert slow_mul(a, ss._inv(a)) == 1
    with pytest.raises(BackupError):
        ss._inv(0)
    data = bytes(range(256))
    assert ss._scale(data, 0x53) == bytes(slow_mul(0x53, v) for v in data)
    assert ss._scale(data, 1) == data and ss._scale(data, 0) == bytes(256)
    assert ss._xor(b"\x00\xff\x0f", b"\x00\x0f\xff") == b"\x00\xf0\xf0"


# -- splitting and recovering ------------------------------------------------


@pytest.mark.parametrize("threshold,n", [(t, n) for n in range(1, 6) for t in range(1, n + 1)])
def test_every_subset_of_small_schemes(threshold, n):
    secret = RNG.randbytes(RNG.randrange(1, 40))
    shares = split_secret(secret, threshold, n)
    assert len(shares) == n and len(set(shares)) == n
    for size in range(n + 1):
        for subset in itertools.combinations(shares, size):
            if size >= threshold:
                assert recover_secret(subset) == secret
            else:
                with pytest.raises(BackupError, match="too few|no shares"):
                    recover_secret(subset)


def test_order_of_shares_does_not_matter():
    shares = split_secret(SECRET, 3, 4)
    for chosen in itertools.permutations(shares, 3):
        assert recover_secret(list(chosen)) == SECRET


def test_shares_are_evaluations_of_a_random_polynomial(monkeypatch):
    """With the randomness pinned, each share is exactly the polynomial evaluated at its index."""
    drawn = []

    def fake_token_bytes(count):
        value = RNG.randbytes(count)
        drawn.append(value)
        return value

    monkeypatch.setattr(ss.secrets, "token_bytes", fake_token_bytes)
    secret = b"sixteen byte key"
    shares = split_secret(secret, 3, 5)
    set_id, c1, c2 = drawn
    assert [len(d) for d in drawn] == [8, len(secret) + 16, len(secret) + 16]  # set id, then t-1 coefficients
    wrapped = secret + tagged_hash("medivote/backup/share/wrap", set_id, b"\x03", secret)[:16]
    for index, share in enumerate(shares, start=1):
        expected = bytes(
            w ^ slow_mul(a, index) ^ slow_mul(b, slow_mul(index, index)) for w, a, b in zip(wrapped, c1, c2)
        )
        assert share[0] == 1 and share[1:9] == set_id and share[9] == 3 and share[10] == index
        assert share[11:-4] == expected
        assert share[-4:] == tagged_hash("medivote/backup/share/checksum", share[:-4])[:4]


def test_each_split_is_freshly_random():
    a, b = split_secret(SECRET, 2, 3), split_secret(SECRET, 2, 3)
    assert a[0][1:9] != b[0][1:9]  # different set ids
    assert a[0][11:-4] != b[0][11:-4]  # different coefficients
    assert SECRET not in a[0] and SECRET not in a[1]  # a single share of a 2-of-n split is not the secret


def test_threshold_one_and_the_largest_scheme():
    for share in split_secret(SECRET, 1, 3):
        assert recover_secret([share]) == SECRET
    shares = split_secret(b"k", 255, 255)
    assert [s[10] for s in shares] == list(range(1, 256))
    assert recover_secret(shares) == b"k"
    with pytest.raises(BackupError, match="too few"):
        recover_secret(shares[:-1])
    long_secret = RNG.randbytes(ss.MAX_SECRET_BYTES)
    assert recover_secret(split_secret(long_secret, 2, 3)[1:]) == long_secret


@pytest.mark.parametrize(
    "secret,threshold,n",
    [
        (b"", 1, 1),
        (b"x" * (ss.MAX_SECRET_BYTES + 1), 1, 1),
        ("text", 1, 1),
        (SECRET, 0, 3),
        (SECRET, 4, 3),
        (SECRET, 1, 256),
        (SECRET, -1, 3),
        (SECRET, True, 3),
        (SECRET, 2, 3.0),
        (SECRET, "2", 3),
    ],
)
def test_split_rejects_bad_parameters(secret, threshold, n):
    with pytest.raises(BackupError):
        split_secret(secret, threshold, n)


def test_recover_rejects_mixed_sets():
    first, second = split_secret(SECRET, 2, 3), split_secret(SECRET, 2, 3)
    with pytest.raises(BackupError, match="different splits"):
        recover_secret([first[0], second[1]])
    with pytest.raises(BackupError, match="different splits"):
        recover_secret([first[0], first[1], second[2]])


def test_recover_rejects_duplicates():
    shares = split_secret(SECRET, 2, 3)
    with pytest.raises(BackupError, match="more than once"):
        recover_secret([shares[0], shares[0]])
    with pytest.raises(BackupError, match="more than once"):
        recover_secret([shares[0], shares[1], shares[0]])  # even though two distinct shares are present


def test_a_damaged_share_is_caught_by_its_checksum(pinned_randomness):
    shares = split_secret(SECRET, 2, 3)
    for position in range(len(shares[0])):
        damaged = bytearray(shares[0])
        damaged[position] ^= 0x01
        with pytest.raises(BackupError):
            recover_secret([bytes(damaged), shares[1]])
    with pytest.raises(BackupError, match="checksum"):
        recover_secret([shares[0][:11] + bytes([shares[0][11] ^ 0x80]) + shares[0][12:], shares[1]])
    for bad in (shares[0][:-1], shares[0] + b"\x00", b"", b"\x01" * 31, b"\x01" * (ss._MAX_SHARE_BYTES + 1)):
        with pytest.raises(BackupError):
            recover_secret([bad, shares[1]])


def test_a_wrong_but_well_formed_share_never_yields_a_wrong_secret():
    """A holder who lies, with a valid checksum, makes recovery fail instead of returning garbage."""
    shares = split_secret(SECRET, 2, 3)
    payload = bytearray(shares[0][11:-4])
    payload[0] ^= 0x01
    liar = reseal(shares[0], payload=bytes(payload))
    assert ss._decode(liar).index == 1  # it parses: only the digest inside the secret can catch it
    with pytest.raises(BackupError, match="do not reconstruct"):
        recover_secret([liar, shares[1]])
    with pytest.raises(BackupError, match="do not reconstruct"):
        recover_secret([shares[1], shares[2], liar])  # extra shares do not outvote a wrong one
    payload = bytearray(shares[0][11:-4])
    payload[-1] ^= 0x01  # the lie is in the digest part
    with pytest.raises(BackupError, match="do not reconstruct"):
        recover_secret([reseal(shares[0], payload=bytes(payload)), shares[1]])


def test_forged_header_fields_are_rejected():
    shares = split_secret(SECRET, 3, 5)
    with pytest.raises(BackupError, match="index 0"):
        recover_secret([reseal(shares[0], index=0), shares[1], shares[2]])
    with pytest.raises(BackupError, match="zero threshold"):
        recover_secret([reseal(s, threshold=0) for s in shares])
    with pytest.raises(BackupError, match="version"):
        recover_secret([reseal(shares[0], version=2), shares[1], shares[2]])
    with pytest.raises(BackupError, match="disagree"):
        recover_secret([reseal(shares[0], threshold=2), shares[1], shares[2]])
    with pytest.raises(BackupError, match="disagree"):
        recover_secret([reseal(shares[0], payload=shares[0][11:-4] + b"\x00"), shares[1], shares[2]])
    # lowering the threshold on every share does not let two shares stand in for three
    with pytest.raises(BackupError, match="do not reconstruct"):
        recover_secret([reseal(s, threshold=2) for s in shares[:2]])
    # relabelling a share with another index is a wrong share
    with pytest.raises(BackupError, match="do not reconstruct"):
        recover_secret([reseal(shares[0], index=9), shares[1], shares[2]])
    # a set id cannot be transplanted: the digest inside the secret is bound to it
    with pytest.raises(BackupError, match="do not reconstruct"):
        recover_secret([reseal(s, set_id=b"\x00" * 8) for s in shares[:3]])


@pytest.mark.parametrize("bad", [None, b"one share", "text", 5, [], [None], ["mvshare1-aaaa"], [b"x"] * 256])
def test_recover_rejects_bad_arguments(bad):
    with pytest.raises(BackupError):
        recover_secret(bad)


# -- text form ---------------------------------------------------------------


def test_text_round_trip():
    for secret in (b"k", SECRET, RNG.randbytes(33), RNG.randbytes(100)):
        shares = split_secret(secret, 2, 3)
        texts = [share_to_text(share) for share in shares]
        for share, text in zip(shares, texts):
            assert re.fullmatch(r"mvshare1-(?:[a-z2-7]{4}-)*[a-z2-7]{1,4}", text)
            assert share_from_text(text) == share
        assert recover_secret([share_from_text(t) for t in texts[1:]]) == secret


def test_text_tolerates_case_and_white_space_only():
    share = split_secret(SECRET, 2, 3)[0]
    text = share_to_text(share)
    assert share_from_text(text.upper()) == share
    assert share_from_text("  " + text + "\n") == share
    assert share_from_text(text[:30] + "\n   " + text[30:]) == share  # wrapped over two lines
    body = text[len("mvshare1-") :]
    for bad in (body, "mvshare2-" + body, "mvshare1" + body, "share1-" + body, ""):
        with pytest.raises(BackupError, match="must start with"):
            share_from_text(bad)
    for bad in (
        "mvshare1-" + body.replace("-", ""),  # no grouping
        "mvshare1-" + body.replace("-", "--", 1),
        "mvshare1-" + body + "-",
        "mvshare1--" + body,
        "mvshare1-" + body[:2] + "-" + body[2:],
        "mvshare1-",
    ):
        with pytest.raises(BackupError, match="groups of four"):
            share_from_text(bad)
    with pytest.raises(BackupError):
        share_from_text("mvshare1-" + body.replace("-", "_"))
    for bad in (None, b"mvshare1-aaaa", 7, "mvshare1-" + "aaaa-" * 20000):
        with pytest.raises(BackupError):
            share_from_text(bad)


@pytest.fixture
def pinned_randomness(monkeypatch):
    """Shares that are the same in every run, so a checksum result can never be a one-in-2^32 fluke."""
    monkeypatch.setattr(ss.secrets, "token_bytes", random.Random(4).randbytes)


def test_text_detects_every_single_character_typo(pinned_randomness):
    share = split_secret(SECRET, 3, 5)[2]
    text = share_to_text(share)
    start = len("mvshare1-")
    checked = 0
    for position in range(start, len(text)):
        if text[position] == "-":
            continue
        for replacement in BASE32:
            if replacement == text[position]:
                continue
            with pytest.raises(BackupError):
                share_from_text(text[:position] + replacement + text[position + 1 :])
            checked += 1
    assert checked == 31 * 101  # a 63-byte share is 101 base32 characters


def test_text_detects_other_typos(pinned_randomness):
    share = split_secret(SECRET, 3, 5)[0]
    text = share_to_text(share)
    start = len("mvshare1-")
    for position in range(start, len(text) - 1):  # two neighbouring characters swapped
        a, b = text[position], text[position + 1]
        if a != b and "-" not in (a, b):
            with pytest.raises(BackupError):
                share_from_text(text[:position] + b + a + text[position + 2 :])
    for look_alike in "0189":  # digits base32 never uses
        with pytest.raises(BackupError, match="never used"):
            share_from_text(text[:start] + look_alike + text[start + 1 :])
    groups = text[start:].split("-")
    for bad_groups in (groups[1:], groups[:-1], groups[:3] + groups[4:], groups + ["aaaa"]):
        with pytest.raises(BackupError):
            share_from_text("mvshare1-" + "-".join(bad_groups))
    with pytest.raises(BackupError):
        share_from_text(text[:-1])
    with pytest.raises(BackupError):
        share_from_text(text + "a")


def test_text_must_be_canonical(pinned_randomness):
    """The last base32 character has an unused bit; a text that sets it is not accepted as a second spelling."""
    share = split_secret(SECRET, 2, 2)[0]
    text = share_to_text(share)
    twin = text[:-1] + BASE32[BASE32.index(text[-1]) ^ 1]
    assert twin != text
    with pytest.raises(BackupError):
        share_from_text(twin)


def test_share_to_text_refuses_a_damaged_share():
    share = split_secret(SECRET, 2, 2)[0]
    with pytest.raises(BackupError):
        share_to_text(share[:-1] + bytes([share[-1] ^ 1]))
    with pytest.raises(BackupError):
        share_to_text("not bytes")  # type: ignore[arg-type]
