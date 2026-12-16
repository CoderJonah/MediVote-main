"""Generate the cross-language test vectors for the voter's side of the protocol.

The browser code under ``web/js/medivote`` (``election.mjs``, ``roll.mjs``,
``ballot.mjs``, ``pairwise.mjs``, ``tx.mjs``, ``merkle.mjs``) must produce and
accept exactly what the Python node does.  This tool writes
``tests/vectors/ballot_v1.json`` with two parts:

``deterministic``
    Values that depend on nothing but the code: election definitions with
    their ids, definitions that must be refused, small-order Ed25519 keys,
    voter rolls with their digests and rings, ranking encodings, ballot
    contexts, pairs, triples and ranking bits, transaction envelopes with
    both ids, Merkle roots and inclusion proofs, and a small chain for the
    light client in ``api.mjs`` (a genesis document, blocks with commits that
    are valid and commits that are not, transaction and state proofs).
    ``tests/unit/test_ballot_vectors.py`` regenerates this part and fails
    when the committed file differs.

``ballots``
    Registrations and ballots of both kinds made by the Python code with
    fresh randomness, each with tampered copies that must be refused.  They
    differ on every run; the tests verify them instead of comparing them.

Regenerate with one command, from the repository root::

    python3 tools/gen_ballot_vectors.py

``--check`` verifies the committed file without writing; ``--out PATH`` writes
somewhere else (the interop test uses that for a fresh file on every run).

How a ballot object is judged (:func:`judge`; the JavaScript tests do the
same): decode it strictly against its election, look up the ring it names,
verify it.  The answer is ``"valid"``, ``"undecodable"`` (decoding refused
it), or ``"invalid"`` (it decoded, but names a ring the election does not have
or does not verify).

The tool also writes ``tests/vectors/voterside_v2.json`` (``--v2-out``), which
is deterministic from the first byte to the last:

``hedge``
    Hedged encryption randomness (:func:`medivote.crypto.elgamal.encrypt` and
    :func:`medivote.crypto.kem.seal` with ``hedge``) and whole ballots of both
    kinds, made while the random number generator is *stuck* on one byte.
    The JavaScript port, with its generator stuck on the same byte, must
    produce the same bytes.  While they are made, a draw that is not hedged
    (``secrets.randbelow``) is an error.
``text``
    Election definitions that differ from a valid one only in the title or
    the candidate names, with the verdict of the Python rules.
``rings``
    Seeded ring assignments, the ids of roll keys, and rolls that hold a key
    and its negation (refused).

Every secret in the file is a test key derived from a public label with
:func:`medivote.crypto.group.hash_to_scalar`.  None of them protects anything.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import functools
import json
import secrets
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Callable
from unittest import mock

_REPOSITORY = str(Path(__file__).resolve().parent.parent)
if _REPOSITORY not in sys.path:  # run as a script: make the repository importable
    sys.path.insert(0, _REPOSITORY)

from medivote.chain.block import commit_finalises, make_block  # noqa: E402
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes  # noqa: E402
from medivote.chain.genesis import Genesis  # noqa: E402
from medivote.chain.state import State  # noqa: E402
from medivote.chain.tx import Tx, unsigned_tx  # noqa: E402
from medivote.chain.validators import Validator, ValidatorSet  # noqa: E402
from medivote.codec import hash_obj, tagged_hash  # noqa: E402
from medivote.crypto import elgamal, kem  # noqa: E402
from medivote.crypto import ring as lsag  # noqa: E402
from medivote.crypto.group import (  # noqa: E402
    G,
    N,
    Point,
    base_mul,
    hash_to_scalar,
    scalar_from_hex,
    scalar_to_hex,
)
from medivote.crypto.merkle import EMPTY_ROOT, merkle_proof, merkle_root, verify_merkle_proof  # noqa: E402
from medivote.crypto import sigs  # noqa: E402
from medivote.crypto.sigs import SigningKey, is_weak_public_key  # noqa: E402
from medivote.errors import MediVoteError, ValidationError  # noqa: E402
from medivote.protocol import pairwise as pw  # noqa: E402
from medivote.protocol.ballot import (  # noqa: E402
    RankedBallot,
    ballot_context,
    cast_ranked_ballot,
    encode_ranking,
    open_ranked_ballot,
    seal_hedge,
    verify_ranked_ballot,
)
from medivote.protocol.election import ElectionConfig, TrusteeInfo  # noqa: E402
from medivote.protocol.pairwise import (  # noqa: E402
    PairwiseBallot,
    cast_pairwise_ballot,
    encryption_hedges,
    verify_pairwise_ballot,
)
from medivote.protocol.roll import (  # noqa: E402
    RollEntry,
    assign_rings,
    prove_possession,
    ring_of,
    roll_digest,
    roll_key_id,
    verify_possession,
)

VERSION = 1
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = ROOT / "tests" / "vectors" / "ballot_v1.json"
V2_VERSION = 2
V2_PATH = ROOT / "tests" / "vectors" / "voterside_v2.json"

Json = dict[str, Any]

VALID = "valid"
UNDECODABLE = "undecodable"
INVALID = "invalid"


# -- fixtures ----------------------------------------------------------------------


def vector_key(label: str, index: int = 0) -> int:
    """A reproducible test scalar.  Derived from a public label: it protects nothing."""
    return hash_to_scalar("vectors/ballot/" + label, index.to_bytes(4, "big"))


def _config(**changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "vectors-chain",
        "title": "Ballot vectors",
        "candidates": ("Ada", "Grace", "Linus", "Ken"),
        "ballot_mode": "encrypted_ranking",
        "tally_rule": "condorcet_irv",
        "allow_truncation": False,
        "opens_at_ms": 1000,
        "closes_at_ms": 2000,
        "registrar": SigningKey(bytes([1]) * 32).public_key,
        "trustees": (
            TrusteeInfo(
                name="trustee-1",
                sign_key=SigningKey(bytes([2]) * 32).public_key,
                transport_key=base_mul(vector_key("transport", 1)),
            ),
        ),
        "threshold": 1,
        "ring_size": 3,
        "nonce": bytes(16),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


class Fixture:
    """One test election with its key, its roll and its rings."""

    def __init__(self, name: str, config: ElectionConfig, voters: int) -> None:
        self.name = name
        self.config = config
        self.election_id = config.election_id
        self.election_secret = vector_key("election-key/" + name)
        self.election_key = base_mul(self.election_secret)
        self.secrets = [vector_key("voter/" + name, i) for i in range(voters)]
        self.roll = [base_mul(x) for x in self.secrets]
        self.rings = assign_rings(self.election_id, self.roll, config.ring_size)
        #: A real key that is not on the roll.
        self.outsider = vector_key("outsider/" + name)

    @property
    def pairwise(self) -> bool:
        return self.config.ballot_mode == "pairwise"

    def to_obj(self) -> Json:
        return {
            "name": self.name,
            "config": self.config.to_obj(),
            "election_id": self.election_id.hex(),
            "election_secret": scalar_to_hex(self.election_secret),
            "election_key": self.election_key.to_hex(),
            "voter_secrets": [scalar_to_hex(x) for x in self.secrets],
            "roll": [key.to_hex() for key in self.roll],
            "roll_digest": roll_digest(self.roll).hex(),
            "rings": [[key.to_hex() for key in ring] for ring in self.rings],
            "ring_of": [ring_of(self.rings, key) for key in self.roll],
            "outsider_secret": scalar_to_hex(self.outsider),
        }


@functools.lru_cache(maxsize=1)
def fixtures() -> dict[str, Fixture]:
    """The test elections, by name."""
    three_trustees = tuple(
        TrusteeInfo(
            name=name,
            sign_key=SigningKey(bytes([seed]) * 32).public_key,
            transport_key=base_mul(vector_key("transport", seed)),
        )
        for seed, name in ((3, "Trustee A"), (4, ""), (5, "Tr\u00fcstee \u4e09"))
    )
    made = [
        Fixture("ranked4", _config(), 7),
        Fixture(
            "ranked5_truncation",
            _config(
                title="Ranked, truncation allowed \u2713",
                candidates=("Zo\u00eb", "\u674e\u96f7", "O'Brien & <b>Sons</b>", "\U0001f600 Smile", "e\u0301"),
                allow_truncation=True,
                tally_rule="irv",
                trustees=three_trustees,
                threshold=2,
                ring_size=4,
                nonce=bytes(range(16)),
            ),
            9,
        ),
        Fixture("pairwise4", _config(ballot_mode="pairwise", tally_rule="schulze", nonce=bytes([7]) * 16), 6),
        Fixture(
            "pairwise3",
            _config(
                candidates=("Red", "Green", "Blue"),
                ballot_mode="pairwise",
                tally_rule="borda",
                ring_size=2,
                nonce=bytes([9]) * 16,
            ),
            5,
        ),
        # The smallest ring an election can have, with the fewest candidates.
        Fixture(
            "ranked2_ring2",
            _config(candidates=("Yes", "No"), tally_rule="irv", ring_size=2, nonce=bytes([11]) * 16),
            5,
        ),
        # Larger rings and more candidates, for both ballot kinds.
        Fixture(
            "ranked10_ring16",
            _config(
                candidates=tuple(f"Candidate {i}" for i in range(1, 11)),
                allow_truncation=True,
                ring_size=16,
                nonce=bytes([12]) * 16,
            ),
            37,
        ),
        Fixture(
            "pairwise6_ring16",
            _config(
                candidates=("Ash", "Birch", "Cedar", "Elm", "Fir", "Oak"),
                ballot_mode="pairwise",
                tally_rule="ranked_pairs",
                ring_size=16,
                nonce=bytes([13]) * 16,
            ),
            20,
        ),
    ]
    return {fixture.name: fixture for fixture in made}


# -- judging a ballot object ---------------------------------------------------------


def decode_ballot(fixture: Fixture, obj: Any) -> RankedBallot | PairwiseBallot:
    """Strictly decode a ballot object of ``fixture``'s election; raises ``ValidationError``."""
    if fixture.pairwise:
        return PairwiseBallot.from_obj(obj, fixture.config)
    return RankedBallot.from_obj(obj, fixture.config)


def judge(fixture: Fixture, obj: Any) -> str:
    """``"valid"``, ``"undecodable"`` or ``"invalid"`` (see the module docstring)."""
    try:
        ballot = decode_ballot(fixture, obj)
    except ValidationError:
        return UNDECODABLE
    if ballot.ring_index >= len(fixture.rings):
        return INVALID
    ring = fixture.rings[ballot.ring_index]
    if isinstance(ballot, PairwiseBallot):
        ok = verify_pairwise_ballot(fixture.config, fixture.election_key, ring, ballot)
    else:
        ok = verify_ranked_ballot(fixture.config, fixture.election_key, ring, ballot)
    return VALID if ok else INVALID


def opened(fixture: Fixture, obj: Any) -> list[int] | None:
    """What a valid ballot object says, read with the election's secret key.

    A ranked ballot gives its ranking (``None`` if spoiled); a pairwise ballot
    gives its bits in ``pairs(n)`` order.
    """
    ballot = decode_ballot(fixture, obj)
    if isinstance(ballot, PairwiseBallot):
        return [elgamal.decrypt(fixture.election_secret, ct, 1) for ct in ballot.ciphertexts]
    shared = kem.shared_point(fixture.election_secret, ballot.box)
    ranking = open_ranked_ballot(fixture.config, fixture.election_key, ballot, shared)
    return None if ranking is None else list(ranking)


# -- deterministic part ----------------------------------------------------------------


def _invalid_configs() -> list[Json]:
    base = fixtures()["ranked4"].config.to_obj()
    pairwise = fixtures()["pairwise4"].config.to_obj()
    weak = bytes([1]) + bytes(31)  # the Edwards25519 identity: a small-order key

    def change(source: Json, why: str, **changes: Any) -> Json:
        obj = copy.deepcopy(source)
        obj.update(changes)
        return {"why": why, "config": obj}

    def without(why: str, key: str) -> Json:
        obj = copy.deepcopy(base)
        del obj[key]
        return {"why": why, "config": obj}

    def trustee(why: str, **changes: Any) -> Json:
        obj = copy.deepcopy(base)
        obj["trustees"][0].update(changes)
        return {"why": why, "config": obj}

    two = copy.deepcopy(base)
    two["trustees"] = [two["trustees"][0], dict(two["trustees"][0], name="again")]
    cases = [
        without("a key is missing", "nonce"),
        change(base, "an unknown key", extra=1),
        change(base, "chain id with an upper-case letter", chain_id="Vectors"),
        change(base, "chain id ends with a newline", chain_id="vectors\n"),
        change(base, "empty title", title=""),
        change(base, "title of 201 characters", title="x" * 201),
        change(base, "title with a control character", title="a\u0007b"),
        change(base, "title with a right-to-left override", title="a\u202eb"),
        change(base, "title with a zero width space", title="a\u200bb"),
        change(base, "title that ends with a space", title="title "),
        change(base, "title that starts with a no-break space", title="\u00a0title"),
        change(base, "title with a lone surrogate", title="a\ud800b"),
        change(base, "title is not a string", title=5),
        change(base, "one candidate", candidates=["Ada"]),
        change(base, "sixty-five candidates", candidates=[f"c{i}" for i in range(65)]),
        change(base, "duplicate candidate names", candidates=["Ada", "Grace", "Ada", "Ken"]),
        change(base, "an empty candidate name", candidates=["Ada", "", "Linus", "Ken"]),
        change(base, "a candidate name of 101 characters", candidates=["Ada", "y" * 101, "Linus", "Ken"]),
        change(base, "a candidate that is a number", candidates=["Ada", 7, "Linus", "Ken"]),
        change(base, "candidates is not a list", candidates="Ada"),
        change(base, "unknown ballot mode", ballot_mode="plain"),
        change(base, "unknown tally rule", tally_rule="plurality"),
        change(base, "allow_truncation is a number", allow_truncation=1),
        change(base, "opens after it closes", opens_at_ms=3000),
        change(base, "opens when it closes", opens_at_ms=2000),
        change(base, "negative opening time", opens_at_ms=-1),
        change(base, "opening time is a boolean", opens_at_ms=True),
        change(base, "closing time is a string", closes_at_ms="2000"),
        change(base, "registrar of small order", registrar=weak.hex()),
        change(base, "registrar of 31 bytes", registrar="01" * 31),
        change(base, "registrar in upper-case hex", registrar="AB" * 32),
        change(base, "no trustees", trustees=[]),
        change(base, "thirty-three trustees", trustees=[base["trustees"][0]] * 33),
        change(base, "two trustees with the same keys", trustees=two["trustees"], threshold=1),
        change(base, "threshold zero", threshold=0),
        change(base, "threshold above the number of trustees", threshold=2),
        change(base, "ring size one", ring_size=1),
        change(base, "ring size 257", ring_size=257),
        change(base, "ring size is a boolean", ring_size=True),
        change(base, "nonce of 15 bytes", nonce="00" * 15),
        trustee("trustee signing key of small order", sign_key=weak.hex()),
        trustee("trustee transport key is not on the curve", transport_key="02" + "00" * 32),
        trustee("trustee name with a control character", name="a\u0000b"),
        trustee("trustee with an unknown key", role="chair"),
        change(pairwise, "pairwise with eleven candidates", candidates=[f"c{i}" for i in range(11)]),
        change(pairwise, "pairwise with truncation", allow_truncation=True),
        change(pairwise, "pairwise with a rule that needs rankings", tally_rule="irv"),
    ]
    for case in cases:
        try:
            ElectionConfig.from_obj(case["config"])
        except ValidationError:
            continue
        raise AssertionError(f"Python accepts the definition meant to be invalid: {case['why']}")
    return cases


def election_vectors() -> Json:
    valid_variants = []
    base = fixtures()["ranked4"].config
    for why, config in (
        ("a title of exactly 200 characters", _config(title="t" * 200)),
        ("a title of 200 characters outside the basic plane", _config(title="\U0001d11e" * 200)),
        ("sixty-four candidates", _config(candidates=tuple(f"c{i}" for i in range(64)))),
        ("ten pairwise candidates", _config(candidates=tuple("abcdefghij"), ballot_mode="pairwise", tally_rule="minimax")),
        ("the latest closing time", _config(closes_at_ms=2**53 - 1)),
        ("a space inside a name", _config(candidates=("Ada Lovelace", "Grace  Hopper"))),
        ("ring size 256", _config(ring_size=256)),
    ):
        valid_variants.append({"why": why, "config": config.to_obj(), "election_id": config.election_id.hex()})
    seeds = [bytes([i]) * 32 for i in range(1, 4)]
    # Every small-order y coordinate, with and without the sign bit, and the
    # non-canonical encodings y + p that still fit in 255 bits.
    p = 2**255 - 19
    weak_values = {
        y + extra + sign
        for y in sigs._ED_SMALL_ORDER_Y  # the node's own list
        for extra in (0, p)
        for sign in (0, 2**255)
        if y + extra < 2**255
    }
    weak = sorted(value.to_bytes(32, "little").hex() for value in weak_values)
    assert all(is_weak_public_key(bytes.fromhex(key)) for key in weak)
    strong = [SigningKey(seed).public_key.hex() for seed in seeds]
    assert not any(is_weak_public_key(bytes.fromhex(key)) for key in strong)
    return {
        "fixtures": [fixture.to_obj() for fixture in fixtures().values()],
        "valid": valid_variants,
        "invalid": _invalid_configs(),
        "weak_keys": weak,
        "strong_keys": strong,
        "base_title": base.title,
    }


def roll_vectors() -> Json:
    election_id = fixtures()["ranked4"].election_id
    keys = [base_mul(vector_key("roll", i)) for i in range(23)]
    cases = []
    for count, ring_size in ((2, 2), (2, 8), (3, 2), (5, 2), (7, 3), (8, 4), (9, 4), (10, 4), (17, 8), (23, 5), (23, 16)):
        roll = keys[:count]
        rings = assign_rings(election_id, roll, ring_size)
        assert rings == assign_rings(election_id, list(reversed(roll)), ring_size)
        cases.append(
            {
                "election_id": election_id.hex(),
                "ring_size": ring_size,
                "roll": [key.to_hex() for key in roll],
                "digest": roll_digest(roll).hex(),
                "rings": [[key.to_hex() for key in ring] for ring in rings],
            }
        )
    other = fixtures()["pairwise4"].election_id
    cases.append(
        {
            "election_id": other.hex(),
            "ring_size": 4,
            "roll": [key.to_hex() for key in keys[:10]],
            "digest": roll_digest(keys[:10]).hex(),
            "rings": [[key.to_hex() for key in ring] for ring in assign_rings(other, keys[:10], 4)],
        }
    )
    return {"cases": cases}


def ranking_vectors() -> Json:
    encodings = []
    for n, ranking in ((4, (2, 0, 3, 1)), (4, ()), (4, (3,)), (2, (1, 0)), (5, (4, 3)), (64, tuple(range(63, -1, -1)))):
        encodings.append({"n": n, "ranking": list(ranking), "encoded": encode_ranking(ranking, n).hex()})
    invalid: list[Json] = [
        {"n": 4, "ranking": [0, 0]},
        {"n": 4, "ranking": [4]},
        {"n": 4, "ranking": [-1]},
        {"n": 4, "ranking": [0, 1, 2, 3, 0]},
        {"n": 4, "ranking": [True]},
        {"n": 4, "ranking": ["1"]},
        {"n": 4, "ranking": "0123"},
        {"n": 1, "ranking": [0]},
        {"n": 65, "ranking": [0]},
    ]
    for case in invalid:
        try:
            encode_ranking(case["ranking"], case["n"])
        except ValidationError:
            continue
        raise AssertionError(f"Python encodes the ranking meant to be invalid: {case}")
    contexts = []
    for name in ("ranked4", "ranked5_truncation"):
        fixture = fixtures()[name]
        image = lsag.key_image(fixture.secrets[0], fixture.election_id)
        contexts.append(
            {
                "election_id": fixture.election_id.hex(),
                "secret": scalar_to_hex(fixture.secrets[0]),
                "key_image": image.to_hex(),
                "context": ballot_context(fixture.election_id, image).hex(),
            }
        )
    return {"encodings": encodings, "invalid": invalid, "contexts": contexts}


def pairwise_vectors() -> Json:
    shapes = []
    for n in (2, 3, 4, 5, 10):
        shapes.append(
            {"n": n, "pairs": [list(pair) for pair in pw.pairs(n)], "triples": [list(triple) for triple in pw.triples(n)]}
        )
    bits = []
    for n, ranking in ((2, (1, 0)), (3, (0, 1, 2)), (3, (2, 0, 1)), (4, (2, 0, 3, 1)), (5, (4, 3, 2, 1, 0)), (10, (3, 1, 4, 0, 5, 9, 2, 6, 8, 7))):
        bits.append({"n": n, "ranking": list(ranking), "bits": list(pw.ranking_bits(ranking, n))})
    return {"shapes": shapes, "bits": bits, "incomplete": [{"n": 4, "ranking": [0, 1, 2]}, {"n": 3, "ranking": []}]}


def _nested(depth: int) -> Json:
    """An object with ``depth`` objects inside it (the deepest is empty)."""
    value: Json = {}
    for _ in range(depth):
        value = {"k": value}
    return value


def tx_vectors() -> Json:
    payloads: list[tuple[str, str, Json]] = [
        ("vectors-chain", "ballot_cast", {"ballot": {"election_id": "00" * 32, "ring_index": 3, "nested": [1, [2, {"k": None}]]}}),
        ("a", "x", {}),
        ("chain-2", "note_1", {"text": "caf\u00e9 \u2713 \U0001f600", "flag": True, "n": -5, "big": 2**53 - 1}),
        ("deep", "nested", _nested(16)),
    ]
    cases = []
    for chain_id, tx_type, payload in payloads:
        tx = unsigned_tx(chain_id, tx_type, payload)
        cases.append(
            {
                "chain_id": chain_id,
                "type": tx_type,
                "payload": payload,
                "encoded": tx.encode().hex(),
                "tx_id": tx.tx_id.hex(),
                "content_id": tx.content_id.hex(),
            }
        )
    key = SigningKey(bytes([6]) * 32)
    # A signed envelope with a fixed (meaningless) signature: decoding it does
    # not verify it, and the ids must still agree.
    signed = Tx(chain_id="vectors-chain", type="roll_add", payload={"n": 1}, signer=key.public_key, signature=bytes(range(64)))
    invalid: list[Json] = [
        {"why": "upper-case chain id", "chain_id": "Chain", "type": "ballot_cast", "payload": {}},
        {"why": "type starts with a digit", "chain_id": "c", "type": "1x", "payload": {}},
        {"why": "type of 33 characters", "chain_id": "c", "type": "t" * 33, "payload": {}},
        {"why": "payload is a list", "chain_id": "c", "type": "t", "payload": []},
        {"why": "payload nested one level too deep", "chain_id": "c", "type": "t", "payload": _nested(17)},
    ]
    for case in invalid:
        try:
            unsigned_tx(case["chain_id"], case["type"], case["payload"])
        except ValidationError:
            continue
        raise AssertionError(f"Python builds the transaction meant to be invalid: {case['why']}")
    return {
        "unsigned": cases,
        "signed": {"encoded": signed.encode().hex(), "tx_id": signed.tx_id.hex(), "content_id": signed.content_id.hex()},
        "invalid": invalid,
    }


def merkle_vectors() -> Json:
    trees = []
    for size in (1, 2, 3, 4, 5, 6, 7, 8, 9, 13):
        leaves = [tagged_hash("vectors/merkle/leaf", bytes([size, i]))[: 1 + (i * 7) % 32] for i in range(size)]
        root = merkle_root(leaves)
        proofs = [merkle_proof(leaves, index) for index in range(size)]
        assert all(verify_merkle_proof(root, leaves[i], i, size, proofs[i]) for i in range(size))
        trees.append(
            {
                "leaves": [leaf.hex() for leaf in leaves],
                "root": root.hex(),
                "proofs": [[node.hex() for node in proof] for proof in proofs],
            }
        )
    return {"empty_root": EMPTY_ROOT.hex(), "trees": trees}


def _commit(chain_id: str, height: int, round_: int, block_hash: bytes, signers: list[SigningKey]) -> Commit:
    """A commit for ``block_hash`` signed by ``signers`` (Ed25519 is deterministic: so is this)."""
    message = vote_sign_bytes(chain_id, height, round_, PRECOMMIT, block_hash)
    entries = [CommitSig(validator=key.public_key, signature=key.sign(SIG_TAG_VOTE, message)) for key in signers]
    return Commit(height=height, round=round_, block_hash=block_hash, signatures=tuple(sorted(entries, key=lambda e: e.validator)))


def chain_vectors() -> Json:
    """What a light client checks: a genesis document, two blocks with commits, and proofs.

    ``web/js/medivote/api.mjs`` verifies a commit against the genesis
    validators, a transaction's inclusion proof against the header's
    ``tx_root`` and a state proof against its ``state_root``.  The bad commits
    are refused by ``commit_finalises`` here and must be refused there.
    """
    keys = [SigningKey(bytes([40 + i]) * 32) for i in range(4)]
    powers = (1, 1, 1, 2)
    validators = ValidatorSet(
        [Validator(public_key=key.public_key, power=power, name=f"validator-{i}") for i, (key, power) in enumerate(zip(keys, powers))]
    )
    by_key = sorted(zip(keys, powers), key=lambda item: item[0].public_key)
    heavy = next(key for key, power in by_key if power == 2)
    light = [key for key, power in by_key if power == 1]
    genesis = Genesis(
        chain_id="vectors-chain",
        genesis_time_ms=500,
        validators=validators,
        admins=(SigningKey(bytes([50]) * 32).public_key,),
    )
    fixture = fixtures()["ranked4"]
    election_hex = fixture.election_id.hex()
    image = lsag.key_image(fixture.secrets[0], fixture.election_id).to_hex()
    state = State()
    entries: list[tuple[str, Any]] = [
        (f"election/{election_hex}/config", fixture.config.to_obj()),
        (f"election/{election_hex}/key", {"election_key": fixture.election_key.to_hex(), "verification_keys": [fixture.election_key.to_hex()]}),
        (f"election/{election_hex}/rings", [len(ring) for ring in fixture.rings]),
        (f"election/{election_hex}/image/{image}", 0),
        (f"index/election/{election_hex}", 1),
    ]
    entries += [(f"election/{election_hex}/ring/{i:08d}", [key.to_hex() for key in ring]) for i, ring in enumerate(fixture.rings)]
    for key, value in entries:
        state.set(key, value)
    txs = [
        unsigned_tx("vectors-chain", "note", {"n": 1}),
        unsigned_tx("vectors-chain", BALLOT_TX_TYPE, {"ballot": {"x": [1, 2, 3]}, "election_id": election_hex}),
        unsigned_tx("vectors-chain", "note", {"text": "caf\u00e9"}),
    ]
    block1 = make_block(
        chain_id=genesis.chain_id,
        height=1,
        time_ms=1500,
        prev_hash=genesis.hash(),
        txs=txs,
        state_root=state.root(),
        validators_hash=genesis.validators_hash,
        proposer=validators.proposer(1, 0),
        last_commit=None,
    )
    commit1 = _commit(genesis.chain_id, 1, 0, block1.hash(), [heavy, light[0], light[1]])
    block2 = make_block(
        chain_id=genesis.chain_id,
        height=2,
        time_ms=3500,
        prev_hash=block1.hash(),
        txs=[],
        state_root=state.root(),
        validators_hash=genesis.validators_hash,
        proposer=validators.proposer(2, 1),
        last_commit=commit1,
    )
    commit2 = _commit(genesis.chain_id, 2, 1, block2.hash(), [heavy, light[0], light[2]])
    blocks = []
    for block, commit in ((block1, commit1), (block2, commit2)):
        if not commit_finalises(commit, genesis, block.header.height, block.hash()):
            raise AssertionError("Python refuses the commit meant to be valid")
        blocks.append({"block": block.to_obj(), "block_hash": block.hash().hex(), "commit": commit.to_obj()})

    outsider = SigningKey(bytes([60]) * 32)
    good = commit1.to_obj()
    wrong_message = _commit("other-chain", 1, 0, block1.hash(), [heavy, light[0], light[1]]).to_obj()
    bad: list[Json] = [
        {"why": "no quorum: power 3 of 5", "commit": _commit(genesis.chain_id, 1, 0, block1.hash(), [heavy, light[0]]).to_obj()},
        {"why": "no quorum: three light validators, power 3 of 5", "commit": _commit(genesis.chain_id, 1, 0, block1.hash(), light).to_obj()},
        {"why": "no signatures", "commit": dict(good, signatures=[])},
        {"why": "signed for another chain", "commit": wrong_message},
        {"why": "signed for another round", "commit": dict(_commit(genesis.chain_id, 1, 1, block1.hash(), [heavy, light[0], light[1]]).to_obj(), round=0)},
        {"why": "signed for another block", "commit": dict(_commit(genesis.chain_id, 1, 0, block2.hash(), [heavy, light[0], light[1]]).to_obj(), block_hash=block1.hash().hex())},
        {"why": "commit of block 2 offered for block 1", "commit": commit2.to_obj()},
        {"why": "signatures not sorted by validator", "commit": dict(good, signatures=list(reversed(good["signatures"])))},
        {"why": "a signature twice", "commit": dict(good, signatures=[good["signatures"][0], *good["signatures"]])},
        {"why": "one signature changed", "commit": dict(good, signatures=[dict(good["signatures"][0], signature=_flip(good["signatures"][0]["signature"])), *good["signatures"][1:]])},
        {"why": "a signer that is not a validator", "commit": _commit(genesis.chain_id, 1, 0, block1.hash(), [heavy, light[0], light[1], outsider]).to_obj()},
        {"why": "only a signer that is not a validator", "commit": _commit(genesis.chain_id, 1, 0, block1.hash(), [outsider]).to_obj()},
    ]
    for item in bad:
        try:
            decoded = Commit.from_obj(item["commit"])
        except MediVoteError:
            raise AssertionError(f"the bad commit does not even decode: {item['why']}") from None
        if commit_finalises(decoded, genesis, 1, block1.hash()):
            raise AssertionError(f"Python accepts the commit meant to be bad: {item['why']}")

    leaves = [tx.encode() for tx in txs]
    tx_proofs = []
    for index, tx in enumerate(txs):
        proof = merkle_proof(leaves, index)
        assert verify_merkle_proof(block1.header.tx_root, leaves[index], index, len(leaves), proof)
        tx_proofs.append({"tx_id": tx.tx_id.hex(), "tx": tx.encode().hex(), "index": index, "size": len(leaves), "proof": [node.hex() for node in proof]})
    state_proofs = []
    for key, value in entries:
        state_proof = state.proof(key)
        assert state_proof is not None and state_proof.verify(block1.header.state_root)
        state_proofs.append({"key": key, "value": value, "proof": state_proof.to_obj()})
    return {
        "genesis": genesis.encode().decode("utf-8"),
        "genesis_hash": genesis.hash().hex(),
        "validators_hash": genesis.validators_hash.hex(),
        "quorum_power": validators.quorum_power,
        "total_power": validators.total_power,
        "blocks": blocks,
        "bad_commits_for_block_1": bad,
        "vote_sign_bytes": vote_sign_bytes(genesis.chain_id, 1, 0, PRECOMMIT, block1.hash()).hex(),
        "tx_proofs": tx_proofs,
        "state_root": state.root().hex(),
        "state_proofs": state_proofs,
        "election": election_hex,
        "key_image": image,
    }


def deterministic() -> Json:
    return {
        "elections": election_vectors(),
        "roll": roll_vectors(),
        "rankings": ranking_vectors(),
        "pairwise": pairwise_vectors(),
        "tx": tx_vectors(),
        "merkle": merkle_vectors(),
        "chain": chain_vectors(),
    }


# -- fresh part: registrations and ballots ----------------------------------------------


def _bump(scalar_hex: str) -> str:
    """Another valid non-zero scalar encoding."""
    return scalar_to_hex(scalar_from_hex(scalar_hex) % (N - 1) + 1)


def _other_point(point_hex: str) -> str:
    return (Point.from_hex(point_hex) + G).to_hex()


def _flip(hex_text: str) -> str:
    data = bytearray.fromhex(hex_text)
    data[0] ^= 1
    return data.hex()


Tamper = Callable[[Json], None]


def _set(path: tuple[Any, ...], change: Callable[[Any], Any]) -> Tamper:
    def tamper(obj: Json) -> None:
        target: Any = obj
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = change(target[path[-1]])

    return tamper


def _swap_first_two(items: list[Any]) -> list[Any]:
    return [items[1], items[0], *items[2:]]


COMMON_TAMPERS: tuple[tuple[str, Tamper], ...] = (
    ("another ring index", _set(("ring_index",), lambda index: 1 - index if index < 2 else 0)),
    ("a ring index the election does not have", _set(("ring_index",), lambda _: 1000)),
    ("a negative ring index", _set(("ring_index",), lambda _: -1)),
    ("a ring index that is a string", _set(("ring_index",), str)),
    ("another election id", _set(("election_id",), _flip)),
    ("an election id in upper case", _set(("election_id",), str.upper)),
    ("signature challenge changed", _set(("signature", "c0"), _bump)),
    ("first signature response changed", _set(("signature", "s", 0), _bump)),
    ("last signature response changed", _set(("signature", "s", -1), _bump)),
    ("another key image", _set(("signature", "key_image"), _other_point)),
    ("one response too many", _set(("signature", "s"), lambda s: [*s, s[0]])),
    ("one response missing", _set(("signature", "s"), lambda s: s[:-1])),
    ("a zero response", _set(("signature", "s", 0), lambda _: "00" * 32)),
    ("an unknown key", lambda obj: obj.update(extra=1)),
)

RANKED_TAMPERS: tuple[tuple[str, Tamper], ...] = (
    ("ciphertext bit flipped", _set(("box", "ct"), _flip)),
    ("ciphertext one byte short", _set(("box", "ct"), lambda ct: ct[:-2])),
    ("ciphertext one byte long", _set(("box", "ct"), lambda ct: ct + "00")),
    ("another ephemeral point", _set(("box", "ephemeral"), _other_point)),
    ("box proof response changed", _set(("box", "proof", "s"), _bump)),
    ("box proof challenge changed", _set(("box", "proof", "c"), _bump)),
)

PAIRWISE_TAMPERS: tuple[tuple[str, Tamper], ...] = (
    ("first two ciphertexts swapped", _set(("ciphertexts",), _swap_first_two)),
    ("a ciphertext shifted by one", _set(("ciphertexts", 0, "b"), _other_point)),
    ("a ciphertext's randomness part changed", _set(("ciphertexts", -1, "a"), _other_point)),
    ("a bit proof response changed", _set(("bit_proofs", 0, "s", 0), _bump)),
    ("a bit proof challenge changed", _set(("bit_proofs", -1, "c", 1), _bump)),
    ("first two bit proofs swapped", _set(("bit_proofs",), _swap_first_two)),
    ("a triple proof response changed", _set(("triple_proofs", 0, "s", 1), _bump)),
    ("a triple proof missing", _set(("triple_proofs",), lambda proofs: proofs[:-1])),
    ("a ciphertext too many", _set(("ciphertexts",), lambda cts: [*cts, cts[0]])),
    ("a bit proof with three branches", _set(("bit_proofs", 0), lambda p: {"c": [*p["c"], p["c"][0]], "s": [*p["s"], p["s"][0]]})),
)


def tampered_copies(fixture: Fixture, ballot: Json) -> list[Json]:
    """Tampered copies of a valid ballot object, each with how Python judges it (never ``valid``)."""
    out = []
    for why, tamper in (*COMMON_TAMPERS, *(PAIRWISE_TAMPERS if fixture.pairwise else RANKED_TAMPERS)):
        obj = copy.deepcopy(ballot)
        tamper(obj)
        verdict = judge(fixture, obj)
        if verdict == VALID:
            raise AssertionError(f"Python accepts a tampered ballot: {why}")
        out.append({"why": why, "ballot": obj, "verdict": verdict})
    return out


def _lifted_box(fixture: Fixture, victim: Json, thief: int) -> Json:
    """A ballot properly signed by ``thief`` that carries the victim's box.

    The copy attack: the thief's key image differs, so the box, sealed under
    the victim's key image, must not verify in the thief's ballot.
    """
    x = fixture.secrets[thief]
    ring_index = ring_of(fixture.rings, base_mul(x))
    digest = hash_obj(
        "medivote/ballot/ranked/digest",
        {"box": victim["box"], "election_id": fixture.election_id.hex(), "ring_index": ring_index},
    )
    signature = lsag.sign(digest, fixture.rings[ring_index], x, fixture.election_id)
    return {
        "box": victim["box"],
        "election_id": fixture.election_id.hex(),
        "ring_index": ring_index,
        "signature": signature.to_obj(),
    }


BALLOT_PLAN: tuple[tuple[str, int, tuple[int, ...]], ...] = (
    ("ranked4", 0, (2, 0, 3, 1)),
    ("ranked4", 5, (0, 1, 2, 3)),
    ("ranked5_truncation", 1, (4, 2, 0, 1, 3)),
    ("ranked5_truncation", 2, (3, 1)),
    ("ranked5_truncation", 8, ()),
    ("pairwise4", 0, (2, 0, 3, 1)),
    ("pairwise3", 4, (1, 2, 0)),
    ("ranked2_ring2", 1, (1, 0)),  # in the ring of exactly two
    ("ranked10_ring16", 4, (9, 0, 8, 1, 7, 2, 6, 3, 5, 4)),
    ("ranked10_ring16", 30, (5, 2, 7)),
    ("pairwise6_ring16", 11, (4, 0, 5, 2, 1, 3)),
)

#: The transaction type and payload of a ballot, as ``medivote.election.txs.ballot_cast`` builds them
#: (web/js/medivote/tx.mjs has the same two lines, marked INTEGRATOR).
BALLOT_TX_TYPE = "ballot_cast"


def ballot_payload(ballot_obj: Json) -> Json:
    return {"ballot": ballot_obj, "election_id": ballot_obj["election_id"]}


def _ballot_case(name: str, voter: int, ranking: tuple[int, ...], with_tampering: bool) -> Json:
    fixture = fixtures()[name]
    secret = fixture.secrets[voter]
    cast: RankedBallot | PairwiseBallot
    if fixture.pairwise:
        cast = cast_pairwise_ballot(fixture.config, fixture.election_key, fixture.rings, secret, ranking)
    else:
        cast = cast_ranked_ballot(fixture.config, fixture.election_key, fixture.rings, secret, ranking)
    obj = cast.to_obj()
    tx = unsigned_tx(fixture.config.chain_id, BALLOT_TX_TYPE, ballot_payload(obj))
    case: Json = {
        "election": name,
        "voter": voter,
        "ranking": list(ranking),
        "ballot": obj,
        "key_image": cast.key_image.to_hex(),
        "tx": {"encoded": tx.encode().hex(), "tx_id": tx.tx_id.hex(), "content_id": tx.content_id.hex()},
        "tampered": tampered_copies(fixture, obj) if with_tampering else [],
    }
    if with_tampering and not fixture.pairwise:
        thief = (voter + 1) % len(fixture.secrets)
        lifted = _lifted_box(fixture, obj, thief)
        verdict = judge(fixture, lifted)
        if verdict == VALID:
            raise AssertionError("Python accepts a box lifted into another voter's ballot")
        case["tampered"].append({"why": "the box lifted into another voter's ballot", "ballot": lifted, "verdict": verdict})
    return case


def _registrations() -> list[Json]:
    out = []
    for name in ("ranked4", "pairwise3"):
        fixture = fixtures()[name]
        other = fixtures()["ranked5_truncation"]
        for voter in (0, 1):
            secret = fixture.secrets[voter]
            entry = RollEntry(public=base_mul(secret), proof=prove_possession(secret, fixture.election_id))
            obj = entry.to_obj()
            wrong_key = dict(obj, public=fixture.roll[voter + 2].to_hex())
            wrong_proof = {"proof": {"c": obj["proof"]["c"], "s": _bump(obj["proof"]["s"])}, "public": obj["public"]}
            out.append(
                {
                    "election": name,
                    "voter": voter,
                    "entry": obj,
                    "other_election_id": other.election_id.hex(),
                    "invalid": [wrong_key, wrong_proof],
                }
            )
    return out


def ballots() -> Json:
    """Freshly made registrations and ballots; different on every run."""
    tampered_for = {
        ("ranked4", 0),
        ("ranked5_truncation", 2),
        ("pairwise4", 0),
        ("ranked2_ring2", 1),
        ("ranked10_ring16", 30),
        ("pairwise6_ring16", 11),
    }
    return {
        "registrations": _registrations(),
        "cases": [_ballot_case(name, voter, ranking, (name, voter) in tampered_for) for name, voter, ranking in BALLOT_PLAN],
    }


def verify_ballots(data: Json) -> list[str]:
    """What is wrong with a ``ballots`` section; empty when everything in it is as it says."""
    problems: list[str] = []
    for item in data["registrations"]:
        fixture = fixtures()[item["election"]]
        entry = RollEntry.from_obj(item["entry"])
        label = f"registration of voter {item['voter']} in {item['election']}"
        if entry.public != fixture.roll[item["voter"]]:
            problems.append(f"{label}: not that voter's key")
        if not verify_possession(entry.public, entry.proof, fixture.election_id):
            problems.append(f"{label}: the proof does not verify")
        if verify_possession(entry.public, entry.proof, bytes.fromhex(item["other_election_id"])):
            problems.append(f"{label}: the proof verifies for another election")
        for bad in item["invalid"]:
            wrong = RollEntry.from_obj(bad)
            if verify_possession(wrong.public, wrong.proof, fixture.election_id):
                problems.append(f"{label}: a tampered entry verifies")
    seen: set[tuple[str, str]] = set()
    for case in data["cases"]:
        fixture = fixtures()[case["election"]]
        label = f"ballot of voter {case['voter']} in {case['election']}"
        if judge(fixture, case["ballot"]) != VALID:
            problems.append(f"{label}: does not verify")
            continue
        ranking = case["ranking"]
        expected = list(pw.ranking_bits(ranking, fixture.config.n_candidates)) if fixture.pairwise else ranking
        if opened(fixture, case["ballot"]) != expected:
            problems.append(f"{label}: does not open to its ranking")
        image = lsag.key_image(fixture.secrets[case["voter"]], fixture.election_id).to_hex()
        if case["key_image"] != image or case["ballot"]["signature"]["key_image"] != image:
            problems.append(f"{label}: not that voter's key image")
        if (case["election"], image) in seen:
            problems.append(f"{label}: a second ballot with the same key image")
        seen.add((case["election"], image))
        if case["ballot"]["ring_index"] != ring_of(fixture.rings, fixture.roll[case["voter"]]):
            problems.append(f"{label}: names another ring")
        tx = Tx.decode(bytes.fromhex(case["tx"]["encoded"]))
        if (
            tx.is_signed
            or tx.chain_id != fixture.config.chain_id
            or tx.type != BALLOT_TX_TYPE
            or tx.to_obj()["payload"] != ballot_payload(case["ballot"])
            or tx.tx_id.hex() != case["tx"]["tx_id"]
            or tx.content_id.hex() != case["tx"]["content_id"]
        ):
            problems.append(f"{label}: its transaction is not the unsigned ballot_cast of the ballot")
        for bad in case["tampered"]:
            verdict = judge(fixture, bad["ballot"])
            if verdict == VALID:
                problems.append(f"{label}: tampered copy accepted ({bad['why']})")
            elif verdict != bad["verdict"]:
                problems.append(f"{label}: tampered copy judged {verdict}, recorded {bad['verdict']} ({bad['why']})")
    return problems


# -- the file ----------------------------------------------------------------------------


def build() -> Json:
    """The whole vectors document, with freshly made ballots."""
    return {
        "format": "medivote-ballot-vectors",
        "version": VERSION,
        "generator": "tools/gen_ballot_vectors.py",
        "note": "Test data.  Every secret here is derived from a public label and protects nothing.",
        "deterministic": deterministic(),
        "ballots": ballots(),
    }


def dumps(document: Json) -> str:
    """The file's text: plain ASCII JSON, sorted keys, one space of indent."""
    return json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


def write(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(build()), encoding="ascii")


@functools.lru_cache(maxsize=1)
def _deterministic_text() -> str:
    """The deterministic part as text; it cannot change within one process."""
    return dumps({"d": deterministic()})


def check(path: Path) -> list[str]:
    """What is wrong with the vectors file at ``path``; empty when it is current."""
    try:
        document = json.loads(path.read_text(encoding="ascii"))
    except (OSError, ValueError) as exc:
        return [f"cannot read {path}: {exc}"]
    problems: list[str] = []
    if not isinstance(document, dict) or document.get("version") != VERSION:
        return [f"{path} is not a version {VERSION} ballot vectors file"]
    # Compare as text: a lone surrogate and its replacement are different
    # strings, but equal dictionaries could still hide a reordered list.
    if dumps({"d": document.get("deterministic")}) != _deterministic_text():
        problems.append("the deterministic part is stale: run python3 tools/gen_ballot_vectors.py")
    try:
        problems.extend(verify_ballots(document["ballots"]))
    except (LookupError, TypeError, ValueError, AttributeError, MediVoteError) as exc:
        problems.append(f"the stored ballots cannot be read: {exc!r}")
    return problems


# -- the second file: hedged randomness, text rules, seeded rings ----------------------


@contextlib.contextmanager
def stuck_generator(byte: int) -> Iterator[None]:
    """Make ``secrets.token_bytes`` return only ``byte``; any unhedged draw is an error.

    ``secrets.randbelow`` is what :func:`medivote.crypto.group.random_scalar`
    draws from.  Nothing a voter does while casting may use it bare: every
    scalar has to come through a tagged hash that also takes a secret.
    """

    def unhedged(_: int) -> int:
        raise AssertionError("an unhedged random draw was made while casting")

    with (
        mock.patch.object(secrets, "token_bytes", lambda count=32: bytes([byte]) * count),
        mock.patch.object(secrets, "randbelow", unhedged),
    ):
        yield


#: What the broken generator is stuck on.  0x00 and 0xff are not even scalars
#: when repeated 32 times, which the hedged derivation must not care about.
STUCK_BYTES = (0x00, 0x5A, 0xFF)

#: (election, voter, ranking) of the ballots made with a stuck generator.
STUCK_BALLOTS: tuple[tuple[str, int, tuple[int, ...]], ...] = (
    ("ranked4", 0, (2, 0, 3, 1)),
    ("ranked4", 0, (2, 0, 1, 3)),
    ("ranked5_truncation", 3, (4, 1)),
    ("ranked5_truncation", 3, ()),
    ("pairwise4", 1, (3, 1, 0, 2)),
    ("pairwise4", 1, (3, 1, 2, 0)),
    ("pairwise3", 2, (1, 2, 0)),
)


def _stuck_ballot(name: str, voter: int, ranking: tuple[int, ...], byte: int) -> Json:
    fixture = fixtures()[name]
    secret = fixture.secrets[voter]
    cast = cast_pairwise_ballot if fixture.pairwise else cast_ranked_ballot
    with stuck_generator(byte):
        ballot = cast(fixture.config, fixture.election_key, fixture.rings, secret, ranking)
    obj = ballot.to_obj()
    assert judge(fixture, obj) == VALID
    case: Json = {"election": name, "voter": voter, "ranking": list(ranking), "stuck": byte, "ballot": obj}
    image = lsag.key_image(secret, fixture.election_id)
    if fixture.pairwise:
        n = fixture.config.n_candidates
        case["hedges"] = [h.hex() for h in encryption_hedges(secret, fixture.election_id, image, n)]
        case["hedges_second_attempt"] = [
            h.hex() for h in encryption_hedges(secret, fixture.election_id, image, n, 1)
        ]
    else:
        case["hedges"] = [seal_hedge(secret, ballot_context(fixture.election_id, image)).hex()]
    return case


def hedge_vectors() -> Json:
    key = base_mul(vector_key("hedge/key"))
    other_key = base_mul(vector_key("hedge/key", 1))
    hedge = tagged_hash("vectors/hedge", b"slot 0")
    other_hedge = tagged_hash("vectors/hedge", b"slot 1")
    long_hedge = bytes(range(256)) * 4
    encryptions = []
    for byte in STUCK_BYTES:
        for which, k in (("key", key), ("other key", other_key)):
            for label, h in (("slot 0", hedge), ("slot 1", other_hedge), ("1024 bytes", long_hedge)):
                for message in (0, 1, 2, N - 1, -1, N + 1):
                    with stuck_generator(byte):
                        ct, r = elgamal.encrypt(k, message, hedge=h)
                        assert r == elgamal.hedged_randomness(h, k, message)
                    encryptions.append(
                        {
                            "stuck": byte,
                            "why": f"{which}, {label}",
                            "key": k.to_hex(),
                            "hedge": h.hex(),
                            "message": str(message),
                            "randomness": scalar_to_hex(r),
                            "ciphertext": ct.to_obj(),
                        }
                    )
    # The property the whole thing exists for: under one stuck generator no
    # two different (key, slot, message mod N) share their randomness.
    by_input: dict[tuple[Any, ...], str] = {}
    for item in encryptions:
        by_input.setdefault(
            (item["stuck"], item["key"], item["hedge"], int(item["message"]) % N), item["randomness"]
        )
    for byte in STUCK_BYTES:
        used = [r for (stuck, *_), r in by_input.items() if stuck == byte]
        assert len(set(used)) == len(used)

    boxes = []
    for byte in STUCK_BYTES:
        for plaintext, context, h in (
            (b"", b"", hedge),
            (b"\x00\x02\x01\x00\x00\x00", b"ballot context", hedge),
            (b"\x00\x02\x00\x01\x00\x00", b"ballot context", hedge),
            (b"\x00\x02\x01\x00\x00\x00", b"another context", hedge),
            (b"\x00\x02\x01\x00\x00\x00", b"ballot context", other_hedge),
            (bytes(range(200)), bytes(32), long_hedge),
        ):
            with stuck_generator(byte):
                box = kem.seal(key, plaintext, context, hedge=h)
            assert kem.open_box(vector_key("hedge/key"), box, context) == plaintext
            boxes.append(
                {
                    "stuck": byte,
                    "recipient": key.to_hex(),
                    "plaintext": plaintext.hex(),
                    "context": context.hex(),
                    "hedge": h.hex(),
                    "box": box.to_obj(),
                }
            )
    for byte in STUCK_BYTES:
        ephemerals = [item["box"]["ephemeral"] for item in boxes if item["stuck"] == byte]
        assert len(set(ephemerals)) == len(ephemerals)

    cases = [
        _stuck_ballot(name, voter, ranking, byte)
        for name, voter, ranking in STUCK_BALLOTS
        for byte in STUCK_BYTES
    ]
    # Within a pairwise ballot no two ciphertexts share their randomness (the
    # first components would be equal), stuck generator or not.
    for case in cases:
        if "ciphertexts" in case["ballot"]:
            firsts = [ct["a"] for ct in case["ballot"]["ciphertexts"]]
            assert len(set(firsts)) == len(firsts)
    return {"stuck_bytes": list(STUCK_BYTES), "encryptions": encryptions, "boxes": boxes, "ballots": cases}


def _judge_config(obj: Json) -> str | None:
    """The election id of the definition ``obj`` as hex, or ``None`` when Python refuses it."""
    try:
        config = ElectionConfig.from_obj(obj)
        config.validate()
        return config.election_id.hex()
    except MediVoteError:
        return None


def text_vectors() -> Json:
    base = fixtures()["ranked4"].config.to_obj()
    titles = [
        "plain",
        "soft­hyphen",
        "grapheme͏joiner",
        "hangulᅟfiller",
        "hangulᅠfiller",
        "khmer឴vowel",
        "khmer឵vowel",
        "mongolian᠋selector",
        "mongolian᠏selector",
        "mongolian᠐digit",
        "invisible⁡apply",
        "invisible⁤plus",
        "deprecated⁪control",
        "deprecated⁯control",
        "hangulㅤfiller",
        "halfwidthﾠfiller",
        "non﷐character",
        "non﷯character",
        "arabicﷰligature",
        "special￰",
        "annotation￻",
        "object￼replacement",
        "replacement�character",
        "non￾character",
        "non￿character",
        "plane one\U0001fffenon",
        "plane one\U0001ffffnon",
        "plane sixteen\U0010fffenon",
        "plane sixteen\U0010ffffnon",
        "plane sixteen\U0010fffdprivate",
        "shorthand\U0001bca0control",
        "shorthand\U0001bca3control",
        "shorthand\U0001bca4after",
        "musical\U0001d173control",
        "musical\U0001d17acontrol",
        "musical\U0001d17bafter",
        "tag\U000e0001character",
        "tag\U000e007fcharacter",
        "selector\U000e0100supplement",
        "selector\U000e0fffend",
        "after\U000e1000tags",
        "before\U000dfffdtags",
        "braille ⠀ inside",
        "⠀braille first",
        "braille last⠀",
        "zero‌width non-joiner inside",
        "zero‍width joiner inside",
        "‌non-joiner first",
        "‍joiner first",
        "non-joiner last‌",
        "joiner last‍",
        "emoji ❤️ presentation",
        "selector last ❤️",
        "️selector first",
        "︀selector first",
        "selector︀inside",
        "after selectors︐inside",
        "family \U0001f468‍\U0001f469‍\U0001f467",
        "lone \ud800 surrogate",
        "word⁠joiner",
        "zero​width space",
        "byte order﻿mark",
        "right‮to left",
        " leading space",
        "trailing space ",
        "　ideographic first",
    ]
    title_cases = []
    for title in titles:
        obj = copy.deepcopy(base)
        obj["title"] = title
        title_cases.append({"title": title, "election_id": _judge_config(obj)})
    candidate_sets = [
        ("distinct names", ["Alice", "Bob"]),
        ("equal names", ["Alice", "Alice"]),
        ("twins: a zero width joiner inside one", ["Alice", "Ali‍ce"]),
        ("twins: a zero width non-joiner inside one", ["Alice", "Ali‌ce", "Bob"]),
        ("twins: a variation selector inside one", ["Alice", "Bob", "Alic️e"]),
        ("twins: a variation selector at the end of one", ["Alice", "Alice️"]),
        ("twins: different invisible characters in each", ["Ali‌ce", "Ali‍ce"]),
        ("twins: the same emoji with and without its presentation selector", ["❤", "❤️"]),
        ("not twins: the invisible character is the only difference from a third name", ["Al‍ice", "Alicia"]),
        ("not twins: another normalisation form (known limit)", ["é", "é"]),
        ("not twins: a look-alike letter of another script (known limit)", ["Alice", "Аlice"]),
        ("a soft hyphen inside a name", ["Alice", "Al­ice"]),
        ("a tag character inside a name", ["Alice", "Bob\U000e0041"]),
        ("a joiner at the start of a name", ["‍Alice", "Bob"]),
        ("a joiner at the end of a name", ["Alice‍", "Bob"]),
        ("a blank Braille pattern as a whole name", ["Alice", "⠀"]),
        ("a Hangul filler as a whole name", ["Alice", "ㅤ"]),
    ]
    candidate_cases = []
    for why, names in candidate_sets:
        obj = copy.deepcopy(base)
        obj["candidates"] = names
        candidate_cases.append({"why": why, "candidates": names, "election_id": _judge_config(obj)})
    trustee_names = ["", "Trustee", "Tru­stee", "Tru‍stee", "‍Trustee", "Trustee⠀", "Tr\U000e0020ustee"]
    trustee_cases = []
    for name in trustee_names:
        obj = copy.deepcopy(base)
        obj["trustees"][0]["name"] = name
        trustee_cases.append({"name": name, "election_id": _judge_config(obj)})
    assert any(case["election_id"] for case in title_cases) and not all(case["election_id"] for case in title_cases)
    return {"base": base, "titles": title_cases, "candidates": candidate_cases, "trustee_names": trustee_cases}


def ring_vectors() -> Json:
    election_id = fixtures()["ranked4"].election_id
    other = fixtures()["pairwise4"].election_id
    keys = [base_mul(vector_key("roll", i)) for i in range(23)]
    seeds = [bytes(32), bytes([0xA5]) * 32, tagged_hash("vectors/ring-seed", b"1")]
    seeded = []
    for election in (election_id, other):
        for count, ring_size in ((2, 2), (5, 2), (9, 4), (10, 4), (23, 5), (23, 16)):
            roll = keys[:count]
            plain = assign_rings(election, roll, ring_size)
            for seed in seeds:
                rings = assign_rings(election, roll, ring_size, seed=seed)
                assert rings == assign_rings(election, list(reversed(roll)), ring_size, seed=seed)
                seeded.append(
                    {
                        "election_id": election.hex(),
                        "ring_size": ring_size,
                        "seed": seed.hex(),
                        "roll": [key.to_hex() for key in roll],
                        "rings": [[key.to_hex() for key in ring] for ring in rings],
                        "same_as_unseeded": rings == plain,
                    }
                )
    assert not all(case["same_as_unseeded"] for case in seeded)
    negations = []
    for why, roll in (
        ("a key and its negation", [keys[0], -keys[0]]),
        ("a key and its negation among others", [keys[0], keys[1], keys[2], -keys[1], keys[3]]),
        ("the negation first", [-keys[4], keys[5], keys[4]]),
        ("no negation (control)", [keys[0], keys[1], -keys[2]]),
    ):
        try:
            assign_rings(election_id, roll, 2)
            refused = False
        except ValidationError:
            refused = True
        negations.append({"why": why, "roll": [key.to_hex() for key in roll], "refused": refused})
    assert [case["refused"] for case in negations] == [True, True, True, False]
    key_ids = [
        {"key": key.to_hex(), "negation": (-key).to_hex(), "id": roll_key_id(key).hex()}
        for key in keys[:4]
    ]
    assert all(roll_key_id(key) == roll_key_id(-key) for key in keys[:4])
    return {"seeded": seeded, "negations": negations, "key_ids": key_ids}


@functools.lru_cache(maxsize=1)
def build_v2_text() -> str:
    """The whole second vectors file as text.  Deterministic: nothing in it is random."""
    return dumps(
        {
            "format": "medivote-voterside-vectors",
            "version": V2_VERSION,
            "generator": "tools/gen_ballot_vectors.py",
            "note": "Test data.  Every secret here is derived from a public label and protects nothing.",
            "hedge": hedge_vectors(),
            "text": text_vectors(),
            "rings": ring_vectors(),
        }
    )


def write_v2(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build_v2_text(), encoding="ascii")


def check_v2(path: Path) -> list[str]:
    """What is wrong with the second vectors file at ``path``; empty when it is current."""
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, ValueError) as exc:
        return [f"cannot read {path}: {exc}"]
    if text != build_v2_text():
        return [f"{path} is stale: run python3 tools/gen_ballot_vectors.py"]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_PATH, help="file to write or check")
    parser.add_argument("--check", action="store_true", help="verify the file instead of writing it")
    parser.add_argument(
        "--v2-out", type=Path, default=V2_PATH, help="the second (fully deterministic) file to write or check"
    )
    parser.add_argument("--only-v2", action="store_true", help="leave the first file alone")
    args = parser.parse_args(argv)
    if args.check:
        problems = ([] if args.only_v2 else check(args.out)) + check_v2(args.v2_out)
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    if not args.only_v2:
        write(args.out)
        print(f"wrote {args.out}")
    write_v2(args.v2_out)
    print(f"wrote {args.v2_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
