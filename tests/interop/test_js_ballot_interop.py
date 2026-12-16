"""Ballots, registrations, transactions and key files: JavaScript against Python, both ways.

JavaScript to Python: ``web/tests/ballot.test.mjs`` casts ballots of both kinds
(and tampers with them) and, with ``MEDIVOTE_BALLOT_OUT`` set, writes them to a
file.  The tests here judge every one with the Python code: the honest ballots
must verify and open to their rankings, the tampered ones must be refused, at
the same stage JavaScript refused them.  ``web/tests/keyfile.test.mjs`` writes a
voter key file with ``MEDIVOTE_KEYFILE_OUT`` set, and the Python keystore must
open it.

Python to JavaScript: a ballot vectors file is generated afresh (new ballots on
every run) and the JavaScript tests check it (``MEDIVOTE_BALLOT_VECTORS``); a
file whose "valid" ballot was replaced by a tampered copy must make that run
fail.  A key file written by ``VoterKey.save`` must load in JavaScript
(``MEDIVOTE_KEYFILE_IN``).

Skipped when ``node`` is not on the PATH.  Like ``test_js_interop.py`` this file
starts processes: always ``node``, with a fixed argument list and no shell.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from medivote.chain.tx import unsigned_tx
from medivote.codec import canonical_loads
from medivote.crypto import keystore
from medivote.crypto import ring as lsag
from medivote.crypto.group import base_mul, scalar_from_bytes
from medivote.errors import CryptoError
from medivote.protocol import pairwise as pw
from medivote.protocol.roll import RollEntry, ring_of, verify_possession
from medivote.protocol.voter import KEY_KIND, VoterKey
from tests.unit.test_ballot_vectors import ROOT, load_ballot_generator

gen = load_ballot_generator()

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

Json = dict[str, Any]
TIMEOUT_SECONDS = 180

# The only files node is asked to run, and the only test titles it is asked for.
BALLOT_TEST = "web/tests/ballot.test.mjs"
VECTOR_TESTS = (
    "web/tests/election.test.mjs",
    "web/tests/roll.test.mjs",
    "web/tests/ballot.test.mjs",
    "web/tests/pairwise.test.mjs",
    "web/tests/tx.test.mjs",
    "web/tests/merkle.test.mjs",
)
KEYFILE_TEST = "web/tests/keyfile.test.mjs"
MAKE_TITLE = "interop: ballots of both kinds cast here, written for Python when MEDIVOTE_BALLOT_OUT is set"
RANKED_TITLE = "ballot: ranked ballots cast in Python verify here and open to their rankings"
PAIRWISE_TITLE = "pairwise: ballots cast in Python verify here and hold the bits of their rankings"
RANKED_TAMPER_TITLE = "ballot: tampered ranked ballots from Python are refused here, at the same stage"
PAIRWISE_TAMPER_TITLE = "pairwise: tampered ballots from Python are refused here, at the same stage"
TX_TITLE = "tx: the ballot transaction of every Python ballot is rebuilt byte for byte"
KEYFILE_OUT_TITLE = "keyfile interop: a key file written here, for Python when MEDIVOTE_KEYFILE_OUT is set"
KEYFILE_IN_TITLE = "keyfile interop: a key file written by Python opens here when MEDIVOTE_KEYFILE_IN is set"
TITLES = (
    MAKE_TITLE,
    RANKED_TITLE,
    PAIRWISE_TITLE,
    RANKED_TAMPER_TITLE,
    PAIRWISE_TAMPER_TITLE,
    TX_TITLE,
    KEYFILE_OUT_TITLE,
    KEYFILE_IN_TITLE,
)
ENVIRONMENT_NAMES = ("MEDIVOTE_BALLOT_OUT", "MEDIVOTE_BALLOT_VECTORS", "MEDIVOTE_KEYFILE_OUT", "MEDIVOTE_KEYFILE_IN")

#: A test password, not a secret: it protects test keys derived from public labels.
PASSWORD = "correct horse éΩ battery"


def run_node(files: tuple[str, ...], title: str | None = None, **extra: Path) -> subprocess.CompletedProcess[bytes]:
    """Run ``node --test`` on some of the test files above, from the repository root."""
    assert NODE is not None
    assert set(files) <= {*VECTOR_TESTS, KEYFILE_TEST} and set(extra) <= set(ENVIRONMENT_NAMES)
    options: tuple[str, ...] = ("--test", "--test-reporter=tap")
    if title is not None:
        assert title in TITLES
        options = (*options, "--test-name-pattern=^" + re.escape(title) + "$")
    env = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP") if name in os.environ}
    env.update({name: str(path) for name, path in extra.items()})
    return subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [NODE, *options, *files], cwd=ROOT, env=env, capture_output=True, timeout=TIMEOUT_SECONDS, check=False
    )


def tap_summary(result: subprocess.CompletedProcess[bytes]) -> dict[str, int]:
    """The counters at the end of a TAP report (``# pass 12`` and so on)."""
    found = re.findall(r"^# (tests|pass|fail|cancelled|skipped) (\d+)$", result.stdout.decode("utf-8", "replace"), re.MULTILINE)
    return {name: int(count) for name, count in found}


def describe(result: subprocess.CompletedProcess[bytes]) -> str:
    return f"exit {result.returncode}\n{result.stdout.decode('utf-8', 'replace')[-4000:]}\n{result.stderr!r}"


def assert_ran(result: subprocess.CompletedProcess[bytes], at_least: int = 1) -> None:
    """Node ran at least ``at_least`` tests and all of them passed."""
    summary = tap_summary(result)
    assert result.returncode == 0, describe(result)
    assert summary.get("fail") == 0 and summary.get("cancelled") == 0, describe(result)
    assert summary.get("pass", 0) >= at_least, describe(result)


def assert_failed(result: subprocess.CompletedProcess[bytes]) -> None:
    summary = tap_summary(result)
    assert result.returncode != 0 and summary.get("fail", 0) >= 1, describe(result)


# -- JavaScript to Python ----------------------------------------------------------------------


@pytest.fixture(scope="module")
def js(tmp_path_factory: pytest.TempPathFactory) -> Json:
    """What the JavaScript code cast, decoded strictly (it must be canonical JSON)."""
    path = tmp_path_factory.mktemp("js-ballots") / "ballots.json"
    result = run_node((BALLOT_TEST,), MAKE_TITLE, MEDIVOTE_BALLOT_OUT=path)
    assert_ran(result)
    document: Json = canonical_loads(path.read_bytes())
    assert document["format"] == "medivote-js-ballot-interop" and document["version"] == 1
    return document


def test_javascript_ballots_cover_both_modes_truncation_and_small_and_large_rings(js: Json) -> None:
    seen: set[tuple[bool, int, int, bool]] = set()
    for case in js["cases"]:
        fixture = gen.fixtures()[case["election"]]
        ring = fixture.rings[case["ballot"]["ring_index"]]
        n = fixture.config.n_candidates
        seen.add((fixture.pairwise, n, len(ring), len(case["ranking"]) < n))
    for pairwise in (False, True):
        mine = [entry for entry in seen if entry[0] is pairwise]
        assert len({entry[1] for entry in mine}) >= 3
        assert min(entry[2] for entry in mine) == 2 and max(entry[2] for entry in mine) >= 16
    assert any(entry[3] for entry in seen) and any(case["ranking"] == [] for case in js["cases"])
    assert sum(1 for case in js["cases"] if len(case["tampered"]) >= 15) >= 5


def test_javascript_ballots_verify_in_python_and_open_to_their_rankings(js: Json) -> None:
    images: set[tuple[str, str]] = set()
    for case in js["cases"]:
        fixture = gen.fixtures()[case["election"]]
        label = f"{case['election']} voter {case['voter']}"
        assert gen.judge(fixture, case["ballot"]) == gen.VALID, label
        ranking = case["ranking"]
        expected = list(pw.ranking_bits(ranking, fixture.config.n_candidates)) if fixture.pairwise else ranking
        assert gen.opened(fixture, case["ballot"]) == expected, label
        image = lsag.key_image(fixture.secrets[case["voter"]], fixture.election_id).to_hex()
        assert case["key_image"] == image == case["ballot"]["signature"]["key_image"], label
        assert case["ballot"]["ring_index"] == ring_of(fixture.rings, fixture.roll[case["voter"]]), label
        assert (case["election"], image) not in images
        images.add((case["election"], image))


def test_javascript_tampered_ballots_are_refused_by_python_at_the_same_stage(js: Json) -> None:
    count = 0
    for case in js["cases"]:
        fixture = gen.fixtures()[case["election"]]
        for bad in case["tampered"]:
            verdict = gen.judge(fixture, bad["ballot"])
            assert verdict != gen.VALID, f"{case['election']}: Python accepts: {bad['why']}"
            assert bad["verdict"] != gen.VALID and verdict == bad["verdict"], f"{case['election']}: {bad['why']}"
            count += 1
    assert count >= 100


def test_javascript_ballot_transactions_are_the_bytes_python_builds(js: Json) -> None:
    for case in js["cases"]:
        fixture = gen.fixtures()[case["election"]]
        tx = unsigned_tx(fixture.config.chain_id, gen.BALLOT_TX_TYPE, gen.ballot_payload(case["ballot"]))
        assert case["tx"] == {"encoded": tx.encode().hex(), "tx_id": tx.tx_id.hex(), "content_id": tx.content_id.hex()}
        assert set(tx.payload) == {"ballot", "election_id"} and tx.payload["election_id"] == fixture.election_id.hex()


def test_javascript_ballot_transactions_are_what_the_chain_module_builds(js: Json) -> None:
    """Once ``medivote.election.txs`` is in the tree: the JavaScript transaction is its ``ballot_cast``."""
    txs = pytest.importorskip("medivote.election.txs", reason="the election transaction module is not merged yet")
    for case in js["cases"]:
        fixture = gen.fixtures()[case["election"]]
        built = txs.ballot_cast(fixture.config.chain_id, gen.decode_ballot(fixture, case["ballot"]))
        assert built.encode().hex() == case["tx"]["encoded"]


def test_javascript_registrations_verify_in_python(js: Json) -> None:
    assert len(js["registrations"]) >= 2
    other = gen.fixtures()["ranked5_truncation"].election_id
    for item in js["registrations"]:
        fixture = gen.fixtures()[item["election"]]
        entry = RollEntry.from_obj(item["entry"])
        assert entry.public == fixture.roll[item["voter"]]
        assert verify_possession(entry.public, entry.proof, fixture.election_id)
        assert not verify_possession(entry.public, entry.proof, other)


# -- Python to JavaScript ----------------------------------------------------------------------


@pytest.fixture(scope="module")
def fresh(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A vectors file with ballots made just now by the Python code."""
    path = tmp_path_factory.mktemp("ballot-vectors") / "ballot_v1.json"
    gen.write(path)
    return path


def test_fresh_python_ballots_pass_in_javascript(fresh: Path) -> None:
    for title in (RANKED_TITLE, PAIRWISE_TITLE, RANKED_TAMPER_TITLE, PAIRWISE_TAMPER_TITLE, TX_TITLE):
        files = tuple(name for name in VECTOR_TESTS if title.split(":")[0] in name)
        assert len(files) == 1
        assert_ran(run_node(files, title, MEDIVOTE_BALLOT_VECTORS=fresh))


@pytest.mark.slow
def test_every_javascript_test_passes_on_fresh_python_vectors(fresh: Path) -> None:
    assert_ran(run_node(VECTOR_TESTS, MEDIVOTE_BALLOT_VECTORS=fresh), at_least=40)


@pytest.mark.parametrize(
    ("election", "title"),
    [("ranked4", RANKED_TITLE), ("ranked10_ring16", RANKED_TITLE), ("pairwise4", PAIRWISE_TITLE), ("pairwise6_ring16", PAIRWISE_TITLE)],
)
def test_javascript_refuses_a_tampered_python_ballot_passed_off_as_valid(
    fresh: Path, tmp_path: Path, election: str, title: str
) -> None:
    document = json.loads(fresh.read_text(encoding="ascii"))
    case = next(case for case in document["ballots"]["cases"] if case["election"] == election and case["tampered"])
    bad = next(item for item in case["tampered"] if item["verdict"] == gen.INVALID and "signature" in item["why"])
    case["ballot"] = copy.deepcopy(bad["ballot"])
    path = tmp_path / "tampered.json"
    path.write_text(gen.dumps(document), encoding="ascii")
    files = tuple(name for name in VECTOR_TESTS if title.split(":")[0] in name)
    assert_failed(run_node(files, title, MEDIVOTE_BALLOT_VECTORS=path))


def test_javascript_refuses_a_valid_python_ballot_passed_off_as_tampered(fresh: Path, tmp_path: Path) -> None:
    """The JavaScript tamper tests really judge each copy: a valid ballot among them fails the run."""
    for election, title in (("ranked4", RANKED_TAMPER_TITLE), ("pairwise4", PAIRWISE_TAMPER_TITLE)):
        document = json.loads(fresh.read_text(encoding="ascii"))
        case = next(case for case in document["ballots"]["cases"] if case["election"] == election and case["tampered"])
        case["tampered"][0]["ballot"] = copy.deepcopy(case["ballot"])
        path = tmp_path / f"{election}.json"
        path.write_text(gen.dumps(document), encoding="ascii")
        files = tuple(name for name in VECTOR_TESTS if title.split(":")[0] in name)
        assert_failed(run_node(files, title, MEDIVOTE_BALLOT_VECTORS=path))


# -- the voter's key file ------------------------------------------------------------------------


def test_a_javascript_key_file_opens_in_python(tmp_path: Path) -> None:
    path = tmp_path / "voter.key.json"
    assert_ran(run_node((KEYFILE_TEST,), KEYFILE_OUT_TITLE, MEDIVOTE_KEYFILE_OUT=path))
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["password"] == PASSWORD
    keyfile = tmp_path / "voter.json"
    keyfile.write_bytes(bytes.fromhex(document["file_hex"]))
    obj = keystore.load_keyfile(keyfile)  # strict: canonical JSON, the exact field set
    assert obj["kdf"] == "scrypt" and obj["cipher"] == "aes-256-gcm" and obj["kind"] == KEY_KIND
    assert keystore.MIN_SCRYPT_N <= obj["n"] <= keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N
    kind, raw = keystore.decrypt_key(obj, PASSWORD)
    assert kind == KEY_KIND and base_mul(scalar_from_bytes(raw)).to_hex() == obj["public"] == document["public"]
    voter = VoterKey.load(keyfile, PASSWORD)
    assert voter.public.to_hex() == document["public"]
    with pytest.raises(CryptoError):
        VoterKey.load(keyfile, PASSWORD + "x")
    # The page writes the default cost a Python reader accepts without being told to.
    assert document["default_n"] == keystore.DEFAULT_SCRYPT_N


def test_a_python_key_file_opens_in_javascript(tmp_path: Path) -> None:
    voter = VoterKey(secret=gen.vector_key("keyfile/python"))
    keyfile = tmp_path / "voter.json"
    voter.save(keyfile, PASSWORD, scrypt_n=2**12)
    request = tmp_path / "request.json"
    request.write_text(
        json.dumps({"file_hex": keyfile.read_bytes().hex(), "password": PASSWORD, "public": voter.public.to_hex()}),
        encoding="utf-8",
    )
    assert_ran(run_node((KEYFILE_TEST,), KEYFILE_IN_TITLE, MEDIVOTE_KEYFILE_IN=request))
    # A request that names another public key must fail: the JavaScript test really compares.
    request.write_text(
        json.dumps({"file_hex": keyfile.read_bytes().hex(), "password": PASSWORD, "public": base_mul(5).to_hex()}),
        encoding="utf-8",
    )
    assert_failed(run_node((KEYFILE_TEST,), KEYFILE_IN_TITLE, MEDIVOTE_KEYFILE_IN=request))
