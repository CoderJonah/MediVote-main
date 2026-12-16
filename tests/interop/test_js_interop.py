"""The JavaScript cryptography under ``web/`` against the Python node, both ways.

JavaScript to Python: ``web/tests/interop_make.mjs`` prints proofs, ring
signatures, ciphertexts and sealed boxes made by the JavaScript code; the tests
here check that they prove the statements Python expects, and verify and open
them with the Python code.

Python to JavaScript: a vectors file is generated afresh (new proofs on every
run) and ``web/tests/vectors.test.mjs`` checks it with Node; files that were
tampered with must make that run fail.

Skipped when ``node`` is not on the PATH.  This is the one test file allowed
to start a process: always ``node``, with a fixed argument list and no shell.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

import pytest

from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto import bitproof, elgamal, kem, ring, sigma
from medivote.crypto.group import G, N, Point, base_mul, hash_to_point, scalar_from_hex, scalar_to_hex
from medivote.errors import CryptoError, InvalidProof
from tests.interop import ROOT, load_generator

gen = load_generator()

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

Json = dict[str, Any]
TIMEOUT_SECONDS = 120

# The only command lines this file runs (after the path of node itself): the
# generator, and the vectors test with or without one of the title patterns below.
MAKE_ARGUMENTS = ("web/tests/interop_make.mjs",)
VECTORS_TEST = "web/tests/vectors.test.mjs"
QUICK_PATTERN = "^(the file|codec|hash|group|ring: |elgamal|kem|schnorr|dleq|ciphertexts|sealed boxes)"

# Titles in web/tests/vectors.test.mjs.
HASH_TEST = "hash: tagged hashes, object hashes, hash to scalar, hash to point, challenges"
PROOF_TESTS = {
    "schnorr": "schnorr proofs made in Python verify, tampered ones do not",
    "dleq": "dleq proofs made in Python verify, tampered ones do not",
    "ring": "ring signatures made in Python verify, tampered ones do not, and key images agree",
    "set_membership": "set-membership proofs made in Python verify, tampered ones do not",
    "elgamal": "ciphertexts made in Python decrypt",
    "sealed_box": "sealed boxes made in Python open, tampered ones do not",
}
HEAVY = ("ring", "set_membership")

RING_SIZES = (1, 2, 3, 8, 32)


def vectors_arguments(pattern: str | None = None) -> tuple[str, ...]:
    """Arguments that run the vectors test; with a pattern, only the tests whose title matches."""
    # Options go before the file: node hands whatever follows it to the script.
    options: tuple[str, ...] = ("--test", "--test-reporter=tap")
    if pattern is not None:
        assert pattern == QUICK_PATTERN or pattern == HASH_TEST or pattern in PROOF_TESTS.values()
        options = (*options, f"--test-name-pattern={pattern}")
    return (*options, VECTORS_TEST)


def run_node(arguments: tuple[str, ...], vectors: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run node from the repository root with a small, fixed environment."""
    assert NODE is not None
    env = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP") if name in os.environ}
    if vectors is not None:
        env["MEDIVOTE_VECTORS"] = str(vectors)
    return subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [NODE, *arguments], cwd=ROOT, env=env, capture_output=True, timeout=TIMEOUT_SECONDS, check=False
    )


def tap_results(result: subprocess.CompletedProcess[bytes]) -> dict[str, bool]:
    """Top-level test titles of a TAP report, with whether each passed."""
    found = re.findall(r"^(ok|not ok) \d+ - (.*)$", result.stdout.decode("utf-8", "replace"), re.MULTILINE)
    return {title: status == "ok" for status, title in found}


def describe(result: subprocess.CompletedProcess[bytes]) -> str:
    return f"exit {result.returncode}\n{result.stdout.decode('utf-8', 'replace')[-4000:]}\n{result.stderr!r}"


def _bump(scalar_hex: str) -> str:
    return scalar_to_hex(scalar_from_hex(scalar_hex) % (N - 1) + 1)


def _flip(hex_text: str) -> str:
    data = bytearray.fromhex(hex_text)
    data[0] ^= 1
    return data.hex()


# -- JavaScript to Python --------------------------------------------------------------


@pytest.fixture(scope="module")
def js_output() -> bytes:
    """What ``node web/tests/interop_make.mjs`` printed."""
    result = run_node(MAKE_ARGUMENTS)
    assert result.returncode == 0 and result.stderr == b"", describe(result)
    return result.stdout


@pytest.fixture(scope="module")
def js(js_output: bytes) -> Json:
    """The JavaScript-made document, decoded strictly."""
    document: Json = canonical_loads(js_output)
    return document


@pytest.fixture(scope="module")
def js_proofs(js: Json) -> Json:
    proofs: Json = js["proofs"]
    return proofs


def test_javascript_output_is_canonical_json(js_output: bytes, js: Json) -> None:
    # The JavaScript canonical encoder against the Python one, on a real document.
    assert canonical_bytes(js) == js_output
    assert sorted(js) == ["format", "linked", "note", "proofs", "tally", "version"]
    assert (js["format"], js["version"]) == ("medivote-js-interop", 1)
    assert sorted(js["proofs"]) == sorted(PROOF_TESTS)
    assert {name: len(cases) for name, cases in js["proofs"].items()} == {
        "schnorr": 3,
        "dleq": 3,
        "ring": len(RING_SIZES),
        "set_membership": 8,
        "elgamal": 5,
        "sealed_box": 4,
    }


def test_python_verifies_everything_javascript_made(js: Json, js_proofs: Json) -> None:
    assert gen.verify_proofs(js_proofs) == []
    linked = {name: (js["linked"] if name == "ring" else []) for name in PROOF_TESTS}
    assert gen.verify_proofs(linked) == []


def test_javascript_proofs_differ_from_run_to_run(js_output: bytes, js_proofs: Json) -> None:
    again: Json = canonical_loads(run_node(MAKE_ARGUMENTS).stdout)["proofs"]
    assert gen.verify_proofs(again) == []
    for name in PROOF_TESTS:
        for first, second in zip(js_proofs[name], again[name], strict=True):
            assert first != second, f"{name}: no fresh randomness"


def test_javascript_schnorr_proofs(js_proofs: Json) -> None:
    other = hash_to_point("vectors/base")
    expected = [
        ("g", G, b"interop/schnorr"),
        ("empty-context", G, b""),
        ("other-base", other, b"interop/schnorr/other"),
    ]
    for case, (label, base, context) in zip(js_proofs["schnorr"], expected, strict=True):
        # The statement is the one Python derives from the label, not merely one JavaScript chose.
        public = base * gen.vector_key(f"interop/schnorr/{label}")
        assert (case["base"], case["public"], case["context"]) == (base.to_hex(), public.to_hex(), context.hex())
        proof = sigma.SigmaProof.from_dict(case["proof"])
        assert sigma.schnorr_verify(public, proof, context, base)
        assert not sigma.schnorr_verify(public, sigma.SigmaProof(proof.c, proof.s % (N - 1) + 1), context, base)
        assert not sigma.schnorr_verify(public, sigma.SigmaProof(proof.c % (N - 1) + 1, proof.s), context, base)
        assert not sigma.schnorr_verify(public, proof, context + b"!", base)
        assert not sigma.schnorr_verify(public + G, proof, context, base)
        assert not sigma.schnorr_verify(public, proof, context, base + G)


def test_javascript_dleq_proofs(js_proofs: Json) -> None:
    h = hash_to_point("vectors/base")
    expected = [
        ("g-h", G, h, b"interop/dleq"),
        ("h-g", h, G, b""),
        ("key-ephemeral", G, base_mul(gen.vector_key("interop/dleq/ephemeral")), b"complaint"),
    ]
    for case, (label, b1, b2, context) in zip(js_proofs["dleq"], expected, strict=True):
        x = gen.vector_key(f"interop/dleq/{label}")
        y1, y2 = b1 * x, b2 * x
        assert [case[name] for name in ("b1", "y1", "b2", "y2")] == [p.to_hex() for p in (b1, y1, b2, y2)]
        assert case["context"] == context.hex()
        proof = sigma.SigmaProof.from_dict(case["proof"])
        assert sigma.dleq_verify(b1, y1, b2, y2, proof, context)
        assert not sigma.dleq_verify(b1, y1, b2, y2, sigma.SigmaProof(proof.c, proof.s % (N - 1) + 1), context)
        assert not sigma.dleq_verify(b1, y1, b2, y2, sigma.SigmaProof(proof.c % (N - 1) + 1, proof.s), context)
        assert not sigma.dleq_verify(b1, y1, b2, y2, proof, context + b"!")
        assert not sigma.dleq_verify(b1, y1, b2, y2 + b2, proof, context)
        assert not sigma.dleq_verify(b2, y2, b1, y1, proof, context)


def _ring_keys(size: int) -> tuple[list[int], list[Point]]:
    secrets_ = [gen.vector_key(f"interop/ring/{size}/{i}") for i in range(size)]
    return secrets_, [base_mul(x) for x in secrets_]


def test_javascript_ring_signatures(js_proofs: Json) -> None:
    for case, size in zip(js_proofs["ring"], RING_SIZES, strict=True):
        secrets_, members = _ring_keys(size)
        index = (size * 7) // 10
        message = b"interop/ballot digest/%d" % size
        link_tag = b"interop/election-1" if size != 2 else b""
        assert case["ring"] == [member.to_hex() for member in members]
        assert (case["message"], case["link_tag"]) == (message.hex(), link_tag.hex())
        assert (case["signer_index"], case["signer_secret"]) == (index, scalar_to_hex(secrets_[index]))

        signature = ring.RingSignature.from_obj(case["signature"], expected_size=size)
        assert ring.verify(message, members, signature, link_tag), f"ring of {size}"
        assert signature.key_image == ring.key_image(secrets_[index], link_tag)
        assert signature.to_obj() == case["signature"]

        assert not ring.verify(message + b"!", members, signature, link_tag)
        assert not ring.verify(message, members, signature, link_tag + b"!")
        for field, value in (("c0", _bump(case["signature"]["c0"])), ("key_image", ring.link_base(link_tag).to_hex())):
            changed = ring.RingSignature.from_obj({**case["signature"], field: value}, expected_size=size)
            assert not ring.verify(message, members, changed, link_tag), field
        for position in {0, index, size - 1}:
            responses = list(case["signature"]["s"])
            responses[position] = _bump(responses[position])
            changed = ring.RingSignature.from_obj({**case["signature"], "s": responses}, expected_size=size)
            assert not ring.verify(message, members, changed, link_tag), f"response {position}"
            others = list(members)
            others[position] = others[position] + G
            assert not ring.verify(message, others, signature, link_tag), f"member {position}"
        with pytest.raises(CryptoError):
            ring.RingSignature.from_obj(case["signature"], expected_size=size + 1)


def test_javascript_and_python_signatures_link(js: Json, js_proofs: Json) -> None:
    secrets_, members = _ring_keys(8)
    index = (8 * 7) // 10
    first = ring.RingSignature.from_obj(js_proofs["ring"][RING_SIZES.index(8)]["signature"], expected_size=8)
    same_election, other_election = js["linked"]
    second = ring.RingSignature.from_obj(same_election["signature"], expected_size=8)
    elsewhere = ring.RingSignature.from_obj(other_election["signature"], expected_size=8)
    assert ring.verify(bytes.fromhex(same_election["message"]), members, second, b"interop/election-1")
    assert ring.verify(bytes.fromhex(other_election["message"]), members, elsewhere, b"interop/election-2")
    assert same_election["message"] != js_proofs["ring"][RING_SIZES.index(8)]["message"]
    # Two ballots by one voter in one election share a key image, whichever language signed them.
    mine = ring.sign(b"a ballot signed in Python", members, secrets_[index], b"interop/election-1")
    assert first.key_image == second.key_image == mine.key_image
    assert elsewhere.key_image != first.key_image
    assert elsewhere.key_image == ring.key_image(secrets_[index], b"interop/election-2")


def test_javascript_set_membership_proofs(js_proofs: Json) -> None:
    secret = gen.vector_key("interop/bitproof/key")
    key = base_mul(secret)
    expected: list[tuple[int, tuple[int, ...], bytes]] = [
        (0, (0, 1), b"interop/bit/0"),
        (1, (0, 1), b"interop/bit/1"),
        (1, (0, 1), b""),
        (7, (7,), b"interop/single"),
        (-1, (-1, 0, 5), b"interop/set"),
        (N - 2, (5, 3, N - 2, 10**30, -(10**40)), b"interop/wide"),
        (15, tuple(range(bitproof.MAX_SET_SIZE)), b"interop/largest"),
        (0, (0, 1), b"interop/triple"),
    ]
    for case, (value, allowed, context) in zip(js_proofs["set_membership"], expected, strict=True):
        assert case["key"] == key.to_hex()
        assert case["allowed"] == [str(v) for v in allowed]
        assert case["context"] == context.hex()
        ct = elgamal.Ciphertext.from_obj(case["ciphertext"])
        assert elgamal.decrypt_point(secret, ct) == G * (value % N)
        proof = bitproof.SetMembershipProof.from_obj(case["proof"], expected_size=len(allowed))
        assert bitproof.verify_in_set(key, ct, allowed, proof, context)
        assert proof.to_obj() == case["proof"]

        assert not bitproof.verify_in_set(key, ct, allowed, proof, context + b"!")
        assert not bitproof.verify_in_set(key + G, ct, allowed, proof, context)
        assert not bitproof.verify_in_set(key, elgamal.Ciphertext(ct.a, ct.b + G), allowed, proof, context)
        assert not bitproof.verify_in_set(key, elgamal.Ciphertext(ct.a + G, ct.b), allowed, proof, context)
        assert not bitproof.verify_in_set(key, ct, (allowed[0] + 100, *allowed[1:]), proof, context)
        for field in ("c", "s"):
            for position in {0, len(allowed) - 1}:
                scalars = list(case["proof"][field])
                scalars[position] = _bump(scalars[position])
                changed = bitproof.SetMembershipProof.from_obj({**case["proof"], field: scalars})
                assert not bitproof.verify_in_set(key, ct, allowed, changed, context), f"{field}[{position}]"
        if len(allowed) > 1:
            assert not bitproof.verify_in_set(key, ct, allowed[1:] + allowed[:1], proof, context)
            with pytest.raises(CryptoError):
                bitproof.SetMembershipProof.from_obj(case["proof"], expected_size=len(allowed) - 1)
    for case in js_proofs["set_membership"][:3]:
        ct = elgamal.Ciphertext.from_obj(case["ciphertext"])
        proof = bitproof.SetMembershipProof.from_obj(case["proof"])
        assert bitproof.verify_bit(key, ct, proof, bytes.fromhex(case["context"]))

    triple = js_proofs["set_membership"][-1]
    cx, cy, cz = (elgamal.Ciphertext.from_obj(part) for part in triple["parts"])
    assert (cx + cy - cz).to_obj() == triple["ciphertext"]
    assert [elgamal.decrypt(secret, part, 1) for part in (cx, cy, cz)] == [1, 0, 1]
    assert all("parts" not in case for case in js_proofs["set_membership"][:-1])


def test_javascript_ciphertexts_decrypt(js: Json, js_proofs: Json) -> None:
    secret = gen.vector_key("interop/elgamal/secret")
    key = base_mul(secret)
    for case, message in zip(js_proofs["elgamal"], (0, 1, 2, 250, 70_000), strict=True):
        assert (case["secret"], case["key"], case["message"]) == (scalar_to_hex(secret), key.to_hex(), str(message))
        ct = elgamal.Ciphertext.from_obj(case["ciphertext"])
        assert elgamal.decrypt_point(secret, ct) == G * message
        assert elgamal.decrypt(secret, ct, 70_000) == message
        assert elgamal.decrypt_point(secret + 1, ct) != G * message

    tally = js["tally"]
    assert (tally["secret"], tally["key"]) == (scalar_to_hex(secret), key.to_hex())
    votes = [int(text) for text in tally["votes"]]
    encrypted = [elgamal.Ciphertext.from_obj(obj) for obj in tally["ciphertexts"]]
    assert votes == [1, 0, 1, 1, 0, 1, 1] and int(tally["total"]) == sum(votes) == 5
    assert [elgamal.decrypt(secret, ct, 1) for ct in encrypted] == votes
    # The homomorphic operations give the very same ciphertexts in both languages.
    total = elgamal.sum_ciphertexts(encrypted)
    assert total.to_obj() == tally["sum"]
    assert total.scale(3).to_obj() == tally["scaled_by_three"]
    assert elgamal.decrypt(secret, total, len(votes)) == 5
    again = elgamal.Ciphertext.from_obj(tally["rerandomized"])
    assert again != total and again.a != total.a
    assert elgamal.decrypt(secret, again, len(votes)) == 5


def test_javascript_sealed_boxes_open(js_proofs: Json) -> None:
    secret = gen.vector_key("interop/kem/recipient")
    recipient = base_mul(secret)
    ranking = b"7,3,9,1,4,2,8,5,6,10"
    expected = [
        (b"", b""),
        (b"ranking: 3,1,2", b"election-1/ballot/key-image-01"),
        (kem.pad(ranking, 64), b"election-1/ballot/key-image-02"),
        (bytes(range(256)) * 4, b"interop/large"),
    ]
    for case, (plaintext, context) in zip(js_proofs["sealed_box"], expected, strict=True):
        assert (case["recipient_secret"], case["recipient"]) == (scalar_to_hex(secret), recipient.to_hex())
        assert (case["plaintext"], case["context"]) == (plaintext.hex(), context.hex())
        box = kem.SealedBox.from_obj(case["box"])
        assert box.to_obj() == case["box"]
        assert len(box.ciphertext) == len(plaintext) + kem.TAG_BYTES
        assert kem.verify_box(recipient, box, context)
        assert kem.open_box(secret, box, context) == plaintext
        shared = kem.shared_point(secret, box)
        assert shared.to_hex() == case["shared_point"]
        assert kem.open_with_shared_point(recipient, shared, box, context) == plaintext

        wrong_proof = {"c": case["box"]["proof"]["c"], "s": _bump(case["box"]["proof"]["s"])}
        damaged: list[tuple[str, Json, bytes]] = [
            ("context", case["box"], context + b"!"),
            ("ciphertext", {**case["box"], "ct": _flip(case["box"]["ct"])}, context),
            ("ephemeral key", {**case["box"], "ephemeral": (box.ephemeral + G).to_hex()}, context),
            ("proof", {**case["box"], "proof": wrong_proof}, context),
        ]
        for what, obj, used_context in damaged:
            changed = kem.SealedBox.from_obj(obj)
            assert not kem.verify_box(recipient, changed, used_context), what
            with pytest.raises(InvalidProof):
                kem.open_box(secret, changed, used_context)
            with pytest.raises(InvalidProof):
                kem.open_with_shared_point(recipient, shared, changed, used_context)
        assert not kem.verify_box(recipient + G, box, context)
        with pytest.raises(CryptoError):
            kem.open_box(secret % (N - 1) + 1, box, context)
    assert kem.unpad(bytes.fromhex(js_proofs["sealed_box"][2]["plaintext"])) == ranking


# -- Python to JavaScript --------------------------------------------------------------


@pytest.fixture(scope="module")
def fresh_vectors(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A vectors file written just now: same deterministic part, new proofs."""
    path = tmp_path_factory.mktemp("vectors") / "crypto_v1.json"
    gen.write(path)
    return path


def test_fresh_python_vectors_pass_in_javascript(fresh_vectors: Path) -> None:
    """Everything but the two heaviest groups, which the slow test below adds."""
    assert fresh_vectors.read_bytes() != gen.DEFAULT_PATH.read_bytes()  # new proofs, not the committed ones
    result = run_node(vectors_arguments(QUICK_PATTERN), fresh_vectors)
    results = tap_results(result)
    assert result.returncode == 0 and all(results.values()), describe(result)
    assert len(results) >= 15, describe(result)
    assert HASH_TEST in results
    for name, title in PROOF_TESTS.items():
        assert (title in results) == (name not in HEAVY), title


@pytest.mark.slow
def test_every_fresh_python_vector_passes_in_javascript(fresh_vectors: Path) -> None:
    result = run_node(vectors_arguments(), fresh_vectors)
    results = tap_results(result)
    assert result.returncode == 0 and all(results.values()), describe(result)
    assert len(results) >= 17, describe(result)
    assert HASH_TEST in results and set(PROOF_TESTS.values()) <= set(results)


def _tamper_schnorr(document: Json) -> None:
    proof = document["proofs"]["schnorr"][0]["proof"]
    proof["s"] = _bump(proof["s"])


def _tamper_dleq(document: Json) -> None:
    document["proofs"]["dleq"][0]["context"] += "00"


def _tamper_ring(document: Json) -> None:
    signature = document["proofs"]["ring"][0]["signature"]
    signature["c0"] = _bump(signature["c0"])


def _tamper_set_membership(document: Json) -> None:
    proof = document["proofs"]["set_membership"][0]["proof"]
    proof["s"][0] = _bump(proof["s"][0])


def _tamper_elgamal(document: Json) -> None:
    case = document["proofs"]["elgamal"][0]
    case["message"] = str(int(case["message"]) + 1)


def _tamper_sealed_box(document: Json) -> None:
    box = document["proofs"]["sealed_box"][0]["box"]
    box["ct"] = _flip(box["ct"])


def _stale_digest(document: Json) -> None:
    case = document["deterministic"]["hash"]["tagged_hash"][0]
    case["digest"] = _flip(case["digest"])


@pytest.mark.parametrize(
    ("title", "tamper"),
    [
        pytest.param(PROOF_TESTS["schnorr"], _tamper_schnorr, id="schnorr"),
        pytest.param(PROOF_TESTS["dleq"], _tamper_dleq, id="dleq"),
        pytest.param(PROOF_TESTS["ring"], _tamper_ring, id="ring"),
        pytest.param(PROOF_TESTS["set_membership"], _tamper_set_membership, id="set_membership"),
        pytest.param(PROOF_TESTS["elgamal"], _tamper_elgamal, id="elgamal"),
        pytest.param(PROOF_TESTS["sealed_box"], _tamper_sealed_box, id="sealed_box"),
        pytest.param(HASH_TEST, _stale_digest, id="stale digest"),
    ],
)
def test_javascript_rejects_tampered_python_vectors(
    fresh_vectors: Path, tmp_path: Path, title: str, tamper: Callable[[Json], None]
) -> None:
    """The JavaScript run reads the file it is given, and notices one wrong value in it."""
    document: Json = json.loads(fresh_vectors.read_text(encoding="ascii"))
    tampered = copy.deepcopy(document)
    tamper(tampered)
    assert tampered != document
    path = tmp_path / "tampered.json"
    path.write_text(gen.dumps(tampered), encoding="ascii")
    result = run_node(vectors_arguments(title), path)
    assert result.returncode != 0, describe(result)
    assert tap_results(result) == {title: False}, describe(result)
