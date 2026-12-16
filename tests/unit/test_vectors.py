"""The committed cross-language vectors are current, and their proofs are valid.

``tests/vectors/crypto_v1.json`` is what the JavaScript under ``web/`` is
tested against (``node --test web/tests/``).  These tests fail when that file
no longer matches what ``tools/gen_vectors.py`` produces from the Python code,
so a change to an encoding, a tag or a proof format cannot leave stale vectors
behind.  Regenerate with ``python3 tools/gen_vectors.py``.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from medivote.crypto import kem
from medivote.crypto.group import (
    G,
    N,
    Point,
    base_mul,
    hash_to_scalar,
    scalar_from_hex,
    scalar_to_hex,
)
from medivote.errors import MediVoteError
from tests.interop import load_generator

gen = load_generator()

Json = dict[str, Any]
REGENERATE = "run: python3 tools/gen_vectors.py"
PROOF_SECTIONS = ("schnorr", "dleq", "ring", "set_membership", "elgamal", "sealed_box")


@pytest.fixture(scope="module")
def committed() -> Json:
    document: Json = json.loads(gen.DEFAULT_PATH.read_text(encoding="ascii"))
    return document


def _bump(scalar_hex: str) -> str:
    """Another valid scalar encoding."""
    return scalar_to_hex(scalar_from_hex(scalar_hex) % (N - 1) + 1)


def _other_point(point_hex: str) -> str:
    return (Point.from_hex(point_hex) + G).to_hex()


def _flip(hex_text: str) -> str:
    """The same bytes with the lowest bit of the first byte flipped."""
    data = bytearray.fromhex(hex_text)
    data[0] ^= 1
    return data.hex()


# -- the committed file is what the generator writes ----------------------------------


def test_default_path_is_the_committed_file() -> None:
    assert gen.DEFAULT_PATH == Path(__file__).resolve().parents[2] / "tests" / "vectors" / "crypto_v1.json"
    assert gen.DEFAULT_PATH.is_file(), REGENERATE


def test_committed_file_is_current() -> None:
    assert gen.check(gen.DEFAULT_PATH) == [], REGENERATE


@pytest.fixture(scope="module")
def fresh() -> Json:
    """The deterministic part, regenerated from the code as it is now."""
    regenerated: Json = gen.deterministic()
    return regenerated


@pytest.mark.parametrize("section", ["codec", "hash", "group", "ring", "elgamal", "kem"])
def test_each_deterministic_section_is_current(committed: Json, fresh: Json, section: str) -> None:
    assert sorted(committed["deterministic"]) == sorted(fresh)
    assert gen.dumps({"d": committed["deterministic"][section]}) == gen.dumps({"d": fresh[section]}), (
        f"the {section} vectors are stale: {REGENERATE}"
    )


def test_committed_file_is_exactly_the_generator_layout(committed: Json) -> None:
    text = gen.DEFAULT_PATH.read_bytes()
    assert text.isascii()
    assert text.decode("ascii") == gen.dumps(committed)
    assert sorted(committed) == ["deterministic", "format", "generator", "note", "proofs", "version"]
    assert committed["format"] == "medivote-crypto-vectors"
    assert committed["version"] == gen.VERSION == 1
    assert committed["generator"] == "tools/gen_vectors.py"


def test_deterministic_part_does_not_change_between_runs() -> None:
    assert gen.dumps(gen.deterministic()) == gen.dumps(gen.deterministic())


def test_every_section_has_vectors(committed: Json) -> None:
    for name, section in committed["deterministic"].items():
        for key, value in section.items():
            if isinstance(value, list):
                assert value, f"deterministic.{name}.{key} is empty"
    assert sorted(committed["proofs"]) == sorted(PROOF_SECTIONS)
    for name in PROOF_SECTIONS:
        assert committed["proofs"][name], f"proofs.{name} is empty"
    assert [len(case["ring"]) for case in committed["proofs"]["ring"]] == list(gen.RING_SIZES)
    assert any("parts" in case for case in committed["proofs"]["set_membership"])


# -- the stored values against independent computations -------------------------------


def test_tagged_hash_vectors_match_hashlib(committed: Json) -> None:
    for case in committed["deterministic"]["hash"]["tagged_hash"]:
        tag_digest = hashlib.sha256(case["tag"].encode("utf-8")).digest()
        h = hashlib.sha256(tag_digest + tag_digest)
        for part in case["parts"]:
            data = bytes.fromhex(part)
            h.update(len(data).to_bytes(8, "big") + data)
        assert h.hexdigest() == case["digest"]


def _openssl_key(k: int) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(k, ec.SECP256K1())


def _openssl_point(k: int) -> str:
    """``k * G`` in compressed form, computed by OpenSSL instead of this package."""
    public = _openssl_key(k).public_key()
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint).hex()


def test_group_vectors_match_the_published_curve(committed: Json) -> None:
    group = committed["deterministic"]["group"]
    assert group["generator"] == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    assert group["order"] == "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
    assert group["field"] == "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
    assert group["generator"] == _openssl_point(1)


def test_multiplication_vectors_match_openssl(committed: Json) -> None:
    group = committed["deterministic"]["group"]
    assert group["base_mul"] and group["mul"]
    for case in group["base_mul"]:
        assert case["point"] == _openssl_point(int(case["k"], 16)), case["k"]
    for case in group["mul"]:
        # ECDH gives the x coordinate of k * base.
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(case["base"]))
        shared = _openssl_key(int(case["k"], 16)).exchange(ec.ECDH(), peer)
        assert shared.hex() == case["point"][2:], case["k"]


def test_stored_secrets_are_labelled_test_keys(committed: Json) -> None:
    assert gen.vector_key("elgamal/secret") == hash_to_scalar("vectors/key", b"elgamal/secret")
    proofs = committed["proofs"]
    assert {case["secret"] for case in proofs["elgamal"]} == {scalar_to_hex(gen.vector_key("elgamal/secret"))}
    assert {case["recipient_secret"] for case in proofs["sealed_box"]} == {
        scalar_to_hex(gen.vector_key("kem/recipient"))
    }
    for case in proofs["ring"]:
        size, index = len(case["ring"]), case["signer_index"]
        assert case["signer_secret"] == scalar_to_hex(gen.vector_key(f"ring/{size}/{index}"))
        assert case["ring"] == [base_mul(gen.vector_key(f"ring/{size}/{i}")).to_hex() for i in range(size)]
    assert "protects nothing" in committed["note"]


def test_key_schedule_vectors_open_with_the_real_module(committed: Json) -> None:
    schedule = committed["deterministic"]["kem"]
    secret = scalar_from_hex(schedule["recipient_secret"])
    assert schedule["key_schedule"]
    for case in schedule["key_schedule"]:
        recipient = Point.from_hex(case["recipient"])
        r = scalar_from_hex(case["ephemeral_secret"])
        plaintext, context = bytes.fromhex(case["plaintext"]), bytes.fromhex(case["context"])
        box = gen.spec_box(recipient, r, plaintext, context)
        assert box.ephemeral.to_hex() == case["ephemeral"]
        assert box.ciphertext.hex() == case["ciphertext"]
        assert kem.verify_box(recipient, box, context)
        assert kem.open_box(secret, box, context) == plaintext
        assert kem.shared_point(secret, box).to_hex() == case["shared"]


# -- the stored proofs ----------------------------------------------------------------


def test_stored_proofs_verify(committed: Json) -> None:
    assert gen.verify_proofs(committed["proofs"]) == []


def test_fresh_proofs_verify_and_differ_from_run_to_run() -> None:
    first, second = gen.proofs(), gen.proofs()
    assert gen.verify_proofs(first) == []
    for name in ("schnorr", "dleq", "ring", "set_membership", "elgamal"):
        assert gen.dumps(first[name]) != gen.dumps(second[name]), f"{name} proofs used no fresh randomness"
    # The last box has a fixed ephemeral scalar (it is built from the written
    # specification), so only its proof of knowledge is fresh.
    for mine, yours in zip(first["sealed_box"][:-1], second["sealed_box"][:-1], strict=True):
        assert mine["box"]["ephemeral"] != yours["box"]["ephemeral"]
        assert mine["box"]["ct"] != yours["box"]["ct"]
    fixed, again = first["sealed_box"][-1]["box"], second["sealed_box"][-1]["box"]
    assert (fixed["ephemeral"], fixed["ct"]) == (again["ephemeral"], again["ct"])
    assert fixed["proof"] != again["proof"]


def _only(proofs: Json, section: str, index: int | None = None) -> Json:
    """A proofs object with one real section (or one case of it), so a failure can only come from there."""
    kept = copy.deepcopy(proofs[section] if index is None else [proofs[section][index]])
    return {name: (kept if name == section else []) for name in PROOF_SECTIONS}


def _set(path: tuple[Any, ...], change: Callable[[Any], Any]) -> Callable[[Json], None]:
    """A mutation: replace the value at ``path`` inside a case by ``change(value)``."""

    def mutate(case: Json) -> None:
        target: Any = case
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = change(target[path[-1]])

    return mutate


TAMPERINGS: list[tuple[str, str, Callable[[Json], None]]] = [
    ("schnorr", "response", _set(("proof", "s"), _bump)),
    ("schnorr", "challenge", _set(("proof", "c"), _bump)),
    ("schnorr", "context", _set(("context",), lambda text: text + "00")),
    ("schnorr", "public key", _set(("public",), _other_point)),
    ("schnorr", "base", _set(("base",), _other_point)),
    ("dleq", "response", _set(("proof", "s"), _bump)),
    ("dleq", "challenge", _set(("proof", "c"), _bump)),
    ("dleq", "context", _set(("context",), lambda text: text + "00")),
    ("dleq", "second image", _set(("y2",), _other_point)),
    ("dleq", "first base", _set(("b1",), _other_point)),
    ("ring", "message", _set(("message",), lambda text: text + "00")),
    ("ring", "link tag", _set(("link_tag",), lambda text: text + "00")),
    ("ring", "first challenge", _set(("signature", "c0"), _bump)),
    ("ring", "a response", _set(("signature", "s", 0), _bump)),
    ("ring", "key image", _set(("signature", "key_image"), _other_point)),
    ("ring", "a member", _set(("ring", 0), _other_point)),
    ("ring", "signer secret", _set(("signer_secret",), _bump)),
    ("set_membership", "a challenge", _set(("proof", "c", 0), _bump)),
    ("set_membership", "a response", _set(("proof", "s", 0), _bump)),
    ("set_membership", "context", _set(("context",), lambda text: text + "00")),
    ("set_membership", "ciphertext", _set(("ciphertext", "b"), _other_point)),
    ("set_membership", "randomness part", _set(("ciphertext", "a"), _other_point)),
    ("set_membership", "allowed value", _set(("allowed", 0), lambda text: str(int(text) + 1000))),
    ("set_membership", "key", _set(("key",), _other_point)),
    ("elgamal", "message", _set(("message",), lambda text: str(int(text) + 1))),
    ("elgamal", "ciphertext", _set(("ciphertext", "b"), _other_point)),
    ("elgamal", "secret", _set(("secret",), _bump)),
    ("sealed_box", "context", _set(("context",), lambda text: text + "00")),
    ("sealed_box", "plaintext", _set(("plaintext",), lambda text: text + "00")),
    ("sealed_box", "ciphertext", _set(("box", "ct"), _flip)),
    ("sealed_box", "ephemeral key", _set(("box", "ephemeral"), _other_point)),
    ("sealed_box", "proof", _set(("box", "proof", "s"), _bump)),
    ("sealed_box", "shared point", _set(("shared_point",), _other_point)),
    ("sealed_box", "recipient", _set(("recipient",), _other_point)),
]


@pytest.mark.parametrize(
    ("section", "mutate"),
    [pytest.param(section, mutate, id=f"{section}: {what}") for section, what, mutate in TAMPERINGS],
)
def test_a_tampered_proof_is_reported(committed: Json, section: str, mutate: Callable[[Json], None]) -> None:
    # One case of each kind keeps this quick: the ring of three, a set of two,
    # and a sealed box with a plaintext and a context (the first has neither).
    index = {"ring": 2, "sealed_box": 1}.get(section, 0)
    proofs = _only(committed["proofs"], section, index)
    assert gen.verify_proofs(proofs) == []
    mutate(proofs[section][0])
    try:
        failures = gen.verify_proofs(proofs)
    except MediVoteError:
        return  # refused outright while decoding: also a report
    assert failures and all(failure.startswith(f"{section}[0]") for failure in failures), failures


def test_the_combination_of_a_triple_is_checked(committed: Json) -> None:
    proofs = _only(committed["proofs"], "set_membership")
    position = next(i for i, case in enumerate(proofs["set_membership"]) if "parts" in case)
    case = proofs["set_membership"][position]
    case["parts"][0], case["parts"][2] = case["parts"][2], case["parts"][0]
    assert gen.verify_proofs(proofs) == [f"set_membership[{position}] parts"]


# -- the staleness check itself -------------------------------------------------------


def _write(tmp_path: Path, document: Any) -> Path:
    path = tmp_path / "vectors.json"
    path.write_text(json.dumps(document), encoding="ascii")
    return path


def _without_proofs(committed: Json) -> Json:
    """A copy with no stored proofs, so that the only possible problem is staleness."""
    document = copy.deepcopy(committed)
    document["proofs"] = {name: [] for name in PROOF_SECTIONS}
    return document


def _first_cases(committed: Json) -> Json:
    """A copy with one stored proof of each kind."""
    document = copy.deepcopy(committed)
    document["proofs"] = {name: cases[:1] for name, cases in document["proofs"].items()}
    return document


def _stale_digest(deterministic: Json) -> None:
    case = deterministic["hash"]["tagged_hash"][0]
    case["digest"] = _flip(case["digest"])


def _stale_missing_vector(deterministic: Json) -> None:
    del deterministic["group"]["base_mul"][-1]


def _stale_reordered(deterministic: Json) -> None:
    cases = deterministic["ring"]["key_image"]
    cases[0], cases[1] = cases[1], cases[0]


def _stale_extra_section(deterministic: Json) -> None:
    deterministic["extra"] = {"left over": True}


def _stale_missing_section(deterministic: Json) -> None:
    del deterministic["kem"]


def _stale_encoding(deterministic: Json) -> None:
    deterministic["codec"]["canonical"][0]["hex"] += "20"


def _stale_ciphertext(deterministic: Json) -> None:
    case = deterministic["elgamal"]["encrypt"][0]
    case["ciphertext"]["a"], case["ciphertext"]["b"] = case["ciphertext"]["b"], case["ciphertext"]["a"]


@pytest.mark.parametrize(
    "mutate",
    [
        _stale_digest,
        _stale_missing_vector,
        _stale_reordered,
        _stale_extra_section,
        _stale_missing_section,
        _stale_encoding,
        _stale_ciphertext,
    ],
)
def test_check_reports_a_stale_deterministic_part(
    committed: Json, tmp_path: Path, mutate: Callable[[Json], None]
) -> None:
    document = _without_proofs(committed)
    mutate(document["deterministic"])
    problems = gen.check(_write(tmp_path, document))
    assert len(problems) == 1 and "stale" in problems[0] and "python3 tools/gen_vectors.py" in problems[0]


def test_check_accepts_a_current_file_without_proofs(committed: Json, tmp_path: Path) -> None:
    # The baseline of the test above: nothing but the mutation makes the file stale.
    assert gen.check(_write(tmp_path, _without_proofs(committed))) == []


def test_check_reports_invalid_stored_proofs(committed: Json, tmp_path: Path) -> None:
    document = copy.deepcopy(committed)
    document["proofs"]["schnorr"][1]["proof"]["s"] = _bump(document["proofs"]["schnorr"][1]["proof"]["s"])
    assert gen.check(_write(tmp_path, document)) == ["schnorr[1]"]


@pytest.mark.parametrize(
    "damage",
    [
        lambda proofs: proofs.pop("ring"),
        lambda proofs: proofs["schnorr"][0].pop("proof"),
        lambda proofs: proofs["schnorr"][0].__setitem__("public", "zz"),
        lambda proofs: proofs["dleq"][0].__setitem__("context", "0"),
        lambda proofs: proofs["ring"][0].__setitem__("signer_index", 99),
        lambda proofs: proofs["ring"][0].__setitem__("signature", "none"),
        lambda proofs: proofs["set_membership"][0].__setitem__("allowed", ["one"]),
        lambda proofs: proofs["elgamal"].__setitem__(0, None),
        lambda proofs: proofs["sealed_box"][0]["box"].__setitem__("extra", 1),
    ],
)
def test_check_reports_unreadable_proofs_instead_of_raising(
    committed: Json, tmp_path: Path, damage: Callable[[Json], Any]
) -> None:
    document = _first_cases(committed)
    damage(document["proofs"])
    problems = gen.check(_write(tmp_path, document))
    assert len(problems) == 1 and problems[0].startswith("the stored proofs cannot be read"), problems


def test_check_accepts_one_proof_of_each_kind(committed: Json, tmp_path: Path) -> None:
    # The baseline of the test above.
    assert gen.check(_write(tmp_path, _first_cases(committed))) == []


def test_check_reports_files_it_cannot_use(committed: Json, tmp_path: Path) -> None:
    missing = gen.check(tmp_path / "absent.json")
    assert len(missing) == 1 and missing[0].startswith("cannot read")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="ascii")
    assert gen.check(broken)[0].startswith("cannot read")
    others: list[Any] = [[], "text", {"version": 2}, {**committed, "version": gen.VERSION + 1}]
    for other in others:
        problems = gen.check(_write(tmp_path, other))
        assert len(problems) == 1 and "is not a version 1 vectors file" in problems[0]


def test_command_line_writes_and_checks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "made" / "crypto_v1.json"
    assert gen.main(["--out", str(out)]) == 0
    assert capsys.readouterr().out == f"wrote {out}\n"
    assert gen.main(["--out", str(out), "--check"]) == 0
    assert capsys.readouterr() == ("", "")
    written = json.loads(out.read_text(encoding="ascii"))
    committed_text = gen.DEFAULT_PATH.read_text(encoding="ascii")
    assert gen.dumps({"d": written["deterministic"]}) == gen.dumps({"d": json.loads(committed_text)["deterministic"]})

    written["deterministic"]["hash"]["tagged_hash"][0]["tag"] += "!"
    out.write_text(gen.dumps(written), encoding="ascii")
    assert gen.main(["--out", str(out), "--check"]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "stale" in captured.err


def test_check_does_not_write(tmp_path: Path) -> None:
    before = gen.DEFAULT_PATH.read_bytes()
    assert gen.main(["--check"]) == 0
    assert gen.DEFAULT_PATH.read_bytes() == before
    assert gen.main(["--out", str(tmp_path / "absent.json"), "--check"]) == 1
    assert not (tmp_path / "absent.json").exists()
