"""The election definition: everything that is fixed when an election is created.

An :class:`ElectionConfig` names the candidates, the ballot mode, the tally
rule, the voting window, the registrar who fills the voter roll and the
trustees who will hold the decryption key.  Its :attr:`~ElectionConfig.election_id`
is a tagged hash of the whole definition, so every proof and signature that is
bound to the id is bound to all of it: change one candidate name or one
trustee key and it is another election, whose ballots and registrations are
worthless in this one.  The chain id and a 16-byte nonce are part of the
definition, which is what makes the id unique across chains and across two
otherwise identical elections on one chain.

Rules (:meth:`ElectionConfig.validate` raises :class:`ValidationError` naming
the first one broken):

* ``chain_id`` matches ``^[a-z0-9][a-z0-9-]{0,31}$`` (the chain's own rule);
* ``title`` is 1 to 200 characters of clean text;
* 2 to 64 candidates with distinct names, each 1 to 100 characters of clean
  text (lengths are counted in code points, not UTF-16 units);
* ``ballot_mode`` is one of :data:`BALLOT_MODES`, ``tally_rule`` one of
  ``medivote.tally.RULES``, ``allow_truncation`` a ``bool``;
* mode ``pairwise`` allows at most :data:`MAX_PAIRWISE_CANDIDATES` candidates,
  no truncation, and only rules that can be computed from the pairwise
  matrix (a rule that needs the rankings requires ``encrypted_ranking``);
* ``0 <= opens_at_ms < closes_at_ms <= 2**53 - 1``;
* ``registrar`` is a 32-byte Ed25519 key that is not of small order;
* 1 to 32 trustees with distinct signing keys and distinct transport keys,
  ``1 <= threshold <= len(trustees)``;
* ``2 <= ring_size <= 256``; ``nonce`` is exactly 16 bytes.

*Clean text* is defined by fixed code point lists, not by the Unicode tables
of the running Python, because whether a definition is valid is decided by
every node and must not depend on which Python version a node runs.  A clean
string has no lone surrogates, none of the control characters U+0000-U+001F
and U+007F-U+009F, no line or paragraph separator (U+2028, U+2029), none of
the bidirectional formatting controls (U+061C, U+200E, U+200F, U+202A-U+202E,
U+2066-U+2069, and the deprecated U+206A-U+206F), none of the invisible
characters U+200B, U+2060 and U+FEFF, none of the further invisible or filler
characters listed in ``_INVISIBLE_RANGES`` (soft hyphen, combining grapheme
joiner, Hangul and Khmer fillers, Mongolian variation selectors, invisible
operators, annotation, shorthand and musical controls, tag characters and the
variation selector supplement), no noncharacter (U+FDD0-U+FDEF and every code
point ending in FFFE or FFFF), and does not start or end with a space
character (U+2800, the blank Braille pattern, counts as one).

Three characters are invisible but needed inside ordinary text, so they are
allowed with conditions: the zero width non-joiner and joiner (U+200C, U+200D:
Persian, Indic scripts, emoji sequences) and the variation selectors
U+FE00-U+FE0F (emoji presentation).  None of them may be the first character
of a string, a joiner may not be the last, and two candidate names that
differ only in these characters count as the same name.  Without the last
rule ``"Alice"`` and ``"Ali<U+200D>ce"`` would be two candidates no voter
could tell apart.

Known limits
------------
* Names are compared as exact strings.  Two names that merely *look* alike
  (different Unicode normalisation forms, look-alike letters from another
  script) count as distinct.  The definition is public, so this can be
  audited, but it is not prevented here.
* The roles are not required to use different keys: nothing here stops the
  registrar's key from also being a trustee's signing key.
* The trustees' order matters: trustee ``i`` of the key ceremony is
  ``trustees[i - 1]``, and reordering them changes the election id.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..codec import MAX_SAFE_INT, from_hex, hash_obj, to_hex
from ..crypto.group import Point
from ..crypto.sigs import PUBLIC_KEY_BYTES, is_weak_public_key
from ..errors import CryptoError, EncodingError, ValidationError
from ..tally import DEFAULT_RULE, MAX_CANDIDATES, MIN_CANDIDATES, RULES, rule_needs_rankings

MODE_ENCRYPTED_RANKING = "encrypted_ranking"
MODE_PAIRWISE = "pairwise"
BALLOT_MODES = (MODE_ENCRYPTED_RANKING, MODE_PAIRWISE)
MAX_PAIRWISE_CANDIDATES = 10
DEFAULT_TALLY_RULE = DEFAULT_RULE

MAX_TITLE_CHARS = 200
MAX_NAME_CHARS = 100
MIN_TRUSTEES = 1
MAX_TRUSTEES = 32
MIN_RING_SIZE = 2
MAX_RING_SIZE = 256
NONCE_BYTES = 16
ELECTION_ID_BYTES = 32
MAX_TIME_MS = MAX_SAFE_INT

_TAG_ELECTION_ID = "medivote/election/id"

_CHAIN_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_TRUSTEE_KEYS = frozenset({"name", "sign_key", "transport_key"})
_CONFIG_KEYS = frozenset(
    {
        "allow_truncation",
        "ballot_mode",
        "candidates",
        "chain_id",
        "closes_at_ms",
        "nonce",
        "opens_at_ms",
        "registrar",
        "ring_size",
        "tally_rule",
        "threshold",
        "title",
        "trustees",
    }
)

# Characters a clean string may not contain anywhere, besides the control
# ranges and surrogates tested by range in _forbidden().
_FORMAT_CONTROLS = frozenset(
    {
        0x061C,  # Arabic letter mark
        0x200B,  # zero width space
        0x200E,  # left-to-right mark
        0x200F,  # right-to-left mark
        0x2028,  # line separator
        0x2029,  # paragraph separator
        0x202A,  # left-to-right embedding
        0x202B,  # right-to-left embedding
        0x202C,  # pop directional formatting
        0x202D,  # left-to-right override
        0x202E,  # right-to-left override
        0x2060,  # word joiner
        0x2066,  # left-to-right isolate
        0x2067,  # right-to-left isolate
        0x2068,  # first strong isolate
        0x2069,  # pop directional isolate
        0xFEFF,  # zero width no-break space / byte order mark
    }
)
# Further code points that show nothing (or a blank) on screen and have no
# place in a title or a name.  Inclusive ranges, fixed here for the same reason
# as the list above: validity must not depend on a Unicode table.
_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),  # soft hyphen
    (0x034F, 0x034F),  # combining grapheme joiner
    (0x115F, 0x1160),  # Hangul choseong and jungseong fillers
    (0x17B4, 0x17B5),  # Khmer inherent vowels
    (0x180B, 0x180F),  # Mongolian free variation selectors and vowel separator
    (0x2061, 0x2064),  # invisible function application, times, separator, plus
    (0x206A, 0x206F),  # deprecated formatting controls (symmetric swapping, shaping)
    (0x3164, 0x3164),  # Hangul filler
    (0xFDD0, 0xFDEF),  # noncharacters
    (0xFFA0, 0xFFA0),  # halfwidth Hangul filler
    (0xFFF0, 0xFFFB),  # unassigned specials and interlinear annotation controls
    (0x1BCA0, 0x1BCA3),  # shorthand format controls
    (0x1D173, 0x1D17A),  # musical formatting controls
    (0xE0000, 0xE0FFF),  # tag characters and the variation selector supplement
)
# Invisible characters that ordinary text needs between visible ones: allowed
# inside a string, never first, and ignored when names are compared.
_JOINERS = frozenset({0x200C, 0x200D})
_VARIATION_SELECTORS = frozenset(range(0xFE00, 0xFE10))
_IGNORED_IN_COMPARISON = _JOINERS | _VARIATION_SELECTORS
# Space characters a clean string may not start or end with (the remaining
# white space of Unicode is already forbidden everywhere as a control).
_SPACES = frozenset(
    {0x0020, 0x00A0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x2800, 0x3000}
)


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _forbidden(code_point: int) -> bool:
    return (
        code_point < 0x20
        or 0x7F <= code_point <= 0x9F
        or 0xD800 <= code_point <= 0xDFFF
        or code_point in _FORMAT_CONTROLS
        or code_point & 0xFFFE == 0xFFFE  # U+FFFE, U+FFFF and their like in every plane
        or any(low <= code_point <= high for low, high in _INVISIBLE_RANGES)
    )


def _comparison_key(name: str) -> str:
    """``name`` without the invisible characters clean text allows inside a string.

    Two candidate names with the same key look the same to a voter.
    """
    return "".join(char for char in name if ord(char) not in _IGNORED_IN_COMPARISON)


def _check_text(value: object, what: str, min_chars: int, max_chars: int) -> None:
    """Raise :class:`ValidationError` unless ``value`` is clean text of a legal length."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} must be a string")
    if not min_chars <= len(value) <= max_chars:
        if not value:
            raise ValidationError(f"{what} must not be empty")
        raise ValidationError(f"{what} must be at most {max_chars} characters")
    if any(_forbidden(ord(char)) for char in value):
        raise ValidationError(f"{what} contains a control or invisible character")
    if value and (ord(value[0]) in _SPACES or ord(value[-1]) in _SPACES):
        raise ValidationError(f"{what} must not start or end with white space")
    if value and (ord(value[0]) in _IGNORED_IN_COMPARISON or ord(value[-1]) in _JOINERS):
        raise ValidationError(f"{what} must not start or end with an invisible character")


def is_chain_id(value: object) -> bool:
    """True iff ``value`` is a valid chain id (the rule of ``medivote.chain.tx``)."""
    return isinstance(value, str) and _CHAIN_ID_RE.fullmatch(value) is not None


def check_election_id(value: object) -> bytes:
    """Return ``value`` if it has the form of an election id (32 ``bytes``), else raise."""
    if not isinstance(value, bytes) or len(value) != ELECTION_ID_BYTES:
        raise ValidationError(f"an election id is exactly {ELECTION_ID_BYTES} bytes")
    return value


def _check_role_key(key: object, what: str) -> None:
    if not isinstance(key, bytes) or len(key) != PUBLIC_KEY_BYTES:
        raise ValidationError(f"{what} must be a {PUBLIC_KEY_BYTES}-byte Ed25519 public key")
    if is_weak_public_key(key):
        raise ValidationError(f"{what} is a small-order point: anyone could sign for it")


@dataclass(frozen=True)
class TrusteeInfo:
    """One trustee: a label, the Ed25519 key they sign with, and the secp256k1
    key that key-ceremony shares are sealed to."""

    name: str
    sign_key: bytes
    transport_key: Point

    def validate(self) -> None:
        """Raise :class:`ValidationError` unless this is an acceptable trustee.

        The name is clean text of at most 100 characters and may be empty.
        """
        _check_text(self.name, "trustee name", 0, MAX_NAME_CHARS)
        _check_role_key(self.sign_key, "trustee signing key")
        if not isinstance(self.transport_key, Point) or self.transport_key.is_infinity:
            raise ValidationError(
                "trustee transport key must be a group element other than infinity"
            )

    def to_obj(self) -> dict[str, str]:
        """``{"name": str, "sign_key": hex64, "transport_key": hex66}``."""
        self.validate()
        return {
            "name": self.name,
            "sign_key": to_hex(self.sign_key),
            "transport_key": self.transport_key.to_hex(),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "TrusteeInfo":
        """Strict decoding; raises :class:`ValidationError` for anything malformed."""
        if not isinstance(obj, dict) or set(obj) != _TRUSTEE_KEYS:
            raise ValidationError("malformed trustee")
        try:
            trustee = cls(
                name=obj["name"],
                sign_key=from_hex(obj["sign_key"], PUBLIC_KEY_BYTES),
                transport_key=Point.from_hex(obj["transport_key"]),
            )
        except (EncodingError, CryptoError) as exc:
            raise ValidationError(f"malformed trustee: {exc}") from exc
        trustee.validate()
        return trustee


@dataclass(frozen=True)
class ElectionConfig:
    """The complete, immutable definition of one election.

    Constructing one does not validate it; :meth:`validate`, :meth:`to_obj`,
    :meth:`from_obj` and :attr:`election_id` do.  Sequence fields must be
    tuples, so that a definition whose id has been computed cannot change.
    """

    chain_id: str
    title: str
    candidates: tuple[str, ...]
    ballot_mode: str
    tally_rule: str
    allow_truncation: bool
    opens_at_ms: int
    closes_at_ms: int
    registrar: bytes
    trustees: tuple[TrusteeInfo, ...]
    threshold: int
    ring_size: int
    nonce: bytes

    def validate(self) -> None:
        """Raise :class:`ValidationError` naming the first rule this definition breaks."""
        if not is_chain_id(self.chain_id):
            raise ValidationError("chain_id must match ^[a-z0-9][a-z0-9-]{0,31}$")
        _check_text(self.title, "title", 1, MAX_TITLE_CHARS)

        candidates = self.candidates
        if not isinstance(candidates, tuple):
            raise ValidationError("candidates must be a tuple of names")
        if not MIN_CANDIDATES <= len(candidates) <= MAX_CANDIDATES:
            raise ValidationError(
                f"an election has between {MIN_CANDIDATES} and {MAX_CANDIDATES} candidates"
            )
        for name in candidates:
            _check_text(name, "candidate name", 1, MAX_NAME_CHARS)
        if len(set(candidates)) != len(candidates):
            raise ValidationError("candidate names must be distinct")
        if len({_comparison_key(name) for name in candidates}) != len(candidates):
            raise ValidationError(
                "candidate names must be distinct: two differ only in invisible characters"
            )

        if not isinstance(self.ballot_mode, str) or self.ballot_mode not in BALLOT_MODES:
            raise ValidationError("unknown ballot mode")
        if not isinstance(self.tally_rule, str) or self.tally_rule not in RULES:
            raise ValidationError("unknown tally rule")
        if not isinstance(self.allow_truncation, bool):
            raise ValidationError("allow_truncation must be true or false")
        if self.ballot_mode == MODE_PAIRWISE:
            if len(candidates) > MAX_PAIRWISE_CANDIDATES:
                raise ValidationError(
                    f"pairwise mode allows at most {MAX_PAIRWISE_CANDIDATES} candidates"
                )
            if self.allow_truncation:
                raise ValidationError("pairwise mode does not allow truncated rankings")
            if rule_needs_rankings(self.tally_rule):
                raise ValidationError(
                    f"the {self.tally_rule} rule needs the rankings: use encrypted_ranking mode"
                )

        if not _is_int(self.opens_at_ms, 0, MAX_TIME_MS):
            raise ValidationError("opens_at_ms must be an integer in [0, 2**53 - 1]")
        if not _is_int(self.closes_at_ms, 0, MAX_TIME_MS):
            raise ValidationError("closes_at_ms must be an integer in [0, 2**53 - 1]")
        if self.opens_at_ms >= self.closes_at_ms:
            raise ValidationError("the election must open before it closes")

        _check_role_key(self.registrar, "registrar key")

        trustees = self.trustees
        if not isinstance(trustees, tuple):
            raise ValidationError("trustees must be a tuple of TrusteeInfo")
        if not MIN_TRUSTEES <= len(trustees) <= MAX_TRUSTEES:
            raise ValidationError(
                f"an election has between {MIN_TRUSTEES} and {MAX_TRUSTEES} trustees"
            )
        for trustee in trustees:
            if not isinstance(trustee, TrusteeInfo):
                raise ValidationError("trustees must be a tuple of TrusteeInfo")
            trustee.validate()
        if len({trustee.sign_key for trustee in trustees}) != len(trustees):
            raise ValidationError("trustee signing keys must be distinct")
        if len({trustee.transport_key for trustee in trustees}) != len(trustees):
            raise ValidationError("trustee transport keys must be distinct")
        if not _is_int(self.threshold, 1, len(trustees)):
            raise ValidationError("threshold must be between 1 and the number of trustees")

        if not _is_int(self.ring_size, MIN_RING_SIZE, MAX_RING_SIZE):
            raise ValidationError(
                f"ring_size must be between {MIN_RING_SIZE} and {MAX_RING_SIZE}"
            )
        if not isinstance(self.nonce, bytes) or len(self.nonce) != NONCE_BYTES:
            raise ValidationError(f"nonce must be exactly {NONCE_BYTES} bytes")

    def to_obj(self) -> dict[str, Any]:
        """The canonical-JSON-safe form.  Raises :class:`ValidationError` if invalid."""
        self.validate()
        return {
            "allow_truncation": self.allow_truncation,
            "ballot_mode": self.ballot_mode,
            "candidates": list(self.candidates),
            "chain_id": self.chain_id,
            "closes_at_ms": self.closes_at_ms,
            "nonce": to_hex(self.nonce),
            "opens_at_ms": self.opens_at_ms,
            "registrar": to_hex(self.registrar),
            "ring_size": self.ring_size,
            "tally_rule": self.tally_rule,
            "threshold": self.threshold,
            "title": self.title,
            "trustees": [trustee.to_obj() for trustee in self.trustees],
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "ElectionConfig":
        """Strict decoding and validation.

        Demands the exact key set and exact types and raises
        :class:`ValidationError` for anything else, including a definition
        that decodes but breaks a rule.
        """
        if not isinstance(obj, dict) or set(obj) != _CONFIG_KEYS:
            raise ValidationError("malformed election definition")
        candidates = obj["candidates"]
        if not isinstance(candidates, list) or len(candidates) > MAX_CANDIDATES:
            raise ValidationError("candidates must be a list of at most 64 names")
        trustees = obj["trustees"]
        if not isinstance(trustees, list) or len(trustees) > MAX_TRUSTEES:
            raise ValidationError("trustees must be a list of at most 32 trustees")
        try:
            registrar = from_hex(obj["registrar"], PUBLIC_KEY_BYTES)
            nonce = from_hex(obj["nonce"], NONCE_BYTES)
        except EncodingError as exc:
            raise ValidationError(f"malformed election definition: {exc}") from exc
        config = cls(
            chain_id=obj["chain_id"],
            title=obj["title"],
            candidates=tuple(candidates),
            ballot_mode=obj["ballot_mode"],
            tally_rule=obj["tally_rule"],
            allow_truncation=obj["allow_truncation"],
            opens_at_ms=obj["opens_at_ms"],
            closes_at_ms=obj["closes_at_ms"],
            registrar=registrar,
            trustees=tuple(TrusteeInfo.from_obj(item) for item in trustees),
            threshold=obj["threshold"],
            ring_size=obj["ring_size"],
            nonce=nonce,
        )
        config.validate()
        return config

    @property
    def election_id(self) -> bytes:
        """32 bytes identifying this exact definition.

        ``hash_obj("medivote/election/id", to_obj())``.  Raises
        :class:`ValidationError` for an invalid definition: only a valid
        election has an id.
        """
        return hash_obj(_TAG_ELECTION_ID, self.to_obj())

    @property
    def n_candidates(self) -> int:
        return len(self.candidates)
