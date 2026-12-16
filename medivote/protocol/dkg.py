"""The trustees' key generation ceremony, run through public messages on the chain.

The election key must never exist in one place, and the ceremony that makes it
has no private channels: every message is a transaction anyone can read.  This
module is the joint-Feldman key generation of :mod:`medivote.crypto.threshold`
with the private channel replaced by *sealed boxes*
(:mod:`medivote.crypto.kem`) addressed to each trustee's transport key, and
with complaints that anyone can judge from public data alone.

The ceremony, for trustees ``1..n`` with threshold ``t``
-------------------------------------------------------
1. **Commit.**  Trustee ``i`` picks a random polynomial ``f_i`` of degree
   ``t - 1`` and publishes a :class:`DkgCommitment`: the points ``a_k * G`` for
   its coefficients and a proof of knowledge of ``a_0`` bound to the election.
   The chain accepts it only if :func:`verify_commitment_msg` is true.
2. **Share.**  Trustee ``i`` publishes one :class:`DkgShares` message: for every
   other trustee ``j`` the 32-byte share ``f_i(j)`` sealed to ``j``'s transport
   key under :func:`share_context` ``(election, i, j)``.  The chain accepts it
   only if :func:`verify_shares_msg` is true (shape, and every box's proof).
3. **Check.**  Each trustee opens the boxes addressed to it
   (:meth:`TrusteeSession.receive`) and checks every share against its dealer's
   commitment.  For a share that is missing from the box, does not decrypt or
   fails the check, it publishes a :class:`DkgComplaint`: the box's shared
   point with a proof that it is the right one.  Anyone can then open that one
   box and see who is lying (:func:`judge_complaint`).
4. **Result.**  With no complaint, the election key and every trustee's
   verification key follow from the commitments (:func:`ceremony_result`) and
   each trustee holds its share of the key (:meth:`TrusteeSession.final_share`).

Everything except :class:`TrusteeSession` is a pure function of public data.

What the chain must do, in this order
-------------------------------------
The functions here judge single messages.  The safety of the ceremony also
depends on *who* sent a message, *when*, and *how often*, which only the chain
knows.  Each numbered check below is necessary; the reason follows it.

**Before the ceremony.**

0. The election id commits to the threshold, the number of trustees and their
   transport keys in index order (it is the hash of the election definition),
   and the transport keys are distinct and none is the identity.  Every hash
   and proof here is bound to the election id, so nothing can be replayed
   between elections or between the slots of one election.  Nothing proves
   that a trustee knows the secret of its transport key: one who does not can
   open no box, can never complain and never has a final share (a loss of
   availability, not of secrecy; see check 9).

**Commitments** (one transaction from each trustee ``i``).

1. The sender is trustee ``commitment.index`` and has no accepted commitment
   yet.  The proof of knowledge binds a commitment to an index, not to a
   person: anyone can make a valid commitment under any index.
2. :func:`verify_commitment_msg` is true.  This proof is what stops the
   rogue-key attack (a late dealer publishing ``X - sum(other C_0)`` so that
   the "joint" key is its own key ``X``).
3. When this is the last of the ``n`` commitments:
   ``ceremony_result(threshold, n, commitments, election_id=election_id)``
   does not raise.  If it raises, refuse this commitment.  Only the constant
   term has a proof, so the last dealer can publish higher coefficients that
   cancel the others' (or make one trustee's verification key the identity);
   such a commitment passes check 2, :meth:`TrusteeSession.receive` then
   raises instead of complaining (for every honest trustee, or for the one
   whose key is the identity), and without this check the ceremony stalls
   with nobody named.  An honest last dealer triggers it with negligible
   probability.

**Shares** (one transaction from each dealer).

4. All ``n`` commitments are accepted, the sender is trustee
   ``shares.dealer`` and has no accepted shares message yet.
5. :func:`verify_shares_msg` is true, with the election's transport keys.  A
   box that fails it must never reach a recipient: a box copied from another
   slot would make an honest recipient's complaint decrypt somebody else's
   share for everyone.  :meth:`TrusteeSession.receive` and
   :func:`make_complaint` refuse such boxes rather than complain about them.

**Complaints** (any number, until the result is fixed).

6. The dealer's shares message is accepted, the ceremony has no verdict yet,
   and the sender is trustee ``complaint.complainer``.
7. :func:`judge_complaint`, given the commitment and the shares message that
   were *accepted from* ``complaint.dealer``, does not return ``None``.
   The judge re-runs checks 2 and 5 on what it is given and convicts nobody
   on messages that fail them, but it cannot know *which* valid messages the
   chain accepted: given another valid commitment under the dealer's index
   (say, of an earlier attempt) it convicts an honest dealer.
   ``None`` means "reject the transaction, change nothing".  Both verdicts end
   the ceremony for good: ``"dealer"`` because a dealer cheated,
   ``"complainer"`` because a trustee has just made one of its own incoming
   shares public.  Nothing is ever decrypted with a key from an ended
   ceremony; a new election (a new election id) starts a new one.  A
   complaint is identified by ``(complainer, dealer)``, never by its bytes:
   the complainer can make any number of different valid encodings of the
   same complaint (the proof is randomised), and judging is a pure function,
   so a replayed complaint gets the same verdict again.

**Result.**

8. Only with all ``n`` commitments and all ``n`` shares messages accepted, no
   verdict, and after a complaint period that every honest trustee can meet:
   the key and the verification keys are
   ``ceremony_result(threshold, n, commitments, election_id=election_id)``,
   computed once and stored.  Always pass ``election_id``: without it
   :func:`ceremony_result` checks no proof of knowledge.
9. Silence is not consent.  This module has no "my share is good" message, so
   the chain cannot tell a satisfied trustee from an absent one.  A trustee
   that never ran :meth:`TrusteeSession.receive` has no final share; if more
   than ``n - threshold`` trustees are in that state when voting opens, no
   ballot can ever be decrypted.  Before the key is used the chain should
   have positive evidence from every trustee that it holds its share; this
   module defines no message for that.

What a trustee's own software must do
-------------------------------------
* Store :meth:`TrusteeSession.export_secret` *before* publishing the
  commitment.  After :meth:`TrusteeSession.restore`, publish
  :meth:`TrusteeSession.shares` only if ``session.commitment.coefficients``
  equal the coefficients the chain accepted under this trustee's index.
  ``restore`` cannot know what is on the chain: a blob of an earlier session
  for the same seat restores cleanly, and its shares would convict this
  trustee as a cheating dealer.  (``receive`` makes this comparison;
  ``shares`` has nothing to compare with.)
* Call :meth:`TrusteeSession.receive` only with messages from final blocks,
  which the chain accepted under checks 1 to 5.  Shown a forged commitment for
  a dealer beside that dealer's real box, ``receive`` returns a complaint that
  opens the real, good share to everyone.
* Publish every complaint ``receive`` returns.  Publish nothing when it
  raises: that transcript is one the chain should not have accepted.
* After restoring a finished session, check
  ``base_mul(session.final_share())`` against this trustee's verification key
  from :func:`ceremony_result`.  The final share inside a blob is protected by
  nothing but the keystore's authentication.

What a complaint reveals
------------------------
The shared point of one box and a zero-knowledge proof.  The point opens that
box and any other box with the same ephemeral point and the same recipient
key, whatever its slot or election.  Making such a sibling takes the
ephemeral secret, so only the dealer (or someone the dealer gave it to) can,
and they know the content anyway.  Every box with another ephemeral point or
another recipient stays shut, in this election and in any other, even when
transport keys are reused.  The dealer chose the ephemeral point and proved
knowledge of its discrete log, so the complainer's answer
``secret * ephemeral`` tells nobody anything new about the transport secret.

Why fewer than ``threshold`` trustees learn nothing
-------------------------------------------------
This cannot be tested (a test can only show that particular attempts fail),
so here is the argument, with the checks above assumed.  Let ``t - 1``
trustees collude and let ``H`` be any honest dealer.

* Of ``H``'s polynomial they hold their own ``t - 1`` shares ``f_H(j)``.  A
  polynomial of degree ``t - 1`` has ``t`` coefficients, so for *every*
  candidate constant term there is exactly one polynomial that agrees with
  those shares: the shares alone say nothing about ``f_H(0)`` (Shamir).
* The commitment adds ``a_k * G`` for every coefficient, which is what makes
  the election key public.  Beyond ``f_H(0) * G`` itself it says nothing new:
  the other points follow from that one and the ``t - 1`` shares.  The proof
  of knowledge is zero knowledge, and its context separates it from every
  other proof.
* The boxes for honest recipients are sealed to keys the coalition has no
  secret for, and they cannot be re-used as boxes of the coalition (each
  carries a proof of knowledge of its ephemeral secret bound to its slot), so
  no honest trustee can be made to open one of them in a complaint.
* A complaint opens exactly one box.  An honest trustee complains only about
  a share that failed the check, which its (dishonest) dealer knows anyway; a
  colluding trustee can only open shares the coalition already holds.

The election secret is the sum of all constant terms, so one honest dealer's
unknown ``f_H(0)`` hides it: recovering it from the transcript means taking a
discrete logarithm.  The same holds for an honest trustee's final share,
which contains ``f_H`` at its own index.  What the tests do show: every set
of ``t`` trustees decrypts, and what any smaller set combines opens nothing
(``tests/unit/test_review_trustee.py``, questions 1, 4 and 7).

Known limits
------------
* **The last dealers can bias the key.**  In an ideal ceremony every dealer
  fixes its polynomial before seeing anyone else's commitment.  On a chain the
  commitments appear one after another, so a dealer who publishes late can try
  many constant terms and keep the one that gives the joint key some property
  it likes.  The cost is one point addition per attempt and one proof at the
  end: about ``2**k`` additions fix ``k`` bits of the key (the review tests
  fix 8 bits in a few hundred additions).  Any trustee can also veto a
  finished key it dislikes by staying silent or complaining falsely, at the
  price of a new election.
  None of this lets it choose the key, learn the key or learn anything about
  another trustee's share: it does **not** help it decrypt, and fewer than
  ``t`` trustees still learn nothing.  A commit-then-reveal round (each
  dealer first publishes a hash of its commitment) would remove the grinding
  at the cost of another round and a new message type; it is not implemented.
* **No robustness.**  One valid complaint, or one trustee who stays silent,
  stops the ceremony.  There is no disqualification and no continuing without
  the cheater.
* **A complaint publishes the share it is about.**  That is the point (anyone
  can judge it), and it is harmless when the share is bad.  A trustee who
  complains about a *good* share has given away one of its own incoming
  shares, which is why that verdict ends the ceremony too.
* Restarting a session from :meth:`TrusteeSession.export_secret` reproduces
  the polynomial, the commitment (byte for byte) and the final share.  The
  sealed boxes of :meth:`TrusteeSession.shares` are encrypted afresh: the same
  shares, different bytes.  A restored session can never deal shares that
  disagree with its *own* commitment: the commitment is recomputed from the
  blob's polynomial and the blob's proof must verify for it.
* The arithmetic is not constant time (see :mod:`medivote.crypto.group`), and
  Python cannot wipe secrets from memory.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from ..codec import tagged_hash
from ..crypto import kem, shamir
from ..crypto import threshold as feldman
from ..crypto.group import (
    G,
    INFINITY,
    N,
    SCALAR_BYTES,
    Point,
    base_mul,
    multi_mul,
    random_scalar,
    scalar_to_bytes,
)
from ..crypto.kem import SealedBox
from ..crypto.sigma import SigmaProof, dleq_prove, dleq_verify
from ..crypto.threshold import MAX_TRUSTEES, DkgCommitment, DkgParams
from ..errors import CryptoError, EncodingError, ValidationError

MAX_ELECTION_ID_BYTES = 128
SHARE_BYTES = SCALAR_BYTES
#: Exact ciphertext length of a sealed share: the share and the AES-GCM tag.
SHARE_BOX_BYTES = SHARE_BYTES + kem.TAG_BYTES

VERDICT_DEALER = "dealer"
VERDICT_COMPLAINER = "complainer"

_TAG_CEREMONY = "medivote/dkg/ceremony"
_TAG_SHARE = "medivote/dkg/share"
_TAG_COMPLAINT = "medivote/dkg/complaint"
_TAG_SESSION = "medivote/dkg/session"

# Layout of the blob of TrusteeSession.export_secret (version 1):
#   magic (8) | binding (32) | threshold (1) | threshold coefficients (32 each)
#   | proof c (32) | proof s (32) | state (1) | final share (32, only if state == 1)
_BLOB_MAGIC = b"MVDKG\x00\x00\x01"
_BINDING_BYTES = 32
_STATE_OPEN = 0
_STATE_FINAL = 1


def _is_index(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_TRUSTEES


def _is_scalar(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < N


def _usable(point: object) -> bool:
    return isinstance(point, Point) and not point.is_infinity


def _proof_ok(proof: object) -> bool:
    return isinstance(proof, SigmaProof) and _is_scalar(proof.c) and _is_scalar(proof.s)


def _is_election_id(value: object) -> bool:
    return isinstance(value, bytes) and 1 <= len(value) <= MAX_ELECTION_ID_BYTES


def _keys_ok(transport_keys: object) -> bool:
    """1..255 distinct group elements, none of them the identity."""
    return (
        isinstance(transport_keys, (list, tuple))
        and 1 <= len(transport_keys) <= MAX_TRUSTEES
        and all(_usable(key) for key in transport_keys)
        and len(set(transport_keys)) == len(transport_keys)
    )


def _slot(dealer: int, recipient: int) -> int:
    """Position of ``recipient``'s box in ``dealer``'s message (the dealer has none)."""
    return recipient - 1 if recipient < dealer else recipient - 2


# ---------------------------------------------------------------------------
# Contexts
# ---------------------------------------------------------------------------


def dkg_params(election_id: bytes, threshold: int, n: int) -> DkgParams:
    """Ceremony parameters whose context is unique to the election.

    Raises :class:`CryptoError` unless ``election_id`` is 1..128 bytes and
    ``1 <= threshold <= n <= 255``.
    """
    if not _is_election_id(election_id):
        raise CryptoError("an election id is between 1 and 128 bytes")
    return DkgParams(threshold, n, tagged_hash(_TAG_CEREMONY, election_id))


def share_context(election_id: bytes, dealer: int, recipient: int) -> bytes:
    """Context of the box carrying ``dealer``'s share for ``recipient``.

    Unique per (election, dealer, recipient), which is what stops a box from
    being moved to another election or another slot of the same election.
    """
    if not _is_election_id(election_id):
        raise CryptoError("an election id is between 1 and 128 bytes")
    if not _is_index(dealer) or not _is_index(recipient):
        raise CryptoError("dealer and recipient are trustee indices in 1..255")
    if dealer == recipient:
        raise CryptoError("a dealer sends no box to itself")
    return tagged_hash(_TAG_SHARE, election_id, bytes([dealer, recipient]))


def _complaint_context(election_id: bytes, dealer: int, complainer: int, box: SealedBox) -> bytes:
    """Binds a complaint's proof to the election, the slot and the box it opens."""
    return tagged_hash(_TAG_COMPLAINT, election_id, bytes([dealer, complainer]), box.ciphertext)


# ---------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DkgShares:
    """A dealer's sealed shares: one box for every *other* trustee.

    ``boxes`` are in recipient index order with the dealer left out, so a
    ceremony of ``n`` trustees has ``n - 1`` boxes per message (none at all
    when ``n == 1``).  Each box holds the 32-byte share ``f_dealer(recipient)``.
    """

    dealer: int
    boxes: tuple[SealedBox, ...]

    def to_obj(self) -> dict[str, Any]:
        return {"boxes": [box.to_obj() for box in self.boxes], "dealer": self.dealer}

    @classmethod
    def from_obj(cls, obj: Any) -> "DkgShares":
        """Strict decoding; raises :class:`ValidationError`.  Verifies no proof."""
        if not isinstance(obj, dict) or set(obj) != {"boxes", "dealer"}:
            raise ValidationError("malformed DKG shares message")
        if not _is_index(obj["dealer"]):
            raise ValidationError("dealer index must be an integer in 1..255")
        raw = obj["boxes"]
        if not isinstance(raw, list) or len(raw) > MAX_TRUSTEES - 1:
            raise ValidationError("a DKG shares message has at most 254 boxes")
        boxes: list[SealedBox] = []
        for item in raw:
            try:
                box = SealedBox.from_obj(item, max_ciphertext_bytes=SHARE_BOX_BYTES)
            except (CryptoError, EncodingError) as exc:
                raise ValidationError("malformed sealed share") from exc
            if len(box.ciphertext) != SHARE_BOX_BYTES:
                raise ValidationError("a sealed share is exactly 48 bytes of ciphertext")
            boxes.append(box)
        return cls(dealer=obj["dealer"], boxes=tuple(boxes))


@dataclass(frozen=True)
class DkgComplaint:
    """``complainer`` says the share ``dealer`` sealed to it is bad, and opens the box.

    ``shared`` is the box's shared point ``transport_secret * box.ephemeral``
    and ``proof`` a Chaum-Pedersen proof that it has the same discrete log to
    the base ``box.ephemeral`` as the complainer's transport key has to ``G``.
    With a proven shared point anyone can decrypt that one box.
    """

    complainer: int
    dealer: int
    shared: Point
    proof: SigmaProof

    def to_obj(self) -> dict[str, Any]:
        return {
            "complainer": self.complainer,
            "dealer": self.dealer,
            "proof": self.proof.to_dict(),
            "shared": self.shared.to_hex(),
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "DkgComplaint":
        """Strict decoding; raises :class:`ValidationError`.  Verifies no proof."""
        if not isinstance(obj, dict) or set(obj) != {"complainer", "dealer", "proof", "shared"}:
            raise ValidationError("malformed DKG complaint")
        if not _is_index(obj["complainer"]) or not _is_index(obj["dealer"]):
            raise ValidationError("complainer and dealer must be integers in 1..255")
        if obj["complainer"] == obj["dealer"]:
            raise ValidationError("a trustee cannot complain about itself")
        try:
            shared = Point.from_hex(obj["shared"])
            proof = SigmaProof.from_dict(obj["proof"])
        except (CryptoError, EncodingError) as exc:
            raise ValidationError("malformed DKG complaint") from exc
        return cls(complainer=obj["complainer"], dealer=obj["dealer"], shared=shared, proof=proof)


# ---------------------------------------------------------------------------
# Checks on public data
# ---------------------------------------------------------------------------


def verify_commitment_msg(
    election_id: bytes, threshold: int, n: int, commitment: DkgCommitment
) -> bool:
    """True iff ``commitment`` is acceptable for this election's ceremony.

    Checks the dealer index is in ``1..n``, that there are exactly
    ``threshold`` coefficients, and the proof of knowledge of the constant
    term, which is bound to the election, the parameters, the dealer's index
    and every coefficient.  Never raises.
    """
    try:
        params = dkg_params(election_id, threshold, n)
    except CryptoError:
        return False
    return feldman.verify_commitment(params, commitment)


def _shares_shape_ok(shares: object, n: int) -> bool:
    """Structure of a shares message for a ceremony of ``n`` trustees; no proofs."""
    if not isinstance(shares, DkgShares) or not _is_index(shares.dealer) or shares.dealer > n:
        return False
    if not isinstance(shares.boxes, tuple) or len(shares.boxes) != n - 1:
        return False
    return all(
        isinstance(box, SealedBox)
        and _usable(box.ephemeral)
        and isinstance(box.ciphertext, bytes)
        and len(box.ciphertext) == SHARE_BOX_BYTES
        and _proof_ok(box.proof)
        for box in shares.boxes
    )


def verify_shares_msg(election_id: bytes, transport_keys: Sequence[Point], shares: DkgShares) -> bool:
    """True iff ``shares`` is a well-formed shares message for this election.

    ``transport_keys[j - 1]`` is trustee ``j``'s transport key.  Checks that
    the dealer is one of the trustees, that there is exactly one box of the
    right size for every other trustee, and that every box was made for its
    recipient's key and its (election, dealer, recipient) slot by someone who
    knows its ephemeral secret.  It cannot check that a box *contains* the
    right share: only the recipient can, and complains if it does not.
    Never raises.
    """
    if not _is_election_id(election_id) or not _keys_ok(transport_keys):
        return False
    n = len(transport_keys)
    if not _shares_shape_ok(shares, n):
        return False
    recipients = [index for index in range(1, n + 1) if index != shares.dealer]
    return all(
        kem.verify_box(
            transport_keys[recipient - 1], box, share_context(election_id, shares.dealer, recipient)
        )
        for recipient, box in zip(recipients, shares.boxes)
    )


def _share_from_plaintext(commitment: DkgCommitment, recipient: int, plaintext: bytes) -> int | None:
    """The share inside an opened box, or ``None`` if it is not the committed one.

    The recipient and the judge of a complaint both decide with this one
    function, so an honest complaint is always upheld.
    """
    if len(plaintext) != SHARE_BYTES:
        return None
    value = int.from_bytes(plaintext, "big")
    if value >= N or not feldman.verify_share(commitment, recipient, value):
        return None
    return value


def make_complaint(
    election_id: bytes, complainer: int, dealer: int, transport_secret: int, box: SealedBox
) -> DkgComplaint:
    """Open ``dealer``'s box for ``complainer`` to the public.

    This publishes whatever the box holds.  :meth:`TrusteeSession.receive`
    calls it for shares that are bad; called for a good share it gives that
    share away and :func:`judge_complaint` will say ``"complainer"``.

    Raises :class:`CryptoError` if the box was not made for this complainer's
    key and this slot: the shared point of such a box must never be revealed,
    because it could be a copy of a box from another slot or election.
    """
    context = share_context(election_id, dealer, complainer)
    if not _is_scalar(transport_secret) or transport_secret == 0:
        raise CryptoError("transport secret must be a scalar in [1, N-1]")
    if not kem.verify_box(base_mul(transport_secret), box, context):
        raise CryptoError("refusing to open a box that was not made for this slot")
    return DkgComplaint(
        complainer=complainer,
        dealer=dealer,
        shared=kem.shared_point(transport_secret, box),
        proof=dleq_prove(
            transport_secret,
            G,
            box.ephemeral,
            _complaint_context(election_id, dealer, complainer, box),
        ),
    )


def judge_complaint(
    election_id: bytes,
    threshold: int,
    transport_keys: Sequence[Point],
    commitment_of_dealer: DkgCommitment,
    shares_of_dealer: DkgShares,
    complaint: DkgComplaint,
) -> str | None:
    """Decide a complaint from public data.  Never raises.

    ``commitment_of_dealer`` and ``shares_of_dealer`` are the messages the
    chain accepted from ``complaint.dealer``.

    * ``None``: the complaint cannot be judged and must be rejected.  Its
      indices are not two different trustees, the messages given are not that
      dealer's accepted commitment and shares message (they carry another
      index, or fail :func:`verify_commitment_msg` or
      :func:`verify_shares_msg`, which this function runs itself), or the
      proof that ``complaint.shared`` is the box's shared point fails.
    * ``"dealer"``: the proven shared point opens nothing, or opens something
      that is not exactly the 32-byte share the dealer committed to for the
      complainer.  The dealer cheated.
    * ``"complainer"``: the box holds the right share.  The complaint is false
      (and has made that share public).

    AES-GCM does not commit to its key, so the verdict relies on the proof:
    there is exactly one shared point the complainer can prove, and it is the
    one the complainer itself decrypted with.
    """
    if not _is_election_id(election_id) or not _keys_ok(transport_keys):
        return None
    n = len(transport_keys)
    if not isinstance(complaint, DkgComplaint):
        return None
    complainer, dealer = complaint.complainer, complaint.dealer
    if not _is_index(complainer) or not _is_index(dealer):
        return None
    if complainer > n or dealer > n or complainer == dealer:
        return None
    if not _usable(complaint.shared) or not _proof_ok(complaint.proof):
        return None
    if not isinstance(commitment_of_dealer, DkgCommitment) or commitment_of_dealer.index != dealer:
        return None
    if not verify_commitment_msg(election_id, threshold, n, commitment_of_dealer):
        return None
    if not _shares_shape_ok(shares_of_dealer, n) or shares_of_dealer.dealer != dealer:
        return None
    box = shares_of_dealer.boxes[_slot(dealer, complainer)]
    recipient_key = transport_keys[complainer - 1]
    if not dleq_verify(
        G,
        recipient_key,
        box.ephemeral,
        complaint.shared,
        complaint.proof,
        _complaint_context(election_id, dealer, complainer, box),
    ):
        return None
    if not verify_shares_msg(election_id, transport_keys, shares_of_dealer):
        # Not a message the chain can have accepted from this dealer (check 5),
        # so nobody is convicted on it.  A box copied from another slot, dealer
        # or election "does not open" here through no fault of the dealer named,
        # and the complainer can make a valid proof about any box it likes.
        return None
    try:
        plaintext = kem.open_with_shared_point(
            recipient_key, complaint.shared, box, share_context(election_id, dealer, complainer)
        )
    except CryptoError:
        # A box made for this slot (checked just above) that does not
        # authenticate under its one true shared point: the dealer sealed junk.
        return VERDICT_DEALER
    if _share_from_plaintext(commitment_of_dealer, complainer, plaintext) is None:
        return VERDICT_DEALER
    return VERDICT_COMPLAINER


def _ordered_commitments(
    threshold: int, n: int, commitments: Sequence[DkgCommitment], election_id: bytes | None
) -> list[DkgCommitment]:
    """Exactly one commitment per dealer ``1..n``, in index order, or ValidationError.

    Checks the proofs of knowledge only when ``election_id`` is given.
    """
    if not _is_index(threshold) or not _is_index(n) or threshold > n:
        raise ValidationError("need 1 <= threshold <= n <= 255")
    if election_id is not None and not _is_election_id(election_id):
        raise ValidationError("an election id is between 1 and 128 bytes")
    if not isinstance(commitments, (list, tuple)) or len(commitments) != n:
        raise ValidationError("need exactly one DKG commitment from each of the n trustees")
    by_index: dict[int, DkgCommitment] = {}
    for commitment in commitments:
        if not isinstance(commitment, DkgCommitment):
            raise ValidationError("malformed DKG commitment")
        index = commitment.index
        if not _is_index(index) or index > n:
            raise ValidationError("a DKG commitment has a dealer index outside 1..n")
        if index in by_index:
            raise ValidationError("two DKG commitments from the same dealer")
        if not isinstance(commitment.coefficients, tuple) or len(commitment.coefficients) != threshold:
            raise ValidationError("a DKG commitment needs exactly `threshold` coefficients")
        if election_id is not None and not verify_commitment_msg(
            election_id, threshold, n, commitment
        ):
            raise ValidationError("a DKG commitment failed verification")
        by_index[index] = commitment
    # n commitments with distinct indices in 1..n: every index is present.
    return [by_index[index] for index in range(1, n + 1)]


def ceremony_result(
    threshold: int,
    n: int,
    commitments: Sequence[DkgCommitment],
    *,
    election_id: bytes | None = None,
) -> tuple[Point, tuple[Point, ...]]:
    """``(election key, verification keys of trustees 1..n)`` of a finished ceremony.

    Raises :class:`ValidationError` unless ``commitments`` (in any order) is
    exactly one commitment for every dealer index ``1..n``, each with exactly
    ``threshold`` coefficients, and the joint polynomial is not degenerate.

    **Proofs of knowledge.**  With ``election_id`` given, every commitment must
    also pass :func:`verify_commitment_msg`; pass it whenever you have it.
    Without it this function *cannot* check the proofs, and the caller must
    have accepted each commitment with :func:`verify_commitment_msg` before:
    otherwise the rogue-key attack works and the "election key" may belong to
    one trustee alone.
    """
    ordered = _ordered_commitments(threshold, n, commitments, election_id)
    try:
        key = feldman.joint_public_key(ordered)
    except CryptoError as exc:
        raise ValidationError(f"the DKG commitments do not form a ceremony: {exc}") from exc
    # The committed joint polynomial, summed once and evaluated at 1..n
    # (feldman.verification_key would sum it again for every trustee).
    totals: list[Point] = []
    for k in range(threshold):
        total = INFINITY
        for commitment in ordered:
            total = total + commitment.coefficients[k]
        totals.append(total)
    keys: list[Point] = []
    for index in range(1, n + 1):
        pairs: list[tuple[int, Point]] = []
        power = 1
        for total in totals:
            pairs.append((power, total))
            power = power * index % N
        verification_key = multi_mul(pairs)
        if verification_key.is_infinity:
            raise ValidationError("degenerate ceremony: a verification key is the identity")
        keys.append(verification_key)
    return key, tuple(keys)


# ---------------------------------------------------------------------------
# One trustee's private state
# ---------------------------------------------------------------------------


def _ordered_shares(n: int, shares: Sequence[DkgShares]) -> list[DkgShares]:
    """Exactly one well-shaped shares message per dealer ``1..n``, in index order."""
    if not isinstance(shares, (list, tuple)) or len(shares) != n:
        raise ValidationError("need exactly one DKG shares message from each of the n trustees")
    by_dealer: dict[int, DkgShares] = {}
    for message in shares:
        if not _shares_shape_ok(message, n):
            raise ValidationError("malformed DKG shares message")
        if message.dealer in by_dealer:
            raise ValidationError("two DKG shares messages from the same dealer")
        by_dealer[message.dealer] = message
    return [by_dealer[dealer] for dealer in range(1, n + 1)]


class TrusteeSession:
    """One trustee's secrets and steps in one election's ceremony.

    Holds the trustee's polynomial, its transport secret and, once the
    ceremony has succeeded, its share of the election key.  Use
    :meth:`export_secret` (stored with :mod:`medivote.crypto.keystore`) to
    survive a restart; the transport secret is kept separately and is never
    part of that blob.

    ``transport_keys[j - 1]`` is trustee ``j``'s transport key; ``index`` is
    this trustee and ``transport_secret`` the secret of its own key.
    ``coefficients`` (constant term first, exactly ``threshold`` scalars in
    ``[1, N)``) makes the polynomial deterministic; by default it is drawn
    from the system CSPRNG.  Invalid arguments raise :class:`CryptoError`.
    """

    __slots__ = (
        "_election_id",
        "_threshold",
        "_n",
        "_index",
        "_transport_keys",
        "_transport_secret",
        "_params",
        "_coefficients",
        "_commitment",
        "_shares",
        "_final",
    )

    _election_id: bytes
    _threshold: int
    _n: int
    _index: int
    _transport_keys: tuple[Point, ...]
    _transport_secret: int
    _params: DkgParams
    _coefficients: tuple[int, ...]
    _commitment: DkgCommitment
    _shares: DkgShares | None
    _final: int | None

    def __init__(
        self,
        election_id: bytes,
        threshold: int,
        transport_keys: Sequence[Point],
        index: int,
        transport_secret: int,
        coefficients: Sequence[int] | None = None,
    ) -> None:
        self._configure(election_id, threshold, transport_keys, index, transport_secret)
        if coefficients is None:
            coefficients = [random_scalar() for _ in range(threshold)]
        # DkgDealer validates the coefficients and makes the proof of knowledge.
        dealer = feldman.DkgDealer(self._params, index, coefficients)
        self._coefficients = tuple(coefficients)
        self._commitment = dealer.commitment
        self._shares = None
        self._final = None

    def _configure(
        self,
        election_id: bytes,
        threshold: int,
        transport_keys: Sequence[Point],
        index: int,
        transport_secret: int,
    ) -> None:
        if not _keys_ok(transport_keys):
            raise CryptoError("need 1..255 distinct transport keys, none the identity")
        n = len(transport_keys)
        params = dkg_params(election_id, threshold, n)
        if not _is_index(index) or index > n:
            raise CryptoError("trustee index must be in 1..n")
        if not _is_scalar(transport_secret) or transport_secret == 0:
            raise CryptoError("transport secret must be a scalar in [1, N-1]")
        if base_mul(transport_secret) != transport_keys[index - 1]:
            raise CryptoError("the transport secret is not the secret of this trustee's key")
        self._election_id = election_id
        self._threshold = threshold
        self._n = n
        self._index = index
        self._transport_keys = tuple(transport_keys)
        self._transport_secret = transport_secret
        self._params = params

    # -- public facts --------------------------------------------------------

    @property
    def election_id(self) -> bytes:
        return self._election_id

    @property
    def threshold(self) -> int:
        return self._threshold

    @property
    def n(self) -> int:
        return self._n

    @property
    def index(self) -> int:
        return self._index

    @property
    def transport_key(self) -> Point:
        """This trustee's public transport key."""
        return self._transport_keys[self._index - 1]

    @property
    def commitment(self) -> DkgCommitment:
        """The commitment to publish (the same object every time)."""
        return self._commitment

    # -- the ceremony --------------------------------------------------------

    def shares(self) -> DkgShares:
        """The sealed shares to publish (the same message every time it is asked)."""
        if self._shares is None:
            boxes: list[SealedBox] = []
            for recipient in range(1, self._n + 1):
                if recipient == self._index:
                    continue
                share = shamir.eval_polynomial(self._coefficients, recipient)
                boxes.append(
                    kem.seal(
                        self._transport_keys[recipient - 1],
                        scalar_to_bytes(share),
                        share_context(self._election_id, self._index, recipient),
                    )
                )
            self._shares = DkgShares(dealer=self._index, boxes=tuple(boxes))
        return self._shares

    def receive(
        self, commitments: Sequence[DkgCommitment], shares: Sequence[DkgShares]
    ) -> list[DkgComplaint]:
        """Check everyone's messages; return the complaints this trustee must publish.

        ``commitments`` and ``shares`` are the messages the chain accepted,
        one of each from every trustee (this one included), in any order.
        Give it final blocks only.

        Returns ``[]`` when every share sealed to this trustee is good; the
        final share is then available from :meth:`final_share`.  Otherwise
        returns one complaint per bad dealer, in dealer order, and there is no
        final share.  Each call replaces the outcome of the one before.

        Raises :class:`ValidationError`, changing nothing, when the messages
        are not a complete ceremony that the chain could have accepted: a
        missing, repeated or invalid commitment, a commitment under this
        trustee's index that is not this session's, a missing or misshapen
        shares message, or a box addressed to this trustee that fails
        verification.  It never reveals anything about such a box.

        Only the boxes addressed to this trustee have their proofs checked
        here; the others are the business of their recipients and of
        :func:`verify_shares_msg`.
        """
        ordered = _ordered_commitments(self._threshold, self._n, commitments, self._election_id)
        if ordered[self._index - 1].coefficients != self._commitment.coefficients:
            raise ValidationError("the commitment published for this trustee is not this session's")
        messages = _ordered_shares(self._n, shares)
        try:
            verification_key = feldman.verification_key(ordered, self._index)
        except CryptoError as exc:
            raise ValidationError(f"the DKG commitments do not form a ceremony: {exc}") from exc

        received: list[int] = []
        bad_dealers: list[tuple[int, SealedBox]] = []
        own_key = self.transport_key
        for dealer in range(1, self._n + 1):
            if dealer == self._index:
                received.append(shamir.eval_polynomial(self._coefficients, self._index))
                continue
            box = messages[dealer - 1].boxes[_slot(dealer, self._index)]
            context = share_context(self._election_id, dealer, self._index)
            if not kem.verify_box(own_key, box, context):
                # Never decrypt, and above all never complain about, a box
                # that may have been copied from somewhere else.
                raise ValidationError("a box addressed to this trustee failed verification")
            plaintext: bytes | None
            try:
                plaintext = kem.open_box(self._transport_secret, box, context)
            except CryptoError:
                plaintext = None
            share = (
                None
                if plaintext is None
                else _share_from_plaintext(ordered[dealer - 1], self._index, plaintext)
            )
            if share is None:
                bad_dealers.append((dealer, box))
            else:
                received.append(share)

        if bad_dealers:
            complaints = [
                make_complaint(self._election_id, self._index, dealer, self._transport_secret, box)
                for dealer, box in bad_dealers
            ]
            self._final = None
            return complaints
        try:
            final = feldman.final_share(received)
        except CryptoError as exc:
            raise ValidationError(f"degenerate ceremony: {exc}") from exc
        if base_mul(final) != verification_key:  # implied by the checks above; kept as a net
            raise ValidationError("the final share does not match its verification key")
        self._final = final
        return []

    def final_share(self) -> int:
        """This trustee's share of the election key.

        Available only once :meth:`receive` has returned no complaints (or the
        session was restored from a blob made after that); raises
        :class:`ValidationError` otherwise.
        """
        if self._final is None:
            raise ValidationError("no final share: the ceremony has not succeeded for this trustee")
        return self._final

    # -- restart -------------------------------------------------------------

    def _binding(self) -> bytes:
        """What a secret blob belongs to: the election, the seat and the transport keys."""
        return tagged_hash(
            _TAG_SESSION,
            self._election_id,
            bytes([self._threshold, self._n, self._index]),
            *(key.to_bytes() for key in self._transport_keys),
        )

    def export_secret(self) -> bytes:
        """This session's secrets as one canonical byte string, for the keystore.

        Holds the polynomial coefficients, the commitment's proof of knowledge
        (public, kept so that a restored session publishes the identical
        commitment) and, once known, the final share.  It does **not** hold
        the transport secret.  At most 8298 bytes.  Whoever reads it can
        compute every share this trustee dealt and, with the final share, act
        as this trustee: store it encrypted.
        """
        parts = [_BLOB_MAGIC, self._binding(), bytes([self._threshold])]
        parts.extend(scalar_to_bytes(coefficient) for coefficient in self._coefficients)
        parts.append(scalar_to_bytes(self._commitment.proof.c))
        parts.append(scalar_to_bytes(self._commitment.proof.s))
        if self._final is None:
            parts.append(bytes([_STATE_OPEN]))
        else:
            parts.append(bytes([_STATE_FINAL]))
            parts.append(scalar_to_bytes(self._final))
        return b"".join(parts)

    @classmethod
    def restore(
        cls,
        election_id: bytes,
        threshold: int,
        transport_keys: Sequence[Point],
        index: int,
        transport_secret: int,
        secret_blob: bytes,
    ) -> "TrusteeSession":
        """Rebuild a session from :meth:`export_secret`.

        The other arguments are those of the constructor and must describe the
        same election and seat.  Raises :class:`CryptoError` for invalid
        arguments, :class:`EncodingError` for a blob that is not exactly what
        :meth:`export_secret` writes, and :class:`ValidationError` for a
        well-formed blob that belongs to another election or seat or whose
        commitment proof does not verify.
        """
        session = cls.__new__(cls)
        session._configure(election_id, threshold, transport_keys, index, transport_secret)
        if not isinstance(secret_blob, (bytes, bytearray)):
            raise EncodingError("a session blob is bytes")
        blob = bytes(secret_blob)
        head = len(_BLOB_MAGIC) + _BINDING_BYTES + 1  # offset of the first coefficient
        state_at = head + (threshold + 2) * SCALAR_BYTES  # coefficients, then the proof
        if len(blob) not in (state_at + 1, state_at + 1 + SCALAR_BYTES):
            raise EncodingError("session blob has the wrong length")
        if blob[: len(_BLOB_MAGIC)] != _BLOB_MAGIC:
            raise EncodingError("not a version 1 session blob")
        if blob[head - 1] != threshold:
            raise EncodingError("session blob has the wrong number of coefficients")
        scalars = [
            int.from_bytes(blob[offset : offset + SCALAR_BYTES], "big")
            for offset in range(head, state_at, SCALAR_BYTES)
        ]
        coefficients, proof_c, proof_s = scalars[:threshold], scalars[-2], scalars[-1]
        if not all(0 < coefficient < N for coefficient in coefficients):
            raise EncodingError("session blob holds a coefficient outside [1, N-1]")
        if proof_c >= N or proof_s >= N:
            raise EncodingError("session blob holds a proof scalar outside [0, N-1]")
        state, tail = blob[state_at], blob[state_at + 1 :]
        final: int | None = None
        if state == _STATE_FINAL and len(tail) == SCALAR_BYTES:
            final = int.from_bytes(tail, "big")
            if not 0 < final < N:
                raise EncodingError("session blob holds a final share outside [1, N-1]")
        elif state != _STATE_OPEN or tail:
            raise EncodingError("session blob has an invalid state")
        if blob[len(_BLOB_MAGIC) : head - 1] != session._binding():
            raise ValidationError("session blob belongs to another election or trustee seat")
        commitment = DkgCommitment(
            index=index,
            coefficients=tuple(base_mul(coefficient) for coefficient in coefficients),
            proof=SigmaProof(c=proof_c, s=proof_s),
        )
        if not feldman.verify_commitment(session._params, commitment):
            raise ValidationError("session blob holds a commitment proof that does not verify")
        session._coefficients = tuple(coefficients)
        session._commitment = commitment
        session._shares = None
        session._final = final
        return session

    def __repr__(self) -> str:  # never print a secret
        return f"TrusteeSession(index={self._index}, n={self._n}, threshold={self._threshold})"


# ---------------------------------------------------------------------------
# Simulation
# ---------------------------------------------------------------------------


def simulate_ceremony(
    election_id: bytes,
    threshold: int,
    n: int,
    transport_secrets: Sequence[int] | None = None,
) -> tuple[list[TrusteeSession], tuple[Point, tuple[Point, ...]]]:
    """Run an honest ceremony in this process.  For tests and simulation only.

    Every trustee's secrets pass through this one process, which is exactly
    what a real ceremony exists to avoid: never use it to make a real election
    key.  The trustees talk only through the public messages, checked the way
    the chain checks them.

    ``transport_secrets`` (one scalar per trustee, in index order) lets the
    caller fix the transport keys first, which an election id that hashes the
    election definition requires; by default they are generated here.

    Returns ``(sessions, ceremony_result)``: ``sessions[i - 1]`` is trustee
    ``i``, holding its final share, and ``sessions[i - 1].commitment`` and
    ``.shares()`` are the messages it published.
    """
    if not _is_index(threshold) or not _is_index(n) or threshold > n:
        raise CryptoError("need 1 <= threshold <= n <= 255")
    if transport_secrets is None:
        transport_secrets = [random_scalar() for _ in range(n)]
    if not isinstance(transport_secrets, (list, tuple)) or len(transport_secrets) != n:
        raise CryptoError("need exactly one transport secret per trustee")
    if not all(_is_scalar(secret) and secret != 0 for secret in transport_secrets):
        raise CryptoError("transport secrets must be scalars in [1, N-1]")
    transport_keys = [base_mul(secret) for secret in transport_secrets]
    sessions = [
        TrusteeSession(election_id, threshold, transport_keys, index, transport_secrets[index - 1])
        for index in range(1, n + 1)
    ]
    commitments = [session.commitment for session in sessions]
    if not all(verify_commitment_msg(election_id, threshold, n, c) for c in commitments):
        raise ValidationError("a simulated commitment failed verification")
    messages = [session.shares() for session in sessions]
    if not all(verify_shares_msg(election_id, transport_keys, message) for message in messages):
        raise ValidationError("a simulated shares message failed verification")
    for session in sessions:
        if session.receive(commitments, messages):
            raise ValidationError("a simulated trustee complained")
    result = ceremony_result(threshold, n, commitments, election_id=election_id)
    for session, verification_key in zip(sessions, result[1]):
        if base_mul(session.final_share()) != verification_key:
            raise ValidationError("a simulated final share does not match its verification key")
    return sessions, result
