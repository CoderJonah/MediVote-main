"""A voter's key: registering, finding one's own ballot, storing the key, casting.

A voter has one secp256k1 key pair.  The public key goes on the voter roll
with a proof of possession; the secret key makes the ring signature on the
ballot.  The key image for an election is a fixed function of the secret key
and the election id, so a voter can recompute it later and look for their own
ballot on the chain without anybody else being able to.

Things to know
--------------
* Whoever holds the secret key can vote in the voter's place and can identify
  the voter's ballot (by recomputing the key image).  The key file is the
  voter's whole secret: it is only ever written encrypted
  (:mod:`medivote.crypto.keystore`, scrypt + AES-256-GCM), with mode 0600, and
  an existing file is never overwritten unless asked.
* ``repr`` and ``str`` of a :class:`VoterKey` show the public key only.
  Python cannot wipe memory, and ``dataclasses.asdict`` or direct attribute
  access will of course still hand out the secret.
* The arithmetic is not constant time (see :mod:`medivote.crypto.group`).
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Union

from ..crypto import keystore
from ..crypto import ring as lsag
from ..crypto.group import Point, base_mul, random_scalar, scalar_from_bytes, scalar_to_bytes
from ..errors import CryptoError, ValidationError
from .ballot import RankedBallot, cast_ranked_ballot
from .election import MODE_ENCRYPTED_RANKING, MODE_PAIRWISE, ElectionConfig, check_election_id
from .pairwise import PairwiseBallot, cast_pairwise_ballot
from .roll import RollEntry, check_secret, prove_possession

#: The ``kind`` label of a voter key file.
KEY_KIND = "voter"

PathLike = Union[str, "os.PathLike[str]"]


@dataclass(frozen=True, repr=False)
class VoterKey:
    """A voter's secret key, a scalar in ``[1, N-1]``.

    Raises :class:`CryptoError` when built from anything else.
    """

    secret: int = field(repr=False)

    def __post_init__(self) -> None:
        check_secret(self.secret)

    def __repr__(self) -> str:  # never print the secret
        return f"VoterKey(public={self.public.to_hex()})"

    @classmethod
    def generate(cls) -> "VoterKey":
        """A fresh key from the operating system's random number generator."""
        return cls(secret=random_scalar())

    @property
    def public(self) -> Point:
        """The public key ``secret * G``: what goes on the voter roll."""
        return base_mul(self.secret)

    def registration(self, election_id: bytes) -> RollEntry:
        """The roll entry for this key: the public key and a proof of possession.

        The proof is bound to ``election_id`` and is of no use in another
        election.  Raises :class:`ValidationError` for a malformed election id.
        """
        return RollEntry(public=self.public, proof=prove_possession(self.secret, election_id))

    def key_image(self, election_id: bytes) -> Point:
        """This key's nullifier in the election: the ``key_image`` of its ballot.

        Lets a voter find their own ballot on the chain.  It also lets anyone
        else who learns the secret key do the same.
        """
        return lsag.key_image(self.secret, check_election_id(election_id))

    def save(
        self,
        path: PathLike,
        password: str,
        *,
        overwrite: bool = False,
        scrypt_n: int = keystore.DEFAULT_SCRYPT_N,
    ) -> None:
        """Write the key to ``path``, encrypted under ``password``.

        The file is written atomically with mode 0600 and records the public
        key in the clear.  An existing file is refused unless ``overwrite`` is
        true.  Raises :class:`CryptoError` for an unusable password and
        :class:`StorageError` if the file cannot be written.
        """
        obj = keystore.encrypt_key(
            scalar_to_bytes(self.secret),
            password,
            kind=KEY_KIND,
            public=self.public.to_hex(),
            scrypt_n=scrypt_n,
        )
        keystore.save_keyfile(path, obj, overwrite=overwrite)

    @classmethod
    def load(cls, path: PathLike, password: str) -> "VoterKey":
        """Read a key written by :meth:`save`.

        Raises :class:`StorageError` if the file is missing or malformed and
        :class:`CryptoError` for a wrong password or a modified file (the two
        cannot be told apart), for a key file of another kind, and for a file
        whose public label does not belong to the secret inside it.
        """
        obj = keystore.load_keyfile(path)
        kind, raw = keystore.decrypt_key(obj, password)
        # kind and public are authentic from here on.
        if kind != KEY_KIND:
            raise CryptoError("the key file does not hold a voter key")
        try:
            secret = scalar_from_bytes(raw)
        except CryptoError:
            raise CryptoError("the key file does not hold a valid voter key") from None
        key = cls(secret=secret)
        if obj["public"] != key.public.to_hex():
            raise CryptoError("the key file's public key does not match its secret key")
        return key


def cast_ballot(
    config: ElectionConfig,
    election_key: Point,
    rings: Sequence[Sequence[Point]],
    voter: VoterKey,
    ranking: Sequence[int],
) -> RankedBallot | PairwiseBallot:
    """Cast ``ranking`` in the ballot mode the election uses.

    Raises :class:`ValidationError` for whatever the mode's own cast function
    refuses (see :func:`medivote.protocol.ballot.cast_ranked_ballot` and
    :func:`medivote.protocol.pairwise.cast_pairwise_ballot`).
    """
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    if not isinstance(voter, VoterKey):
        raise ValidationError("not a voter key")
    config.validate()
    if config.ballot_mode == MODE_ENCRYPTED_RANKING:
        return cast_ranked_ballot(config, election_key, rings, voter.secret, ranking)
    if config.ballot_mode == MODE_PAIRWISE:
        return cast_pairwise_ballot(config, election_key, rings, voter.secret, ranking)
    raise ValidationError("unknown ballot mode")  # unreachable for a valid definition
