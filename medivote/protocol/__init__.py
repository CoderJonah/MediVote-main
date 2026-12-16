"""The election protocol: what an election is and what a valid ballot looks like.

Everything in this package is pure functions over plain, immutable data.
Nothing here touches the chain, the clock or the network; the only file
access is :mod:`medivote.protocol.voter` reading and writing a voter's key
file through :mod:`medivote.crypto.keystore`.

    election   the election definition and its identifier
    roll       the voter roll: proofs of possession, the roll digest, rings
    ballot     ballot mode ``encrypted_ranking``: a sealed ranking, ring signed
    pairwise   ballot mode ``pairwise``: encrypted bits with zero-knowledge proofs
    voter      a voter's key: registration, key image, key file, casting

What the caller (the chain's state machine) still has to do
-----------------------------------------------------------
* Keep the set of key images it has accepted for an election and refuse a
  ballot whose key image is already in it.  Verification here says "a member
  of this ring signed this ballot", not "this member has not voted yet".
* Look up the ring a ballot names (``ballot.ring_index``) in the rings it got
  from :func:`medivote.protocol.roll.assign_rings` and pass that ring to the
  verifier; a ring index outside the election's rings is the caller's to refuse.
* Check every roll entry's proof of possession before the roll is sealed.
* Enforce the voting window and everything else that depends on time or state.
"""
