# MediVote 2 architecture

MediVote 2 is a permissioned blockchain for elections with ranked ballots.
It is built so that nobody, including the people who run it, can link a
ballot to a voter, change a ballot, add one, or announce a result that the
public record does not support.

This document is the design the code is built to.  Where the code and this
document disagree, that is a bug in one of them: fix it and say which.

## 1. Goals, in the order they win when they conflict

1. **Ballot secrecy and voter anonymity.** A ballot on the chain carries no
   voter identity.  Eligibility is proven in zero knowledge.
2. **Integrity.** One ballot per eligible voter, no ballot altered or dropped
   after it is final, and a tally anyone can recompute.
3. **Verifiability.** Every check the system makes can be repeated offline by
   anyone holding the genesis file and a copy of the chain.
4. **Availability and recovery.** Several validators, encrypted and signed
   backups in several places, restore with full re-verification.
5. **Small trusted base.** Python standard library plus the `cryptography`
   package (OpenSSL).  No trusted setup.  No floats in anything consensus
   depends on.

## 2. Roles and who has to be trusted for what

| Role | Key | What they do | What goes wrong if they misbehave |
|---|---|---|---|
| Validators | Ed25519 | Order transactions, sign blocks | More than 1/3 can halt the chain; more than 2/3 can fork it.  They can never read or forge a ballot. |
| Administrator | Ed25519 | Creates elections | Can create bad elections, cannot touch existing ones. |
| Registrar | Ed25519 | Puts voter public keys on the roll | Could add keys for people who are not eligible.  The roll is public so this can be audited. |
| Trustees | Ed25519 + secp256k1 | Hold shares of the election decryption key | Fewer than the threshold learn nothing.  A threshold could decrypt early. |
| Voters | secp256k1 | Cast one ballot | A voter can only spoil their own ballot. |
| Anyone | none | Runs the verifier | Nothing. |

## 3. Layers of security

1. **Anonymous eligibility:** a linkable ring signature (LSAG) over the public
   voter roll proves "one of these registered keys signed this" without
   saying which.  The *key image* acts as a nullifier, so a second ballot
   from the same key is detected and rejected without identifying it.
2. **Ballot secrecy:** ballots are encrypted to a key that exists only as
   shares held by the trustees (distributed key generation, threshold t of n).
3. **Zero-knowledge validity:** every proof is a sigma protocol made
   non-interactive with Fiat-Shamir over the whole statement.  Voters prove
   their ballot is well formed; trustees prove each decryption share is
   correct.
4. **Byzantine fault tolerant consensus:** a block is final once validators
   holding more than two thirds of the voting power have signed it.
5. **Tamper-evident ledger:** blocks are hash chained and carry a Merkle root
   of their transactions and the root of the state after executing them.
6. **Universal verifiability:** `medivote verify` replays the chain from the
   genesis file and re-checks every signature, proof and tally.
7. **Separation of duties:** the five roles above use separate keys.
8. **Key protection:** keys at rest are encrypted (scrypt + AES-256-GCM);
   validators persist what they signed so a restart cannot double sign.
9. **Strict input handling:** one canonical encoding, exact key sets, size
   limits, no `pickle`, no `eval`, no floats.
10. **Backups:** encrypted, signed, chunked archives replicated to several
    destinations; recovery key split with Shamir sharing; restore re-verifies
    the whole chain before it is used.

## 4. Ballots and tallies

A ballot is a ranking of the candidates.  Two ballot modes exist because the
two families of counting rules need different things.

**Mode `encrypted_ranking`.**  The ranking is sealed to the trustees' key
(hashed ElGamal KEM + AES-256-GCM, with a proof of knowledge that makes the
box non-malleable) and signed with the ring signature.  After the election
closes, trustees publish decryption shares with proofs, the chain opens every
ballot and counts them.  Individual rankings become public but are not linked
to voters.  Supports every rule, and truncated rankings.

**Mode `pairwise`.**  The voter encrypts, for every pair of candidates,
one bit saying which they prefer, with exponential ElGamal, and proves in
zero knowledge that every bit is 0 or 1 and that the bits form a consistent
ranking (for every three candidates i<j<k: x_ij + x_jk - x_ik is 0 or 1,
which excludes exactly the two cyclic patterns).  Ciphertexts are added up
and only the totals are decrypted: the pairwise matrix.  No individual
ranking is ever opened.  Supports the rules that need only the pairwise
matrix.  Proof size grows with the cube of the number of candidates, so this
mode is limited to ten candidates.

**Tally rules.**  The rule is part of the election definition, fixed when
the election is created, and enforced by the chain.

| Rule | Needs | What it is |
|---|---|---|
| `condorcet_irv` | rankings | The Condorcet winner if there is one, otherwise instant runoff.  **Default.** |
| `irv` | rankings | Instant-runoff voting, what most laws mean by ranked choice voting. |
| `ranked_pairs`, `schulze`, `minimax`, `copeland` | pairwise matrix | Condorcet methods. |
| `borda` | pairwise matrix | Borda count. |

*Why there is a switch.*  The median voter theorem says that when voters'
preferences are single peaked along one axis, the candidate preferred by the
median voter beats every other candidate head to head: the Condorcet winner.
Instant runoff does not always elect that candidate (the centre can be
eliminated first).  So "ranked choice voting" and "the median voter's choice"
can name different winners from the same ballots.  Every result therefore
reports the pairwise matrix, the Condorcet winner if any, and, when rankings
are available, the instant-runoff winner too, and says so when they differ.

## 5. Life of an election

1. `election_create` (administrator): candidates, mode, rule, opening and
   closing times, registrar, trustees, threshold.
2. `dkg_commit`, `dkg_share`, `dkg_complaint` (trustees): distributed key
   generation.  A valid complaint aborts the ceremony; nothing is ever
   decrypted with a key from an aborted ceremony.
3. `roll_add`, `roll_seal` (registrar): voter public keys, each with a proof
   of possession.  The sealed roll is split into rings.
4. `ballot_cast` (anonymous, no sender): accepted while block time is inside
   the voting window, if the ring signature and proofs verify and the key
   image has not been seen.
5. `decrypt_share` (trustees): after the closing time only.
6. The chain computes the result deterministically as soon as enough valid
   shares are in, and records it in the state.

## 6. Code map

```
medivote/codec.py, errors.py     canonical JSON, tagged hashes, error types
medivote/crypto/                 group, sigma proofs, ElGamal, set-membership
                                 proofs, ring signatures, threshold keys,
                                 sealed boxes, signatures, Merkle, keystore
medivote/tally/                  counting rules (pure functions)
medivote/protocol/               elections, rolls, ballots, trustees, voters
medivote/chain/                  transactions, blocks, state machine,
                                 consensus, storage
medivote/backup/                 archives, replication, restore
medivote/node/                   node process and HTTP API
medivote/verifier.py, cli.py     universal verifier and command line
legacy/                          the previous code base, kept for reference
```

A module imports only from layers listed above it (crypto never imports
chain, the tally never imports anything but codec and errors, and so on).

## 7. Conventions every module follows

* Bytes travel as lower-case hex.  Points are 33-byte compressed secp256k1,
  scalars 32 bytes big endian.
* Every object on the wire has `to_obj()` and a strict `from_obj()` that
  demands the exact key set and types, rejects `bool` where an `int` is
  expected, and enforces length limits.  Decoding raises; verifying returns
  `False`.
* Every hash is `codec.tagged_hash` with a tag `medivote/<module>/<purpose>`.
  Every Fiat-Shamir challenge hashes all bases, public values, commitments and
  a context, through `crypto.sigma.challenge`.
* Secrets come from `secrets`, never `random`.  Proof nonces come from
  `crypto.sigma.derive_nonce` (hedged).
* The group arithmetic is pure Python and **not constant time**.  That is a
  known limit of this reference implementation: see the threat model.
