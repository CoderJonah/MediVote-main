# MediVote 2 architecture

MediVote 2 is a permissioned blockchain for elections with ranked ballots.
It is built so that nobody, including the people who run it, can link a
ballot to a voter, change a ballot, add one, or announce a result that the
public record does not support.

This document is the design the code is built to.  Where the code and this
document disagree, that is a bug in one of them: fix it and say which.

**Status.**  The design is built: the cryptography, the counting rules,
both ballot formats, the key ceremony, the chain, the election as
transactions on that chain, a node, a command line, an auditor, backups and
a voting page are in this tree and have tests.  Where a part of the design
is not built, this document says "not built".  The code has had no outside
security audit and must not be used for a real election.  The first
paragraph above states what the design aims at.  It is not a property of
the code today; [`THREAT_MODEL.md`](THREAT_MODEL.md) says what each attacker
can and cannot do, and [`STATUS.md`](STATUS.md) says in plain words where
things stand.  [`PROTOCOL.md`](PROTOCOL.md) specifies the cryptography as
built and [`TRANSACTIONS.md`](TRANSACTIONS.md) the election on the chain.

## 1. Goals, in the order they win when they conflict

1. **Ballot secrecy and voter anonymity.** A ballot on the chain carries no
   voter identity.  Eligibility is proven in zero knowledge.
2. **Integrity.** One ballot per eligible voter, no ballot altered or dropped
   after it is final, and a tally anyone can recompute.
3. **Verifiability.** Every check the system makes can be repeated offline by
   anyone holding the genesis file and a copy of the chain.
4. **Availability and recovery.** Several validators, encrypted and signed
   backups in several places, restore that re-verifies every block and
   commit signature (it does not re-execute transactions; see layer 10).
   An election that cannot finish fails at a deadline and frees its place.
5. **Small trusted base.** Python standard library plus the `cryptography`
   package (OpenSSL).  No trusted setup.  No floats in anything consensus
   depends on.

## 2. Roles and who has to be trusted for what

| Role | Key | What they do | What goes wrong if they misbehave |
|---|---|---|---|
| Validators | Ed25519 | Order transactions, sign blocks | With total voting power `T`, a block needs power `Q = 2T // 3 + 1`.  Validators holding `T - 2T // 3` or more (a third or more) can halt the chain by not signing.  The consensus core is built to stay safe while faulty power is at most `(T - 1) // 3`; above that, validators that sign conflicting messages may be able to fork it.  A proposer can leave transactions out of its block.  They cannot read a ballot or forge one. |
| Administrator | Ed25519, listed in the genesis document | Creates elections (`election_create`) | Can create bad elections and use up the places for elections in progress (at most 64).  Cannot touch existing ones. |
| Registrar | Ed25519 | Puts voter public keys on the roll and seals it | Can add keys for people who are not eligible, or keys of its own, and leave eligible people out.  The roll is public so this can be audited, but nothing in the system checks eligibility.  It cannot shape the rings without a threshold of trustees (layer 1). |
| Trustees | Ed25519 + secp256k1 | Make the election key together, make the ring seed, hold shares of the decryption key | Fewer than the threshold learn nothing.  One trustee can make the key ceremony fail.  A threshold can decrypt early, and can decrypt any single ballot in either mode.  If more than `n - threshold` are missing, nothing is counted and the election fails at its deadline. |
| Voters | secp256k1 | Cast one ballot | A voter can only spoil their own ballot.  (The roll refuses a key whose negation is already on it, which would give one secret two votes.) |
| Anyone | none | Runs the auditor (`medivote audit export`, `medivote audit verify`) | Nothing. |

The code does not force these roles to hold different keys.

## 3. Layers of security

1. **Anonymous eligibility:** a linkable ring signature (LSAG) over the public
   voter roll proves "one of these registered keys signed this" without
   saying which.  The *key image* acts as a nullifier, so a second ballot
   from the same key is detected and rejected without identifying it.
   The anonymity set is the voter's ring, not the whole roll.  The rings
   are cut from the sealed roll in an order fixed by a seed that a
   threshold of trustees makes only after the roll is sealed
   (`medivote/protocol/beacon.py`), so neither the registrar nor whoever
   registers the last key can choose who shares a ring.  A threshold of
   trustees working with the registrar still can.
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
6. **Universal verifiability:** `medivote audit export` writes the public
   record of one election (every block up to its end, with the commits) to
   a file, and `medivote audit verify` re-checks that file against the
   genesis document: the blocks, every signature and proof of the election,
   and the count (`medivote/audit/`, [`AUDIT.md`](AUDIT.md)).  The auditor
   imports nothing from `medivote/chain/` or `medivote/election/`.
7. **Separation of duties:** the five roles above are meant to use separate
   keys.  The code does not enforce it: one key can be used in two roles.
8. **Key protection:** keys at rest are encrypted (scrypt + AES-256-GCM);
   a validator records what it signed in a sign guard file before it
   releases a signature, so a restart cannot sign a different message for
   the same slot, and runs consensus over a write-ahead log so that a
   restart continues where it stopped (`medivote/chain/driver.py`).  A
   validator restored from a backup signs nothing until its operator has
   said through which height it may have signed (see
   [`OPERATIONS.md`](OPERATIONS.md)).
9. **Strict input handling:** one canonical encoding, exact key sets, size
   limits, no `pickle`, no `eval`, no floats.
10. **Backups:** encrypted, signed, chunked archives replicated to several
    destinations; recovery key split with Shamir sharing; restore re-checks
    every block, hash link and commit signature against the genesis
    document before the directory is put in place.  It does not re-execute
    transactions, so it does not check `state_root`, and it cannot tell a
    complete chain from one that ends early unless the caller gives a
    minimum height.  Only local directories are implemented as destinations.

## 4. Ballots and tallies

A ballot is a ranking of the candidates.  Two ballot modes exist because the
two families of counting rules need different things.

**Mode `encrypted_ranking`.**  The ranking is sealed to the trustees' key
(hashed ElGamal KEM + AES-256-GCM, with a proof of knowledge that makes the
box non-malleable) and signed with the ring signature.  After the election
closes, trustees publish decryption shares with proofs (`decrypt_share`),
and the chain opens every ballot and counts them.  Individual rankings
become public but are not linked to voters.  Supports every rule, and
truncated rankings.

**Mode `pairwise`.**  The voter encrypts, for every pair of candidates,
one bit saying which they prefer, with exponential ElGamal, and proves in
zero knowledge that every bit is 0 or 1 and that the bits form a consistent
ranking (for every three candidates i<j<k: x_ij + x_jk - x_ik is 0 or 1,
which excludes exactly the two cyclic patterns).  Ciphertexts are added up
and only the totals are meant to be decrypted: the pairwise matrix.  Honest
trustees never open an individual ranking.  That is a rule the trustees
follow, not something the cryptography enforces: each ballot's ciphertexts
are public, and a threshold of colluding trustees can decrypt a single
ballot.  Supports the rules that need only the pairwise matrix, and complete
rankings only.  Proof size grows with the cube of the number of candidates,
so this mode is limited to ten candidates.

**Tally rules.**  The rule is part of the election definition and is hashed
into the election identifier, so it cannot change afterwards.  Every
definition names its rule; the chain counts with that rule in the block
that completes the decryption (`medivote/election/handlers.py`).

| Rule | Needs | What it is |
|---|---|---|
| `condorcet_irv` | rankings | The Condorcet winner if there is one, otherwise instant runoff.  The rule the code names as its default (`medivote.tally.DEFAULT_RULE`). |
| `irv` | rankings | Instant-runoff voting, what most laws mean by ranked choice voting. |
| `ranked_pairs`, `schulze`, `minimax`, `copeland` | pairwise matrix | Condorcet methods. |
| `borda` | pairwise matrix | Borda count. |

*Why there is a switch.*  The median voter theorem has conditions.  It says:
if the candidates can be placed on one line so that every voter's ranking is
single peaked on that line, and the number of voters is odd, then the
favourite of the median voter beats every other candidate head to head: the
Condorcet winner.  With an even number of voters two candidates can tie head
to head and there may be no Condorcet winner; the rule's tie handling then
decides.  The theorem does not say that real ballots are single peaked.
When they are not, there may be no Condorcet winner at all.  Instant runoff
does not always elect the Condorcet winner even when the conditions hold
(the centre can be eliminated first).  So "ranked choice voting" and "the
median voter's choice" can name different winners from the same ballots.
Every result therefore reports the pairwise matrix, the Condorcet winner if
any, and, when rankings are available, the instant-runoff winner too, and
says so when they differ.  See [`TALLY_RULES.md`](TALLY_RULES.md), section 4,
and the worked example and the open question for the project's owner in
[`PROTOCOL.md`](PROTOCOL.md), section 17.  The rules `condorcet_irv` and
`irv` need the rankings, so they are refused for `pairwise` ballots.

*Ties and the seed.*  Exact ties are broken by an order of the candidates
derived from a seed (`medivote/tally/ties.py`).  The tally refuses an empty
seed.  On the chain the seed is a value only a threshold of trustees can
compute and that has exactly one valid value: the election key's secret
times a point hashed from the election identifier and the digest of the
accepted ballots, published with the same proofs as a decryption share
(position 0 of the decryption; `medivote/election/handlers.py`,
`tie_break_base` and `tie_seed_from`).  It is fixed when the ballot box
closes.  A threshold of trustees can compute it before the count.
[`TALLY_RULES.md`](TALLY_RULES.md), section 6, discusses the choice.

## 5. Life of an election

Each step is a transaction (`medivote/election/`); every node checks every
rule from the public state.  [`TRANSACTIONS.md`](TRANSACTIONS.md) has the
payloads, the state keys and the costs.

1. `election_create` (administrator): candidates, mode, rule, opening and
   closing times, registrar, trustees, threshold, ring size.
2. `dkg_precommit`, `dkg_commit`, `dkg_shares`, `dkg_ready` (trustees):
   distributed key generation.  Every trustee first publishes a hash of its
   commitment, then the commitment, then the shares, then a proof that it
   holds its share.  A `dkg_complaint` that can be judged ends the ceremony
   and fails the election, whoever is at fault; nothing is ever decrypted
   with a key from a failed ceremony.
3. `roll_add`, `roll_seal` (registrar): voter public keys, each with a proof
   of possession.
4. `ring_seed_share` (a threshold of trustees), once the ceremony is
   complete and the roll is sealed: the ring seed, and with it the rings.
5. `ballot_cast` (anonymous, no sender): accepted while block time is inside
   the voting window, if the rings exist, the ring signature and proofs
   verify and the key image has not been seen.
6. `decrypt_share` (trustees): after the closing time only, and only for the
   positions the chain fixed at closing.
7. The chain computes the result deterministically in the block in which
   enough valid shares are in, and records it in the state.

An election that is not ready at its opening time fails.  So does one whose
ceremony, ring seed or decryption is not done within a fixed number of
blocks (`medivote/election/schema.py`).  A failed election shows no result.

## 6. Code map

```
medivote/codec.py, errors.py     canonical JSON, tagged hashes, error types
medivote/crypto/
    group.py                     secp256k1, hash to point (pure Python)
    sigma.py                     hash to scalar, challenges, nonces, Schnorr
                                 and Chaum-Pedersen proofs
    elgamal.py, dlog.py          exponential ElGamal, small discrete logs
    bitproof.py                  set-membership (one-of-many) proofs
    ring.py                      linkable ring signatures, key images
    kem.py                       sealed boxes
    shamir.py, threshold.py      secret sharing, distributed key generation
    sigs.py                      Ed25519 role signatures
    merkle.py                    Merkle trees and proofs
    keystore.py                  password-encrypted key files
medivote/tally/                  counting rules (pure functions): ballots,
                                 pairwise, irv, condorcet, borda, rules,
                                 ties, median; analysis and report explain
                                 a result in plain words
medivote/protocol/
    election.py                  election definition and identifier
    roll.py                      voter roll, proofs of possession, rings
    voter.py                     voter key and key file
    ballot.py                    ballot mode encrypted_ranking
    pairwise.py                  ballot mode pairwise
    dkg.py                       key ceremony messages and complaints
    beacon.py                    ring seed, proof that a trustee holds its share
    decryption.py                trustees' decryption batches
medivote/chain/
    tx.py, block.py, commit.py   transaction envelope, blocks, commits
    genesis.py, validators.py    genesis document, validator set, quorum
    state.py                     key-value state with a Merkle root
    store.py                     append-only block store
    mempool.py                   pending transactions
    app.py                       state machine: handlers, replay window,
                                 work limit of a block
    driver.py                    one node's deterministic core
    consensus/                   core, messages, evidence, signguard, wal,
                                 app (interface), sim (test simulator)
medivote/backup/
    archive.py                   encrypted, signed archive format
    secretshare.py               text shares of the backup key
    destinations.py              where copies go (local directories only)
    manager.py                   replication, verification, retention
    chain.py                     backing up and restoring a node
medivote/audit/                  the auditor: transcript (file format),
                                 election_audit, chain_audit
medivote/client/http.py          HTTP client that checks blocks and state
                                 proofs against the genesis validators
medivote/election/
    schema.py                    transaction types, state keys, limits,
                                 deadlines
    txs.py                       builders for the transactions
    handlers.py                  the rules of every transaction, the count
    queries.py                   views of an election read from the state
    actors.py                    administrator, registrar, trustee and voter
                                 as objects that talk to a node
    export.py                    writes the audit transcript of an election
medivote/node/
    channel.py, p2p.py           encrypted links between nodes, gossip
    rpc.py, routes.py, static.py HTTP interface, election routes, the page
    config.py, layout.py         a node's configuration and data directory
    service.py, aio.py           the node process
medivote/cli/                    the `medivote` command: keys, genesis,
                                 node, election, tally, audit, store, backup
web/index.html, site.mjs, site/  the website (WEBSITE.md)
web/plain.html, app.mjs          the plain voting page
web/ui/                          the voting flow both of them use
web/js/medivote/                 JavaScript port of what a voter needs:
                                 codec, hash, group, sigma, elgamal,
                                 bitproof, kem, ring, merkle, election,
                                 roll, ballot, pairwise, keyfile, tx, api,
                                 tallyview
web/tests/                       JavaScript tests (node --test)
tools/                           test-vector generators, group benchmark
tests/                           unit, integration and interop tests, test
                                 vectors
legacy/                          the previous code base, kept for reference
```

A module imports only from layers listed above it.  As built: `crypto`
imports only `codec` and `errors`; `tally` imports only `codec` and
`errors`; `protocol` imports `codec`, `crypto`, `tally` and `errors`;
`chain` imports only `codec`, `crypto` and `errors`; `backup` imports
`chain`, `codec`, `crypto` and `errors`; `audit` imports `codec`, `crypto`,
`protocol`, `tally` and `errors`, and nothing from `chain` or `election`;
`client` imports `chain`, `codec` and `errors`; `election` imports `audit`,
`chain`, `client`, `codec`, `crypto`, `protocol`, `tally` and `errors`;
`node` imports `chain`, `codec`, `crypto`, `election`, `protocol`, `tally`
and `errors`; `cli` imports from all of them.
`tests/unit/test_docs.py` checks this paragraph against the imports.

## 7. Conventions every module follows

* Bytes travel as lower-case hex.  Points are 33-byte compressed secp256k1,
  scalars 32 bytes big endian.
* Every object on the wire has `to_obj()` and a strict `from_obj()` that
  demands the exact key set and types, rejects `bool` where an `int` is
  expected, and enforces length limits.  Decoding raises; verifying returns
  `False`.
* Every protocol hash is `codec.tagged_hash` with a tag that starts with
  `medivote/`.  Exceptions, none of them a protocol hash of its own: the
  SHA-512 expansion inside `hash_to_scalar`, HKDF-SHA256 key derivation in
  the sealed box and the backup archive, scrypt in the keystore, and plain
  SHA-256 file digests inside a backup archive.
  Every Fiat-Shamir challenge hashes all bases, public values, commitments and
  a context, through `crypto.sigma.challenge`, which puts
  `medivote/challenge/` in front of a short proof name.
  [`PROTOCOL.md`](PROTOCOL.md) section 18 lists the tags in use.
* Secrets come from `secrets`, never `random`.  Proof nonces come from
  `crypto.sigma.derive_nonce` (hedged).
* The group arithmetic is pure Python and **not constant time**.  That is a
  known limit of this reference implementation: see
  [`THREAT_MODEL.md`](THREAT_MODEL.md), section 4.4.
