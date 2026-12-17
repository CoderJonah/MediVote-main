# MediVote 2 threat model

This document says who can attack an election on a MediVote 2 chain, what
each attacker can do, and what each cannot do and why.  It was written by
reading the code in this tree.  Every "cannot" names the mechanism and a
test file that shows it.  Where nobody has worked a question through, the
table says "not analysed" and does not guess.

**The system has had no outside security audit and must not be used for a
real election.**  The tests named here were written by the people who wrote
the code, and in part by other workers of the same project who reviewed it.
They show that a check is there and fires.  They do not show that the design
is secure.  [`STATUS.md`](STATUS.md) says the same in plain words.

## 1. Words

* `T` is the total voting power of the validators.  A block is final with
  signatures from power `Q = 2T // 3 + 1` or more
  (`medivote/chain/validators.py`).
* `n` is the number of trustees of an election and `t` its threshold.  An
  election definition may set `t` as low as 1; everything below about "fewer
  than the threshold" assumes the people who set up the election chose a
  threshold that no single party can reach.
* A **ring** is the group of roll keys a voter hides among.  The sealed roll
  is cut into rings of about `ring_size` keys (`medivote/protocol/roll.py`).
* **Assumed** means taken on trust from the cryptographic assumptions in
  section 3.  No test can show such a property.

The code does not force the roles to use different keys: one Ed25519 key
may be administrator, registrar, trustee and validator at once.  Keeping the
roles apart is a rule for the people who set up a chain and an election.

## 2. Who can do what

| Attacker | Can | Cannot, and what stops them |
|---|---|---|
| **A voter** (one key on the roll) | Cast one ballot.  In `encrypted_ranking` mode, seal something that is not a ranking: it counts as spoiled.  Prove to anyone how they voted (section 4.1).  Give or sell their key before voting. | Vote twice: both ballots carry the same key image and the chain refuses the second (`medivote/election/handlers.py`; `tests/unit/test_election_ballots.py`).  Vote outside the voting window or before the rings exist (same files, and `tests/unit/test_election_hardening.py`).  Copy another voter's ballot: the box and every proof are bound to the casting ballot's key image (`tests/unit/test_protocol_ballot.py`, `tests/unit/test_protocol_pairwise.py`).  In `pairwise` mode, cast anything but one complete ranking: one proof per pair and per triple (`tests/unit/test_protocol_pairwise.py`); that the proofs are sound is assumed.  Get a key and its negation onto the roll to vote twice with one secret (`tests/unit/test_election_setup.py`). |
| **An outsider on the network** (no key) | Read everything a node's HTTP interface answers, if they can reach it: there is no TLS and no sign-in, and all of it is public data.  See which address sent which ballot (section 4.5).  Send ballot transactions, which are unsigned, and make a node spend the time to check them.  Fill connection slots, cut or delay connections. | Read or change what two nodes say to each other, or connect as a node: links are encrypted and both ends prove a node key that the other side allows (`medivote/node/channel.py`; `tests/unit/test_node_channel.py`).  Send a transaction for a role without that role's key, or replay one (`medivote/chain/tx.py`, `medivote/chain/app.py`; `tests/unit/test_tx.py`, `tests/unit/test_chain_app.py`).  Cast a ballot without the secret of a key on the roll (`tests/unit/test_election_ballots.py`, `tests/unit/test_ring.py`).  Make a visitor's browser call a node on the visitor's own machine under another host name (`tests/unit/test_node_rpc.py`).  Whether an outsider can keep a node from doing its work by traffic alone was not analysed beyond the limits in `medivote/node/rpc.py` and `medivote/node/p2p.py`. |
| **The registrar** of an election | Put any keys on the roll, in any number, also its own, and vote with them.  Leave an eligible person's key off.  Seal the roll when it likes.  Register several keys for one person. | Choose who shares a ring with whom: the rings come from a seed that a threshold of trustees makes only after the roll is sealed (`medivote/protocol/beacon.py`; `tests/unit/test_election_hardening.py`, `tests/unit/test_election_beacon.py`).  Change the roll after sealing it (`tests/unit/test_election_setup.py`).  Register a key whose secret it does not hold: every entry carries a proof of possession (`tests/unit/test_protocol_roll.py`).  Read a ballot: it holds no part of the election key.  Tell which ring member cast a ballot, unless it controls the other members (assumed). |
| **An administrator** (a key in the genesis file) | Create elections with candidates, rule, registrar, trustees and threshold of its choosing, also a registrar and trustees that are itself.  Use up the places for elections in progress (at most 64 at a time; deadlines free them). | Change or remove an election that exists: the id is a hash of the whole definition and no transaction alters one (`medivote/protocol/election.py`; `tests/unit/test_election_setup.py`, `tests/unit/test_protocol_election.py`).  Create an election for another chain (`tests/unit/test_election_setup.py`). |
| **One trustee** (fewer than the threshold) | Make the election fail during setup: by a complaint, right or wrong, by staying silent, or by not proving its share before the opening time.  Let the ceremony fail after seeing the others' commitments.  Read the shares dealt to it. | Read a ballot or learn the election key: shares below the threshold are assumed to reveal nothing (`tests/unit/test_threshold.py`, `tests/unit/test_review_trustee.py`).  Choose its part of the key after seeing the others': every trustee publishes a hash first (`medivote/protocol/dkg.py`; `tests/unit/test_election_setup.py`, `tests/unit/test_review_trustee.py`).  Publish a wrong decryption or a wrong part of the ring seed: each carries a proof against the trustee's verification key (`tests/unit/test_protocol_decryption.py`, `tests/unit/test_election_decrypt.py`, `tests/unit/test_election_beacon.py`).  Change the result: a missing trustee can only make it absent. |
| **A threshold of trustees** together | Read **every ballot in both modes**, at any time, also before the election closes, and off the chain where nobody sees it (section 4.2).  Compute the ring seed before the roll is sealed and the tie-break seed before the count.  With the registrar: shape the rings.  By refusing: leave the election without a result. | Tell which ring member cast a ballot (assumed; it does not depend on the election key).  Forge or alter a ballot (`tests/unit/test_ring.py`, `tests/unit/test_election_ballots.py`).  Publish a count that the ballots do not support: every opening carries a proof that holds for one value only, and the chain and the auditor count again (`tests/unit/test_election_decrypt.py`, `tests/unit/test_audit_chain.py`). |
| **One validator** (less than a third of the power) | Leave any transaction out of the blocks it proposes.  Sign two conflicting messages; the two signatures are proof against it (`medivote/chain/consensus/evidence.py`), and nothing is done with that proof automatically.  Keep other nodes busy checking what it signs. | Make a block final alone (`tests/unit/test_sigs_validators_commit.py`, `tests/unit/test_consensus_core.py`).  Get an invalid block or transaction accepted: every node runs every check itself (`tests/unit/test_chain_app.py`, `tests/unit/test_block.py`).  Read a ballot, forge one, or forge a trustee's proof. |
| **A third of the validators** or more | With power `T - 2T // 3` or more: stop the chain by not signing, or keep a chosen transaction out for as long as they act together.  With more than `(T - 1) // 3` signing conflicting messages, and control over who sees what: possibly make two different blocks final at one height.  With `Q` or more: decide what the chain contains. | Fork the chain at or below the bound `(T - 1) // 3` (`medivote/chain/consensus/core.py`; `tests/unit/test_consensus_sim.py`, which also holds the tests that fork a simulated chain above the bound).  At any size: read a ballot, forge a ballot or a proof, or change a final block without leaving a second signed chain as evidence. |
| **A backup destination** (whoever stores the archives) | Delete backups.  Hide the newer ones so that an old one looks like the newest.  Answer a read-back correctly and store nothing afterwards. | Read an archive, change one, or make one a restore accepts: archives are encrypted under the backup key and signed (`medivote/backup/archive.py`; `tests/unit/test_backup_archive.py`, `tests/unit/test_backup_manager.py`).  Pass off an old chain as complete when the operator gives a minimum height (`tests/unit/test_backup_chain.py`).  Make a restore accept blocks the genesis validators did not sign (`tests/unit/test_backup_chain.py`). |
| **The node a voter's page talks to** | See the voter's network address next to the ballot.  Drop the ballot and say nothing, or say it never saw it.  Hide a state entry (absence cannot be proved), or answer from an older block.  If it also serves the page: change the page, and with it the vote (section 4.3). | Read the ranking: it is encrypted on the voter's device (`web/js/medivote/ballot.mjs`; `web/tests/ballot.test.mjs`).  Give the page a false election key or a false ring: both are accepted only with a proof under a block that a quorum of the genesis validators signed, and without both the page builds no ballot (`web/js/medivote/api.mjs`, `web/ui/session.mjs`; `web/tests/api_routes.test.mjs`, `web/tests/ui.test.mjs`, `tests/integration/test_web_against_node.py`).  The same holds for the Python client (`medivote/client/http.py`; `tests/unit/test_client_http.py`). |
| **Someone with the voter's device** | With the key file and its password, or with software running while the voter votes: see the ranking, vote in the voter's place, cast a different ballot, show a false receipt, and later find the voter's ballot by its key image. | With the key file alone, use the key without guessing the password: the file is encrypted with scrypt and AES-256-GCM (`tests/unit/test_keystore.py`, `web/tests/keyfile.test.mjs`); how long a weak password holds was not analysed.  Vote twice with the key (first row).  What a browser keeps of the page after it is closed was not analysed; the page itself writes the key to no storage (`web/js/medivote/keyfile.mjs`). |

## 3. Cryptographic assumptions

Everything in the table rests on these.  If one fails, what is built on it
fails.

* The discrete logarithm and decisional Diffie-Hellman problems are hard in
  the secp256k1 group (`medivote/crypto/group.py`).
* SHA-256 behaves like a random oracle where it makes Fiat-Shamir challenges
  (`medivote/crypto/sigma.py`), and is collision resistant everywhere else.
* AES-256-GCM, ChaCha20-Poly1305, HKDF-SHA256, scrypt, X25519 and Ed25519,
  as provided by the `cryptography` package, are secure.
* The operating system's random number generator works.  Proof nonces and
  the encryption randomness of ballots are hedged with the secret key, so a
  weak generator alone does not reveal a key
  (`tests/unit/test_protocol_ballot_hedge.py`, `tests/unit/test_elgamal_hedge.py`).
* The constructions are standard ones, assembled here by the authors of this
  code.  **No security proof for the assembled protocol has been written or
  checked**, and nobody outside the project has reviewed it.

## 4. What the system does not protect against

### 4.1 Coercion and vote selling

A voter can prove how they voted.  Handing over the secret key lets the
other person compute the key image and find the ballot.  In
`encrypted_ranking` mode the opened ranking is then public next to it.  In
`pairwise` mode a voter whose software keeps the encryption randomness can
show what each ciphertext holds.  A voter can equally hand over or sell the
key before voting.  There is no re-voting, no fake credential and no way to
deny a ballot: neither mode is receipt free.  In `encrypted_ranking` mode a
coercer can also demand an unusual order of the low-ranked candidates as a
mark and look for it among the published rankings.

### 4.2 Trustees at or above the threshold

A set of trustees that reaches the threshold holds the election key.  In
`encrypted_ranking` mode opening every ballot is what the count does; they
can also do it early.  In `pairwise` mode honest trustees open only the
totals, because the chain accepts shares for the totals only, but each
ballot's own ciphertexts are public under the same key and a colluding
threshold can open them one ballot at a time.  "Only totals are opened" is a
promise about honest trustees, not something the cryptography enforces.  The
ring limits what they learn about who cast a ballot; a voter in a small ring,
or in a ring whose members all vote alike, has little left.

### 4.3 The voter's device and the page

The device sees the secret key and the ranking.  Software on it, or whoever
can change the page it loads, can vote differently from what the voter
chose, copy the key, or leak the vote.  Nothing in the protocol detects
that: there is no "cast or challenge" step.

### 4.4 Timing and memory

**The curve arithmetic is not constant time**, in Python
(`medivote/crypto/group.py`) or in JavaScript (`web/js/medivote/group.mjs`).
Running time depends on secret numbers, and whoever can measure it closely
where a long-term secret is used may learn that secret.  Neither language
can wipe secrets from memory.  Nobody has measured what leaks.

### 4.5 Who talks to whom

Nothing hides network metadata.  Whoever sees a ballot arrive sees an
address and a time next to a key image, whatever the ring size.  No
anonymous transport is built.

### 4.6 The roll

The system proves that a ballot came from a key on the roll.  It does not
prove that the roll is right.  That each key belongs to one eligible person
is a process outside the software; the roll is public so that it can be
audited.

### 4.7 Quantum computers

secp256k1 and Ed25519 fall to a large quantum computer.  Anyone who keeps a
copy of the chain could then decrypt every ballot and link it to its voter.
Do not use this where a vote must stay secret for decades.

### 4.8 Other things

Look-alike candidate names in different scripts count as distinct
(`medivote/protocol/election.py`, "Known limits").  Accessibility, usability
and everything a real election needs by law are not addressed.

## 5. Known weaknesses, in one list

1. No outside audit and no security proof of the assembled protocol.
2. Neither ballot mode is receipt free (4.1).
3. A threshold of trustees reads every ballot in both modes (4.2); the
   threshold may be set as low as 1.
4. The registrar decides the roll (4.6).
5. One trustee can make an election fail; the key ceremony does not recover
   from a complaint or a silent trustee.
6. A voter is anonymous among the members of one ring, which can be as few
   as two.
7. The arithmetic is not constant time in either language (4.4).
8. The HTTP interface has no TLS, no sign-in and no limit per client, and
   nodes do not discover each other (`medivote/node/rpc.py`,
   `medivote/node/p2p.py`).
9. A node can hide a state entry from a client, or answer from an older
   block (`medivote/client/http.py`).
10. Transactions carry the chain id and not the genesis hash, so a
    transaction made for one chain is also valid on another chain with the
    same id where its signer has the same role (`medivote/chain/tx.py`).
    Chain ids must be unique.
11. Roles are not forced to use separate keys.
12. A restore checks blocks and signatures against the genesis file; the
    other files of a node come back exactly as the archive holds them
    ([`OPERATIONS.md`](OPERATIONS.md)).
13. Consensus has run in a simulator and between nodes on one machine, never
    over a real network.
