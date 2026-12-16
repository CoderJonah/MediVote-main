# MediVote 2 threat model

This document says what MediVote 2 protects, against whom, and what it does
not protect.  It was written by reading and running the code in this tree.
Every claim about a security property names the module that provides it,
and where a test or a check backs it, says which.  Everything else is
written as a limit: "not built", "not checked", "assumed".

Words used with a fixed meaning:

* **built**: the code is in this tree and has tests.
* **library only**: the functions exist and are tested, but nothing on the
  chain calls them.  The property holds for a caller that uses them as
  their documentation demands.  No such caller exists in this tree.
* **not built**: not in this tree.  Do not rely on it.
* **assumed**: taken on trust, from the cryptographic assumptions in
  section 4 or from people behaving as described.

## 0. Read this first

**There is no end-to-end voting system in this tree.**  The chain core runs
blocks and consensus, and the election protocol exists as a library, but no
code registers election transactions with the chain
(`medivote/chain/app.py` has `register`; nothing in `medivote/` calls it).
There is no networked node, no command line, no auditor and no voting page.
Those parts are being built separately and are not covered here.

So most properties below are **library only**.  Each one lists the checks
that the missing chain code will have to make.  Until that code exists and
has been reviewed, nobody can check an election end to end.

**The system has had no outside security audit.  It must not be used for a
real election.**  The tests show that the code does what its authors meant.
They do not show that what the authors meant is secure.

## 1. Assets

| Asset | Why it matters |
|---|---|
| The link between a voter and a ballot | Anonymity.  Once lost it cannot be restored: the chain is meant to be public and permanent. |
| The content of a ballot before the tally | Early results change how people vote. |
| The content of a single ballot in `pairwise` mode, for ever | That mode is meant to open only totals. |
| The voter roll | Decides who may vote, and how large each anonymity set is. |
| The set of accepted ballots | One per eligible voter, none altered, none dropped. |
| The result | Must follow from the accepted ballots and the published rule. |
| Voter secret keys | Whoever holds one can vote for that voter and can find that voter's ballot. |
| Trustee key shares and transport keys | A threshold of shares decrypts every ballot. |
| Validator, administrator and registrar signing keys | They authorise blocks, elections and the roll. |
| The backup key and the backup signing key | Together they read backups and make backups that a restore will accept. |
| The chain data | The public record.  It must stay available and unchanged. |

## 2. The parties

| Party | Holds | Role |
|---|---|---|
| **Voter** | One secp256k1 key pair (`medivote/protocol/voter.py`) | Registers the public key, casts one ballot. |
| **Registrar** | An Ed25519 key named in the election definition | Decides which public keys go on the roll. |
| **Trustees** (`n` of them, threshold `t`, at most 32) | An Ed25519 signing key, a secp256k1 transport key, and after the key ceremony a share of the election key | Create the election key together, decrypt together. |
| **Validators** (at most 200) | An Ed25519 key and a voting power, listed in the genesis document | Order transactions and sign blocks. |
| **Administrators** (1 to 16) | An Ed25519 key listed in the genesis document | Create elections.  The transaction for that is not built. |
| **Node operators** | The machine a node runs on, and whatever keys are on it | Run a validator or a node that only follows the chain.  The networked node is not built. |
| **Backup holders** | Three kinds: whoever controls a backup destination (encrypted archives); the custodians (a share of the backup key each); the backup operator (the backup signing key) | Keep the chain data recoverable. |
| **Observers** | The genesis document and a copy of the chain | Read everything public and re-check it. |

Attackers that are not parties: someone on the network between the parties;
someone with power over a voter (a coercer or a vote buyer); software on the
voter's own device.

The code does not force the roles to use different keys.
`medivote/protocol/election.py` says so in its known limits: nothing stops
the registrar's key from also being a trustee's signing key.  Keeping the
roles apart is a rule for the people who set up an election.

## 3. What each party can and cannot do

`T` is the total voting power of the validators.  A block is final with
signatures from power `Q = 2T // 3 + 1` or more
(`medivote/chain/validators.py`, `quorum_power`).  `n` is the number of
trustees and `t` their threshold.

Statements marked *(follows)* are consequences of rules in the named module.
No test attacks the system that way, because the system is not assembled.

### 3.1 Voters

| | |
|---|---|
| Alone, can | Cast one ballot that verifies.  In `encrypted_ranking` mode, seal something that is not a ranking: the ballot verifies, and counts as spoiled when opened (`ballot.open_ranked_ballot` returns `None`).  Prove to anyone how they voted (section 7.1). |
| Alone, cannot | Cast a second ballot that goes unnoticed: both carry the same key image (`medivote/crypto/ring.py`; the caller must keep the set of images, **library only**).  Copy another voter's ballot: the box and every proof are bound to the casting ballot's key image (checked: a copied box under another signature fails `verify_ranked_ballot`).  In `pairwise` mode, cast a ballot that is not one complete ranking (`medivote/protocol/pairwise.py`, "Why a ballot cannot lie"). |
| Together | All the other members of a ring, by revealing their own ballots, identify the remaining member's ballot.  A ring of `m` members protects against at most `m - 2` of them colluding. |
| With two keys on the roll | Vote twice.  This includes related keys: with `P` and `-P` both registered, the holder of `x` signs as `x` and as `N - x` with two different key images.  `roll.assign_rings` refuses equal keys only (checked: a roll with `P` and `-P` is accepted and both proofs of possession verify). |

### 3.2 Registrar

| | |
|---|---|
| Alone, can | Put keys on the roll for people who are not eligible, or for nobody, in any number, and vote with them.  Leave an eligible person's key off the roll.  Influence who shares a ring with whom (section 5.4).  Register several keys for one person. |
| Alone, cannot | Read a ballot.  Cast a ballot for a key whose secret it does not hold.  Tell which ring member cast a ballot, unless it controls the other members. |
| With a threshold of trustees | Fill a target voter's ring with its own keys, then read the ballots of that ring: the one ballot that is not the registrar's is the target's, and the trustees can decrypt it *(follows)*. |
| Detectable? | The roll is public, so the number of keys can be compared with the number of eligible people.  A key does not say whose it is.  Nothing in the software checks eligibility. |

### 3.3 Trustees

| How many | Can | Cannot |
|---|---|---|
| One | Stop the key ceremony, by staying silent or by a complaint (`medivote/protocol/dkg.py`, "No robustness").  Bias the election key if it publishes its commitment last (same module, "Known limits"); this does not help it decrypt. | Publish a wrong decryption that verifies: every batch carries a proof against the trustee's verification key (`medivote/protocol/decryption.py`, `verify_batch`). |
| Fewer than `t` | Nothing more than one.  Their shares are **assumed** to reveal nothing about the election key (Shamir sharing with Feldman commitments, `medivote/crypto/threshold.py`). | Decrypt anything. |
| `t` or more | Decrypt **every individual ballot, in both ballot modes**, at any time, including before the election closes, and off the chain where nobody sees it (section 6).  Learn partial results early. | Tell which ring member cast a ballot.  Forge or change a ballot. |
| More than `n - t` missing or refusing | Nothing is ever decrypted.  Shares cannot be re-issued. | |
| Whoever holds a trustee's transport secret | Read every share dealt to that trustee in the ceremony. | |

### 3.4 Validators

| Voting power acting together | Can | Cannot |
|---|---|---|
| Any single proposer | Leave any transaction out of its own block. | Finalise a block alone, unless it holds `Q`. |
| `T - 2T // 3` or more (one third or more) | Halt the chain by not signing: the rest cannot reach `Q`.  Keep a chosen transaction out for as long as they act together, by not signing blocks that contain it *(follows)*. | |
| More than `(T - 1) // 3`, signing conflicting messages | Possibly finalise two different blocks at one height (a fork), given control over which validators see which messages.  `(T - 1) // 3` is the bound the consensus core is built for (`max_faulty_power`).  In `tests/unit/test_consensus_sim.py`, `test_weighted_validators_tolerate_faulty_power_up_to_the_bound` holds at the bound, and `test_one_heavy_byzantine_validator_above_the_bound_can_fork` and `test_more_than_f_byzantine_validators_can_break_agreement` fork the simulated chain above it.  Two conflicting signatures are proof against the signer (`medivote/chain/consensus/evidence.py`); nothing is done with that proof automatically. | |
| `Q` or more | Finalise any block that passes the block checks, and so decide which transactions the chain ever contains *(follows)*. | Read a ballot.  Forge a ballot or a trustee's proof.  Change a final block without producing a second, conflicting signed chain. |
| With a threshold of trustees | Read ballots as they arrive and keep out those they dislike *(follows)*. | |

The consensus core has been tested in a deterministic simulator in one
process, with crashes, partitions and scripted Byzantine validators
(`medivote/chain/consensus/sim.py`).  **It has not run over a real
network**: there is no network code in this tree.

### 3.5 Administrators

An administrator's key is in the genesis document.  The design lets an
administrator create elections, which includes choosing the candidates, the
rule, the registrar, the trustees and the threshold.  A dishonest
administrator can therefore define an election with a registrar and
trustees of its own choosing.  The transaction is not built, so nothing
here is enforced or tested.  The definition is public and is hashed into
the election id, so a definition cannot be changed after the fact
(`medivote/protocol/election.py`).

### 3.6 Node operators

The networked node is not built, so this is about what the design implies.

| | |
|---|---|
| Operator of a validator's machine | Holds that validator's key file.  With its password, signs as that validator.  Counts toward the thresholds in 3.4. |
| Operator of any node a voter submits to | Sees the voter's network address and the ballot together (section 7.5).  Can refuse to pass a transaction on. |
| Cannot | Change a final block, read a ballot, or forge one. |
| By mistake | Start a restored validator with a stale sign guard and make it sign twice (`docs/OPERATIONS.md`, section 5). |

### 3.7 Backup holders

All **built**, in `medivote/backup/`.  The limits are from the notes in
`backup/manager.py` and `backup/archive.py`.

| Who | Can | Cannot |
|---|---|---|
| Whoever controls a backup destination | Delete backups.  Hide the newer ones so that an old one looks like the newest.  Answer a read-back correctly while storing nothing. | Read an archive (AES-256-GCM under the backup key).  Change one, or make one that a restore accepts (it needs the backup key and a trusted Ed25519 signature). |
| Fewer custodians than the split threshold | Nothing.  Their shares are **assumed** to reveal nothing (Shamir sharing over GF(256), `backup/secretshare.py`). | Rebuild the backup key. |
| The split threshold of custodians, or more | Rebuild the backup key and read every backup they can get.  A backup holds chain data, which is public anyway, the node's other files, and encrypted key files, which stay protected by their own passwords. | Make a backup that a restore accepts, without the signing key. |
| Whoever holds both the backup key and the signing key | Make an archive that a restore accepts.  The block store inside it is still re-verified against the genesis document (`backup.chain.restore_node`); **the other files are restored exactly as the archive holds them, with no check of what they contain**. | Make a restore accept a chain that the genesis validators did not sign. |

### 3.8 Observers

An observer can read everything on the chain: the roll, every ballot's ring
and key image, every proof, and after the tally whatever was decrypted.  An
observer can re-run every check function (section 5.6).  An observer cannot
change the record.  An observer who also watches the network can try to
link addresses to ballots (section 7.5).  An observer who keeps a copy can
attack it later with better computers (section 7.7).

## 4. Cryptographic assumptions

Everything rests on these.  If one fails, the properties built on it fail.

* The discrete logarithm and decisional Diffie-Hellman problems are hard in
  the secp256k1 group (`medivote/crypto/group.py`).
* SHA-256 behaves like a random oracle where it makes Fiat-Shamir challenges
  (`medivote/crypto/sigma.py`), and is collision resistant everywhere else.
* AES-256-GCM, HKDF-SHA256, scrypt and Ed25519, as provided by the
  `cryptography` package (OpenSSL), are secure.
* The operating system's random number generator works.  Proof nonces are
  hedged (`sigma.derive_nonce`): the secret and the statement are hashed in
  with the random bytes.  Sealing a ballot still needs a working generator
  (`medivote/crypto/kem.py`).
* The constructions are standard ones, assembled here by the authors of this
  code.  **No security proof for the assembled protocol has been written or
  checked**, and nobody outside the project has reviewed it.

## 5. Properties

For each property: what provides it, who must be honest, what breaks when
they are not, and the limit.

### 5.1 Eligibility: only a key on the roll can cast a ballot

* **Provided by.**  `medivote/crypto/ring.py`: a linkable ring signature
  verifies only if the signer knows the secret key of one ring member.
  `medivote/protocol/roll.py`: each roll entry carries a Schnorr proof of
  possession bound to the election id.  `verify_ranked_ballot` and
  `verify_pairwise_ballot` check the signature against the ring they are
  given.  **Library only.**
* **The chain must** (not built): check every proof of possession before the
  roll is sealed; compute the rings itself with `roll.assign_rings`; look the
  ring up by `ballot.ring_index` and never take a ring from a ballot.
* **Who must be honest.**  The registrar.  The code proves that a key holder
  signed.  It cannot know whether that key belongs to an eligible person.
* **What breaks.**  See 3.2.
* **Limit.**  Whoever holds a voter's secret key can vote in that voter's
  place.

### 5.2 One vote per voter

* **Provided by.**  `medivote/crypto/ring.py`: the key image `I = x * H` is
  the same every time the same key signs under the same link tag.  The ballot
  modules use the election id as the link tag.  **Library only.**
* **The chain must** (not built): keep the set of key images accepted for
  each election and refuse a ballot whose image is already in it.  The ballot
  verifiers do not do this (checked: a second ballot from the same key
  verifies, with the same image).  The set must be keyed on the 33-byte
  image, never on a transaction hash: a voter can sign the same ballot again
  and get a new hash with the same image.
* **Who must be honest.**  The registrar: one key means one vote, not one
  person.
* **What breaks.**  A person with two keys on the roll votes twice, related
  keys included (3.1).  `ring.py` describes the `P` and `-P` case and says
  the roll could refuse a key whose x coordinate is already present.
  `roll.py` does not do that.
* **Limit.**  A voter cannot replace a ballot.  There is no re-voting.

### 5.3 Ballot secrecy: nobody reads a ballot before the tally

* **Provided by.**
  * `encrypted_ranking` mode: the ranking is sealed with
    `medivote/crypto/kem.py` (hashed ElGamal, HKDF-SHA256, AES-256-GCM) to
    the election key.  Every ballot of an election has the same ciphertext
    length (`ballot.ballot_ciphertext_bytes`).
  * `pairwise` mode: each preference bit is encrypted with exponential
    ElGamal (`medivote/crypto/elgamal.py`).  The proofs
    (`medivote/crypto/bitproof.py`) are meant to show that the bits are
    valid without opening them.
  * The election key exists only as shares
    (`medivote/crypto/threshold.py`, `medivote/protocol/dkg.py`).
  * **Library only.**
* **Who must be honest.**  Enough trustees that fewer than the threshold
  collude.  The voter's device.
* **What breaks.**  A threshold of colluding trustees can decrypt any ballot
  at any time.  See section 6.
* **Limits.**
  * In `encrypted_ranking` mode every ranking becomes public at the tally.
    That is the design: what stays protected is who cast it (5.4).
  * The key ceremony has no commit-then-reveal round, so the last dealer can
    bias the election key (3.3).
  * Nothing in the code ties decryption to the closing time.
    `decryption.make_batch` multiplies whatever it is handed.  The rule
    "only after the election has closed, and only accepted ballots" is the
    caller's, and the caller is not built.

### 5.4 Anonymity within a ring

* **Provided by.**  `medivote/crypto/ring.py`.  A ballot carries no voter
  identity.  The ring signature shows that one member of the ring signed.
  That it does not show which member is **assumed**: it rests on the
  decisional Diffie-Hellman assumption and on the construction (LSAG) being
  implemented correctly.  It does not depend on the trustees or the
  validators.  **Library only.**
* **The anonymity set is the ring, not the whole roll.**  The sealed roll is
  cut into rings (`roll.assign_rings`).  A ballot names its ring in the
  clear.  A voter hides among the members of that one ring and nobody else.
  * The election definition sets `ring_size` between 2 and 256.
  * With a roll of at least `ring_size` keys, every ring has between
    `max(2, ceil(ring_size / 2))` and `ring_size + max(2, ceil(ring_size / 2)) - 1`
    members.  For `ring_size` 256 that is 128 to 383 (`roll.min_ring_members`,
    `roll.max_ring_members`).
  * A smaller roll is one ring of all its keys.  The smallest roll is two
    keys, and a ring of two hides a voter among two people.
  * The real set is smaller than the ring by every member who is controlled
    by the attacker, who reveals their vote, or who does not vote at all and
    is known not to have voted.
* **Known weakness: the ring assignment can be influenced.**  The rings are
  computed from the election id and the whole roll.  Adding or changing one
  key regroups everyone (checked: with ten fixed keys and one varying key,
  eight different last keys gave eight different groupings of the ten).  So:
  * **whoever registers the last key** before the roll is sealed can try
    many keys of their own and register the one whose grouping they prefer;
  * **the registrar** can do the same by choosing which keys to admit, and
    can add keys it controls.

  Neither can place one voter exactly.  Each can pick among many groupings,
  which with small rings or many controlled keys may be enough to put a
  target voter in a ring that is mostly theirs.  **A fix is planned and is
  not in the code**: derive the grouping from a seed that is fixed only
  after the roll is sealed.  The notes in `roll.py` describe this weakness
  more mildly than the code behaves (`docs/PROTOCOL.md`, section 20,
  item 9).
* **Who must be honest.**  Enough of the other members of the voter's ring.
  The registrar.  The voter's device.
* **What else breaks it.**
  * The key image is a fixed function of the secret key and the election id.
    **Whoever obtains a voter's secret key later, at any time, can recompute
    the image and pick out that voter's ballot** (`ring.py`, "Limits").  In
    `encrypted_ranking` mode the content of that ballot is public by then.
  * If every member of a ring ranks the candidates the same way, the ring's
    ballots reveal how each member voted.  No cryptography can hide that.
  * Network metadata (section 7.5).

### 5.5 Integrity of the count

* **Provided by.**
  * Ballots cannot be altered: the ring signature signs a hash of the whole
    ballot (`medivote/protocol/ballot.py`, `pairwise.py`).
  * Ballots cannot be copied (3.1).
  * In `pairwise` mode a ballot that verifies is meant to encode exactly one
    complete strict ranking (`pairwise.py`, "Why a ballot cannot lie").
    This rests on the soundness of the set-membership proofs, which is
    **assumed**, not proved here.
  * Trustees cannot lie about a decryption without a false proof (3.3).
  * The counting rules are pure functions of the ballots, the rule and the
    tie-break seed, in integers only (`medivote/tally/`).
  * A block is final only with signatures from power `Q`
    (`medivote/chain/commit.py`, `block.py`).
  * **Library only** for everything about elections.  The chain core is
    built.
* **Who must be honest.**  For "the result follows from the ballots on the
  chain": nobody, given section 4 and a correct checker, which is not
  built.  For "every valid ballot that was sent is on the chain": the
  validators (3.4).
* **What breaks.**
  * Validators above the fault bound (3.4).
  * The winner of an exact tie is decided by the tie-break seed.  **No source
    for the seed is implemented.**  Whoever supplies the seed chooses the
    winner of every exact tie (`docs/TALLY_RULES.md`, section 6).
* **Limits.**
  * `decryption.combine` verifies nothing.  A caller that combines points it
    has not checked with `verify_batch`, or uses the wrong threshold, gets a
    wrong point and no error (checked: a lower threshold returns an
    unrelated point).  In `encrypted_ranking` mode a wrong point makes a
    ballot look spoiled.
  * Nothing outside `medivote/tally/` calls `tally()`.

### 5.6 Universal verifiability

* **Provided by.**  Check functions that take public data and return true or
  false: `verify_ranked_ballot`, `verify_pairwise_ballot`,
  `roll.verify_possession`, `dkg.verify_commitment_msg`,
  `dkg.verify_shares_msg`, `dkg.judge_complaint`,
  `decryption.verify_batch`, `commit.verify_commit`, `block.check_block`.
  The block store re-checks every block and commit when opened with
  `verify="full"` (`medivote/chain/store.py`).
* **What is missing.**  A program that does all of it for an election.  It
  is **not built**.  Until it exists, "anyone can verify" means "anyone who
  writes a verifier against the library".
* **Who must be honest.**  Nobody, for the checks themselves.  The checker
  must start from a genesis document it trusts.
* **Limits.**
  * A voter can find their own ballot by recomputing their key image
    (`VoterKey.key_image`).  That shows the ballot was recorded.
  * Nothing lets a voter check that their device encrypted the ranking they
    chose (section 7.2).
  * Soundness of every proof is computational and **assumed** (section 4).

### 5.7 Availability

* **Provided by.**  `medivote/chain/consensus/core.py`, a Tendermint-style
  algorithm, tested in a simulator only (3.4).
* **Who must be honest.**  Validators holding power `Q` must be online and
  follow the protocol.
* **What breaks.**
  * Validators holding a third or more of the power halt the chain (3.4).
  * Proposers rotate round robin regardless of voting power
    (`validators.py`).  With unequal powers, low-power validators propose
    more than their share.
  * One trustee stops the key ceremony (3.3).  A new election, with a new
    id, is needed.
  * More than `n - t` trustees missing stops the tally for good (3.3).
  * A validator restarted with only its sign guard may refuse the value it
    was locked on.  If validators with more than the fault bound do that at
    the same height, the height can stall for ever.  The write-ahead log
    (`consensus/wal.py`) is there to remove this, but
    `medivote/chain/driver.py` does not use it.  A one-validator chain can
    stall for good this way; one test is an expected failure that records
    it (`tests/unit/test_chain_driver.py`,
    `test_a_lone_validator_recovers_after_dying_between_its_precommit_and_the_store`).
* **Limit.**  Denial of service is out of scope (section 7.3).

### 5.8 Recoverability

* **Provided by.**  `medivote/backup/`.  **Built.**  A run of the whole
  path for this document (two destinations, a restore with `min_height`, a
  full check of the restored store) behaved as the module notes say;
  `docs/OPERATIONS.md` has the steps.
* **Who must be honest.**  See 3.7.
* **What breaks.**
  * Storage can withhold the newer backups.  `restore_node(min_height=...)`
    refuses a chain that ends too early, if the operator knows the height
    the chain had reached (checked: a minimum one above the backup's height
    is refused).
  * A restored validator does not know what it signed after the backup was
    taken.  Starting it with its key can make it sign twice
    (`docs/OPERATIONS.md`, section 5).
* **Limits.**
  * A restore re-checks blocks, commits and signatures.  **It does not
    re-execute transactions, so it does not check `state_root`.**
  * Trustee key shares are not on the chain and not in a node backup unless
    the trustee put its key files there.  A trustee who loses its share and
    its exported session has lost it.
  * A voter who loses their key file, or its password, cannot vote.
    Nothing can recover a voter key.
  * The detection of raw private keys in a data directory is a set of rules
    of thumb (`backup/chain.py`, "Private keys") and can miss one.
  * The backup tools are a library.  There is no command to run them.

## 6. What trustees at or above the threshold can do

This has its own section because it limits both ballot modes.

A set of trustees that reaches the threshold holds the election key.  They
can:

* **In `encrypted_ranking` mode: decrypt every individual ranked ballot.**
  This is what the tally does.  Colluding trustees can also do it early,
  before the election closes, and off the chain where nobody sees it.
* **In `pairwise` mode: decrypt every individual ballot too.**  Honest
  trustees only ever multiply the summed ciphertexts, so only totals are
  opened.  But each ballot's own ciphertexts are public, under the same
  key.  A colluding quorum can decrypt each of them and read each voter's
  complete ranking (checked for one ballot with two of three trustees'
  shares).  "Only totals are decrypted" is a promise about honest trustees.
  The cryptography does not enforce it.
* Learn partial results at any time.

They cannot, even together, tell which member of a ring cast a ballot, or
forge or change a ballot.

So a colluding quorum learns *what* each ballot says, and the ring limits
what they learn about *who* said it.  A voter in a small ring, or in a ring
that votes alike, or in a ring the registrar has filled (3.2), has little
left.

Choose the trustees so that a threshold of them colluding is not plausible.
Choose the threshold with 5.7 in mind: a high threshold protects secrecy
and makes it easier to block the tally.

## 7. Out of scope

MediVote 2 does not try to protect against these.  They are not bugs, and
the system gives no defence against them.

### 7.1 Coercion and vote selling

A voter can prove how they voted.  Handing over the secret key lets the
other person compute the key image and find the ballot.  In
`encrypted_ranking` mode the opened ranking is then public.  In `pairwise`
mode the voter can also reveal the encryption randomness.  A voter can
equally hand over or sell their key before voting, and the holder votes in
their place.  There is no re-voting, no fake credential and no way to deny
a ballot.  The system is not receipt-free.

In `encrypted_ranking` mode all rankings are published.  With many
candidates, a coercer can demand an unusual order of the low-ranked
candidates as a mark and then look for it.

### 7.2 A compromised voter device

The device sees the secret key and the ranking.  A compromised device can
vote differently from what the voter chose, steal the key, or leak the vote.
Nothing in the protocol detects that.  There is no ballot audit ("cast or
challenge") step.  When a voting page exists, the same will hold for
whoever serves it: whoever can change the page can change the vote.

### 7.3 Denial of service

Validators with a third or more of the voting power can stop the chain.  A
proposer can omit transactions.  One trustee can stop a key ceremony.  The
design accepts this: the chain is permissioned and these are known parties.
Flooding by outsiders is also out of scope.  The code bounds the sizes of
transactions, blocks and decoded messages; it has no rate limiting.

### 7.4 Side channels in the arithmetic

**The curve arithmetic is not constant time**, in Python
(`medivote/crypto/group.py`) or in JavaScript
(`web/js/medivote/group.mjs`, which uses `BigInt`).  Both files say so.
Running time depends on secret scalars.  A process that signs or decrypts
with a long-term secret where an attacker can measure time precisely may
leak that secret.  The small discrete logarithm search (`crypto/dlog.py`)
is not constant time either.  Neither Python nor JavaScript can wipe
secrets from memory.  No measurement of what actually leaks has been made.

### 7.5 Traffic analysis

Nothing hides network metadata.  Whoever sees a ballot arrive (the node it
is sent to, or anyone watching the network) sees a network address and a
time next to a key image.  That can link a person to a ballot whatever the
ring size.  No anonymous transport is built or planned in this tree.
Voters who need this protection have to supply it themselves.

### 7.6 A registrar who registers fake voters

The system proves that a ballot came from a key on the roll.  It does not
prove that the roll is right.  Checking that each key belongs to one
eligible person, that each eligible person got a key, and that no key is a
duplicate under another name is a process outside the software.  The roll
is public so that it can be audited.

### 7.7 Long-term secrecy against quantum computers

secp256k1 and Ed25519 fall to a large quantum computer.  Anyone who keeps a
copy of the chain can then decrypt every ballot, recover every voter's
secret key from the roll, recompute the key images and link every ballot to
its voter.  Do not use this system where a vote must stay secret for
decades.

### 7.8 Other things not addressed

* Proof that an election definition is the one the organisers intended.
  Candidate names are compared as exact strings.  Look-alike names in
  different scripts count as distinct (`election.py`, "Known limits").
* Accessibility, usability, and everything a real election needs by law.

## 8. Known weaknesses, in one list

Collected from the sections above so that a reviewer can find them.

1. No outside audit, and no security proof of the assembled protocol
   (sections 0 and 4).
2. No election logic on the chain, no node, no checker program (section 0).
   Every check that needs state (used key images, the right ring, the
   closing time) is left to code that is not built.
3. The ring assignment can be influenced by the last registrant and by the
   registrar; the fix is not in the code (5.4).
4. A roll accepts related keys such as `P` and `-P` (3.1).
5. A colluding threshold of trustees can read individual ballots in both
   modes, at any time (section 6).
6. No source for the tie-break seed (5.5).
7. No robustness in the key ceremony, and the last dealer can bias the key
   (3.3).
8. The driver does not use the consensus write-ahead log; a one-validator
   chain can stall for good (5.7).
9. Consensus has run only in a simulator (3.4).
10. A restore does not re-execute transactions, and does not check what
    the files outside the block store contain (3.7, 5.8).
11. Arithmetic is not constant time in either language (7.4).
12. Roles are not forced to use separate keys (section 2).
13. Rings can be as small as two members (5.4).
14. `decryption.combine` trusts its caller completely (5.5).
