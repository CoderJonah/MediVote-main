# MediVote 2 threat model

This document says what MediVote 2 protects, against whom, and what it does
not protect.  It was written by reading the code in this tree.  Every claim
names the module that provides it and the limit of that module.

Words used with a fixed meaning:

* **built**: the code is in this tree and has tests.
* **library only**: the functions exist and are tested, but nothing on the
  chain calls them yet.  The property holds for a caller that uses them as
  their documentation demands.  No such caller exists in this tree.
* **planned**: not in this tree.  Do not rely on it.

## 0. Read this first

**There is no end-to-end voting system in this tree.**  The chain core runs
blocks and consensus, and the election protocol exists as a library, but no
code registers election transactions with the chain
(`medivote/chain/app.py` has `register`; nothing in `medivote/` calls it).
There is no networked node, no command line, no verifier program and no web
page.

So most properties below are **library only**.  Each one lists the checks
that the missing chain code will have to make.  Until that code exists and
has been reviewed, nobody can check an election end to end.

The system has had no independent audit.  It must not be used for a binding
election.

## 1. Assets

| Asset | Why it matters |
|---|---|
| The link between a voter and a ballot | Anonymity.  Once lost it cannot be restored: the chain is public and permanent. |
| The content of a ballot before the tally | Early results change how people vote. |
| The content of a single ballot, in `pairwise` mode, for ever | That mode promises that only totals are opened. |
| The voter roll | Decides who may vote, and how large each anonymity set is. |
| The set of accepted ballots | One per eligible voter, none altered, none dropped. |
| The result | Must follow from the accepted ballots and the published rule. |
| Voter secret keys | Whoever holds one can vote for that voter and can find that voter's ballot. |
| Trustee key shares and transport keys | A threshold of shares decrypts every ballot. |
| Validator, administrator and registrar signing keys | They authorise blocks, elections and the roll. |
| The backup key and the backup signing key | The first reads every backup.  The second makes backups that a restore will accept. |
| The chain data | The public record.  It must stay available and unchanged. |

## 2. Actors

| Actor | Holds | Assumed able to |
|---|---|---|
| **Voter** | One secp256k1 key pair (`medivote/protocol/voter.py`) | Cast one ballot.  May try to vote twice, to copy another ballot, or to spoil the count. |
| **Registrar** | An Ed25519 key named in the election definition | Decide which public keys go on the roll.  May add keys for people who are not eligible, or several keys for one person. |
| **Trustees** | An Ed25519 signing key, a secp256k1 transport key, and after the ceremony a share of the election key | Decrypt together.  Some may collude, cheat in the ceremony, publish wrong decryption shares, or stay silent. |
| **Validators** | An Ed25519 key listed in the genesis document | Order transactions and sign blocks.  Some may censor, equivocate, or stop. |
| **Administrator** | An Ed25519 key listed in the genesis document | Create elections (planned).  May define a bad election. |
| **Network attacker** | Nothing | Read, delay, drop, reorder and inject messages between everyone. |
| **Coercer** | Power over a voter | Demand proof of how the voter voted, or the voter's key. |
| **The voter's own device** | The voter's secret key and the ranking in the clear | Do anything with both. |
| **Anyone** | The genesis document and a copy of the chain | Re-check every signature and proof. |

The code does not force the roles to use different keys.
`medivote/protocol/election.py` says so in its known limits: nothing stops
the registrar's key from also being a trustee's signing key.  Separation of
duties is a rule for the people who set up an election, not something the
code enforces.

## 3. Cryptographic assumptions

Everything below rests on these.  If one fails, the properties built on it
fail.

* The discrete logarithm and decisional Diffie-Hellman problems are hard in
  the secp256k1 group (`medivote/crypto/group.py`).
* SHA-256 behaves like a random oracle where it makes Fiat-Shamir challenges
  (`medivote/crypto/sigma.py`), and is collision resistant everywhere else.
* AES-256-GCM, HKDF-SHA256, scrypt and Ed25519, as provided by the
  `cryptography` package (OpenSSL), are secure.
* The operating system's random number generator works.  Proof nonces are
  hedged (`sigma.derive_nonce`), so a generator that repeats does not leak a
  key through a proof.  A generator whose output the attacker knows is not
  survivable when sealing a ballot (`medivote/crypto/kem.py`, "What the
  caller must provide").

## 4. Properties

For each property: what provides it, who must be honest, what breaks when
they are not, and the limit.

### 4.1 Eligibility: only a key on the roll can cast a ballot

* **Provided by.**  `medivote/crypto/ring.py`: a linkable ring signature
  verifies only if the signer knows the secret key of one ring member.
  `medivote/protocol/roll.py`: each roll entry carries a Schnorr proof of
  possession bound to the election id.  `verify_ranked_ballot` and
  `verify_pairwise_ballot` check the signature against the ring they are
  given.  **Library only.**
* **The chain must** (planned): check every proof of possession before the
  roll is sealed; compute the rings itself with `roll.assign_rings`; look the
  ring up by `ballot.ring_index` and never take a ring from a ballot.
* **Who must be honest.**  The registrar.  The code proves that a key holder
  signed.  It cannot know whether that key belongs to an eligible person.
* **What breaks.**  A dishonest registrar adds keys for people who are not
  eligible, or for nobody.  Those keys cast ballots that verify.  The roll is
  public, so the number of keys can be audited, but a key does not say whose
  it is.
* **Limit.**  Whoever holds a voter's secret key can vote in that voter's
  place.

### 4.2 One vote per voter

* **Provided by.**  `medivote/crypto/ring.py`: the key image `I = x * H` is
  the same every time the same key signs under the same link tag.  The ballot
  modules use the election id as the link tag.  **Library only.**
* **The chain must** (planned): keep the set of key images accepted for each
  election and refuse a ballot whose image is already in it.  It must key
  that set on the 33-byte image, never on a transaction hash: a voter can
  re-sign the same ballot and get a new hash with the same image.
* **Who must be honest.**  The registrar: one key means one vote, not one
  person.
* **What breaks.**  A person with two keys on the roll votes twice.  Related
  keys count as two keys.  With `P` and `-P` both on the roll, the holder of
  `x` signs once as `x` and once as `N - x`, with two different key images,
  and both ballots are accepted.  `ring.py` describes this and says the roll
  could refuse a key whose x coordinate is already present.
  **`roll.assign_rings` does not do that**: it refuses equal keys only.  We
  checked: a roll holding `P` and `-P` is accepted, and both proofs of
  possession verify.  Only the registrar's process stops it today.
* **Limit.**  A voter cannot replace a ballot.  The first accepted ballot is
  final.

### 4.3 Ballot secrecy: nobody reads a ballot before the tally

* **Provided by.**
  * `encrypted_ranking` mode: the ranking is sealed with
    `medivote/crypto/kem.py` (hashed ElGamal, HKDF-SHA256, AES-256-GCM) to
    the election key.  Every ballot of an election has the same ciphertext
    length.
  * `pairwise` mode: each preference bit is encrypted with exponential
    ElGamal (`medivote/crypto/elgamal.py`).  The proofs
    (`medivote/crypto/bitproof.py`) show that the bits are valid without
    opening them.
  * The election key exists only as shares
    (`medivote/crypto/threshold.py`, `medivote/protocol/dkg.py`).  Fewer
    trustees than the threshold learn nothing about it.
  * **Library only.**
* **Who must be honest.**  Enough trustees that fewer than the threshold
  collude.  The voter's device.
* **What breaks.**  A threshold of colluding trustees can decrypt any ballot
  at any time, including before the election closes.  See section 5.
* **Limits.**
  * In `encrypted_ranking` mode every ranking becomes public at the tally.
    That is the design: what stays protected is who cast it (4.4).
  * The key ceremony has no commit-then-reveal round.  A trustee who
    publishes its commitment late can bias the election key (try many
    polynomials and keep one).  This does not help it decrypt
    (`medivote/protocol/dkg.py`, "Known limits").
  * The ceremony's secrecy for an honest trustee's share rests on the sealed
    boxes to that trustee's transport key.  Whoever holds a trustee's
    transport secret can read every share dealt to that trustee.
  * Nothing in the code ties decryption to the closing time.
    `decryption.make_batch` multiplies whatever it is handed.  The rule
    "only after the election has closed, and only accepted ballots" is the
    caller's, and the caller is planned.

### 4.4 Anonymity within a ring

* **Provided by.**  `medivote/crypto/ring.py`.  A ballot carries no voter
  identity.  The ring signature shows that one member of the ring signed and
  does not show which.  This holds against everyone, trustees and validators
  included, under the decisional Diffie-Hellman assumption.  **Library
  only.**
* **The anonymity set is the ring, not the electorate.**  The sealed roll is
  cut into rings (`roll.assign_rings`).  A ballot names its ring in the
  clear.  A voter hides among the members of that one ring and nobody else.
  * The election definition sets `ring_size` between 2 and 256.
  * With a roll of at least `ring_size` keys, every ring has between
    `max(2, ceil(ring_size / 2))` and `ring_size + that - 1` members.  For
    `ring_size` 256 that is 128 to 383.
  * A smaller roll is one ring of all its keys.  The smallest roll is two
    keys.
  * A ring of two hides a voter among two people.
* **Who must be honest.**  Enough of the other members of the voter's ring.
  The registrar.  The voter's device.
* **What breaks.**
  * If every other member of a ring is controlled by the attacker, or tells
    the attacker which ballot is theirs, the remaining member is identified.
  * The registrar chooses which keys are admitted.  The ring assignment
    depends on the whole roll, so a registrar who adds keys it controls can
    try rolls until a target voter shares a ring mostly with those keys.
    The last person to register can steer the placement of their own keys
    the same way.  Nobody can move one voter without changing the roll
    (`roll.py`, "Known limits").
  * The key image is a fixed function of the secret key and the election id.
    **Whoever obtains a voter's secret key later, at any time, can recompute
    the image and pick out that voter's ballot** (`ring.py`, "Limits").  In
    `encrypted_ranking` mode the content of that ballot is public by then.
  * If rings in different elections reuse a link tag, a voter's ballots are
    linkable across them.  The ballot modules use the election id, which
    includes the chain id and a 16-byte nonce.
* **Limits.**
  * Nothing here hides network metadata.  The address a ballot is sent from,
    and the time, can identify a voter.  The networked node is planned; no
    anonymous transport is planned.
  * If everyone in a ring ranks the candidates the same way, the ring's
    ballots reveal how each member voted.  No cryptography can hide that.

### 4.5 Integrity of the count

* **Provided by.**
  * Ballots cannot be altered: the ring signature signs a hash of the whole
    ballot (`medivote/protocol/ballot.py`, `pairwise.py`).
  * Ballots cannot be copied: the sealed box and every bit proof are bound to
    the casting ballot's key image.  A copy under another key image does not
    verify.
  * In `pairwise` mode a ballot that verifies encodes exactly one complete
    strict ranking (`pairwise.py`, "Why a ballot cannot lie").
  * Trustees cannot lie about a decryption: each batch of decryption shares
    carries a proof against the trustee's verification key
    (`medivote/protocol/decryption.py`).
  * The counting rules are pure functions of the ballots, the rule and the
    tie-break seed, in integers only (`medivote/tally/`).
  * Final blocks cannot be changed without the signatures of more than two
    thirds of the validators' voting power (`medivote/chain/commit.py`,
    `block.py`).
  * **Library only** for everything about elections.  The chain core is
    built.
* **Who must be honest.**  For "the result follows from the ballots on the
  chain": nobody, given the assumptions in section 3 and a correct verifier.
  For "every valid ballot that was sent is on the chain": the validators
  (4.7).
* **What breaks.**
  * Validators holding more than two thirds of the voting power can sign two
    different chains.  Anyone who sees both has proof.
  * The winner of an exact tie is decided by the tie-break seed.  **No source
    for the seed is implemented.**  Whoever chooses the seed chooses the
    winner of every exact tie (`docs/TALLY_RULES.md`, section 6).
* **Limits.**
  * In `encrypted_ranking` mode a voter can seal garbage.  Such a ballot is
    accepted, counts as spoiled when opened, and harms only that voter.
  * The step that runs the tally on the chain is planned.  Nothing outside
    `medivote/tally/` calls `tally()` today.

### 4.6 Universal verifiability

* **Provided by.**  Every check is a pure function of public data that
  returns true or false: `verify_ranked_ballot`, `verify_pairwise_ballot`,
  `roll.verify_possession`, `dkg.verify_commitment_msg`,
  `dkg.verify_shares_msg`, `dkg.judge_complaint`,
  `decryption.verify_batch`, `commit.verify_commit`, `block.check_block`.
  The block store re-checks every block and commit when opened with
  `verify="full"` (`medivote/chain/store.py`).
* **What is missing.**  A program that does all of it for an election.
  `medivote verify` is **planned**.  Today a verifier would have to be
  written against the library.
* **Who must be honest.**  Nobody, for the checks themselves.  The verifier
  must start from a genesis document it trusts.
* **Limits.**
  * A voter can find their own ballot by recomputing their key image
    (`VoterKey.key_image`).  That shows the ballot was recorded.
  * Nothing lets a voter check that their device encrypted the ranking they
    chose.  There is no challenge or audit of the device (see 6.2).
  * Soundness of every proof is computational, in the random oracle model.

### 4.7 Availability

* **Provided by.**  `medivote/chain/consensus/core.py`: the Tendermint
  algorithm.  With total voting power `T`, a block needs signatures from
  power of at least `2T // 3 + 1`.  The chain stays safe while faulty power
  is at most `(T - 1) // 3` (`medivote/chain/validators.py`).  **Built**, and
  tested in a deterministic simulator with crashes, partitions and Byzantine
  validators.  **Not tested over a real network**: there is no network code.
* **Who must be honest.**  Validators holding more than two thirds of the
  voting power must be online and follow the protocol.
* **What breaks.**
  * Validators holding more than one third of the power can halt the chain
    by staying silent.
  * A proposer can leave any transaction out of its own block.  A ballot is
    delayed until an honest proposer's round.  Validators holding more than
    two thirds of the power can keep a ballot out for ever.
  * Proposers rotate round robin regardless of voting power
    (`validators.py`).  With unequal powers, low-power validators propose
    more than their share.
  * **Key ceremony.**  One valid complaint, or one trustee who never sends
    its messages, stops the ceremony.  There is no way to continue without
    that trustee (`dkg.py`, "No robustness").  A new election, with a new
    id, is needed.
  * **Decryption.**  It needs a threshold of trustees.  If more than
    `n - threshold` trustees lose their shares or refuse, the election can
    never be counted.  Shares cannot be re-issued.
  * A validator restarted with only its sign guard may refuse the value it
    was locked on.  If validators with more than one third of the power do
    that at the same height, the height can stall for ever.  The write-ahead
    log (`consensus/wal.py`) removes this, but `medivote/chain/driver.py`
    does not use the log yet.  A one-validator chain can stall for good this
    way (`driver.py`, "Failure").
* **Limit.**  Denial of service is out of scope (section 6.4).

### 4.8 Recoverability

* **Provided by.**  `medivote/backup/`.  Archives are encrypted
  (AES-256-GCM) and signed (Ed25519).  The manager stores a copy at every
  destination and reads each copy back.  A restore accepts only an archive
  that verifies under the backup key and a trusted signer, and
  `backup.chain.restore_node` then re-checks every block and commit against
  the genesis document before the directory is put in place.  The backup key
  can be split among custodians (`backup/secretshare.py`).  **Built.**
* **Who must be honest.**  The operator who holds the backup signing key.
  Fewer custodians than the split threshold must collude.
* **What breaks.**
  * Storage can withhold the newer backups so that an old one looks like the
    newest.  `restore_node(min_height=...)` refuses a chain that ends too
    early, if the operator knows the height the chain has reached.
  * A threshold of custodians can read every backup.  Backups include
    encrypted key files, which stay protected by their own passwords.
  * A restored validator does not know what it signed after the backup was
    taken.  Starting it with its key can make it sign twice.  See
    `docs/OPERATIONS.md`, section 5.
* **Limits.**
  * A restore re-checks blocks, commits and signatures.  **It does not
    re-execute transactions, so it does not check `state_root`.**
  * Trustee key shares are not recoverable from the chain.  A trustee who
    loses its share and its exported session has lost it.
  * A voter who loses their key file, or its password, cannot vote.
    Nothing can recover a voter key.
  * The backup tools are a library.  There is no command to run them.

## 5. What trustees at or above the threshold can do

This deserves its own section because it limits both ballot modes.

A set of trustees that reaches the threshold holds the election key.  They
can:

* **In `encrypted_ranking` mode: decrypt every individual ranked ballot.**
  This is what the tally does.  Colluding trustees can also do it early,
  before the election closes, and off the chain where nobody sees it.
* **In `pairwise` mode: decrypt every individual ballot too.**  Honest
  trustees only ever multiply the summed ciphertexts, so only totals are
  opened.  But each ballot's own ciphertexts are on the chain, under the same
  key.  A colluding quorum can decrypt each of them and read each voter's
  complete ranking.  "Only totals are decrypted" is a promise about honest
  trustees, not a cryptographic guarantee.
* Learn partial results at any time.

They cannot, even together:

* Tell which member of a ring cast a ballot.  Anonymity (4.4) does not
  depend on the trustees.
* Forge a ballot, change one, or publish a wrong decryption that verifies.
  That would need a voter's key or a false proof.

So a colluding quorum learns *what* each ballot says, and the ring limits
what they learn about *who* said it.  A voter in a small ring, or in a ring
that votes alike, has little left.

Choose the trustees so that a threshold of them colluding is not plausible.
Choose the threshold with section 4.7 in mind: a high threshold protects
secrecy and makes it easier to block the tally.

## 6. Non-goals

These are outside what MediVote 2 tries to do.  They are not bugs.

### 6.1 Coercion resistance and receipt-freeness

A voter can prove how they voted.  Handing over the secret key lets the
coercer compute the key image and find the ballot.  In `encrypted_ranking`
mode the opened ranking is then public.  In `pairwise` mode the voter can
also reveal the encryption randomness.  A voter can equally sell their key
before voting.  There is no re-voting, no fake credential and no way to deny
a ballot.

In `encrypted_ranking` mode all rankings are published.  With many
candidates, a coercer can demand an unusual order of the low-ranked
candidates as a signature and then look for it.  `pairwise` mode publishes
only totals and does not have this particular problem.

### 6.2 Malware on the voter's device

The device sees the secret key and the ranking.  A compromised device can
vote differently from what the voter chose, steal the key, or leak the vote.
Nothing in the protocol detects that.  There is no ballot audit ("cast or
challenge") step.

### 6.3 Side channels

**The curve arithmetic is not constant time.**  `medivote/crypto/group.py`
is pure Python.  Its running time depends on the scalars: the number and
order of point additions follow the digits of the scalar, and a cache makes
repeated multiplications of one point faster.  The JavaScript port has the
same limit.  A process that signs or decrypts with a long-term secret on a
machine where an attacker can measure time precisely may leak that secret.
The small discrete logarithm search (`crypto/dlog.py`) and the GF(256)
tables of the backup key splitting are not constant time either.  Python
cannot wipe secrets from memory.

### 6.4 Denial of service by validators

Validators with more than one third of the voting power can stop the chain.
A proposer can omit transactions.  The design accepts this: the chain is
permissioned and the validators are known parties.  Flooding by outsiders is
also out of scope; the code bounds message and block sizes but has no rate
limiting.

### 6.5 Registrar honesty about who is on the roll

The system proves that a ballot came from a key on the roll.  It does not
prove that the roll is right.  Checking that each key belongs to one
eligible person, and that each eligible person got a key, is a process
outside the software.  The roll is public so that it can be audited.

### 6.6 Long-term secrecy against quantum computers

secp256k1 and Ed25519 fall to a large quantum computer.  The chain is
public and permanent.  Anyone who keeps a copy can, once discrete
logarithms are cheap, decrypt every ballot and also recover every voter's
secret key from the roll, recompute the key images and link every ballot to
its voter.  Do not use this system where a vote must stay secret for
decades.

### 6.7 Other things not addressed

* Anonymous transport (4.4).
* Proof that an election definition is the one the organisers intended.
  Candidate names are compared as exact strings.  Look-alike names in
  different scripts count as distinct (`election.py`, "Known limits").
* Accessibility, usability, and everything a real election needs by law.

## 7. Known weaknesses, in one list

Collected from the sections above so that a reviewer can find them.

1. No election logic on the chain, no node, no verifier program (section 0).
2. A roll accepts related keys such as `P` and `-P` (4.2).
3. No source for the tie-break seed (4.5).
4. A colluding quorum of trustees can read individual ballots in both modes,
   at any time (section 5).
5. No robustness in the key ceremony, and the last dealer can bias the key
   (4.3, 4.7).
6. The driver does not use the consensus write-ahead log (4.7).
7. A restore does not re-execute transactions (4.8).
8. Arithmetic is not constant time (6.3).
9. Roles are not forced to use separate keys (section 2).
10. Rings can be as small as two members (4.4).
11. `pyproject.toml` declares a command whose module does not exist.
