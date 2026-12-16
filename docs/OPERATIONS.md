# MediVote 2 operations guide

This guide covers key handling, backups, restores, store verification,
what to do when a validator is lost, and monitoring.  It describes what the
code in this tree can do today.

## 0. Read this first

**There is no operator tooling in this tree.**  There is no command line,
no node process and no HTTP API here; they are being built separately.
Everything below is done by calling Python functions.  Nobody has run a
real election, or a chain across real machines, with this code.

How this guide was checked: the key file, backup key, backup, verification,
pruning, restore and store-check steps in sections 1.5, 2, 3 and 4 were run
once, in that order, with the functions named, on a six-block test chain in
temporary directories.  The outcomes quoted are what that run printed.  The
steps in sections 1.1 to 1.4 name functions that exist and are covered by
the unit tests; the key ceremony calls were run in a script for
[`PROTOCOL.md`](PROTOCOL.md).  Sections 5 and 6 are procedures for people.
**Nobody has carried them out.**  They follow from how the sign guard and
the consensus rules work, and the tests they rest on are named.

Every step carries one of these marks:

* **[library]**: a tested function does this.  There is no command for it;
  an operator would need a script.  Such scripts do not exist in this tree
  and have not been reviewed.
* **[not built]**: no code does this.  The step is described so that the gap
  is visible.  Do not improvise it for anything that matters.
* **[manual]**: a step for people, with no code involved.

Do not use this guide to run a real election.  The code has had no outside
security audit.  See [`THREAT_MODEL.md`](THREAT_MODEL.md).

## 1. Keys, by role

All long-term secrets belong in encrypted key files
(`medivote/crypto/keystore.py`: scrypt and AES-256-GCM, written atomically
with mode 0600).  `keystore.encrypt_key` and `save_keyfile` do this
**[library]**.  Only the voter key has a ready-made save and load
(`VoterKey.save`, `VoterKey.load`).  For every other role the operator
would call the keystore directly; no helper fixes the file names or the
`kind` label **[not built]**.

A wrong password and a damaged key file give the same error ("wrong
password or corrupted key file").  Test each key file by loading and
decrypting it once after writing it (`keystore.load_keyfile`,
`keystore.decrypt_key`).

Rules that no code enforces **[manual]**:

* A key file and its password are never stored together.
* A password is never typed into, or stored on, a machine other than the one
  that uses the key.
* Each key file exists on the machine that needs it and in the backups you
  chose for it, and nowhere else.  Know where every copy is.
* A key that may have been copied by someone else cannot be revoked by the
  software: validators and administrators are fixed in the genesis document,
  the registrar and the trustees in the election definition.  The only
  remedy is a new chain or a new election.

Python cannot wipe memory.  The arithmetic is not constant time.  Generate
and use long-term keys on machines that an attacker cannot observe closely.

The code does not force two roles to use different keys.  Keeping them
apart is a rule for the organisers **[manual]**.

### 1.1 Validators and the genesis document

1. Each validator generates an Ed25519 key:
   `medivote.crypto.sigs.SigningKey.generate()` **[library]**, and stores the
   32-byte seed in a key file **[library]**.
2. Validators exchange public keys and agree on voting powers over a channel
   they trust **[manual]**.
3. One of them builds the genesis document
   (`medivote.chain.genesis.Genesis`): chain id, genesis time, validators,
   administrators and limits **[library]**.  Keys of small order are
   refused.
4. Everyone compares the genesis hash (`Genesis.hash()`).  The document has
   exactly one byte encoding, so comparing the file bytes or the hash is
   enough **[manual]**.
5. Keep voting powers roughly equal.  Proposers rotate round robin whatever
   their power (`medivote/chain/validators.py`).

The validator set is fixed in the genesis document.  No transaction changes
it.  Changing it means a new chain with a new genesis document
**[not built]**; see section 6.

### 1.2 Administrators and the registrar

Each generates an Ed25519 key the same way **[library]**.  Administrator
keys go into the genesis document.  The registrar's key goes into the
election definition.

Creating an election and filling the roll on the chain are **[not built]**:
no transaction handler exists.

### 1.3 Trustees: the election key ceremony

The functions are in `medivote/protocol/dkg.py` **[library]**.  The chain
transactions that would carry the messages are **[not built]**, so today the
ceremony can only be run by passing messages by hand or in a test.

**Before the election is defined**, each trustee needs:

* an Ed25519 signing key;
* a secp256k1 transport key (a random scalar and its public point).

Both public keys go into the election definition.  The election id is a
hash of the definition, so the trustees, their order and their transport
keys cannot change afterwards.

**The ceremony**, for trustee number `i`:

1. Create a session:
   `TrusteeSession(election_id, threshold, transport_keys, i, transport_secret)`.
2. **Save the session at once**: `session.export_secret()` into a key file.
   It holds the polynomial.  It does not hold the transport secret; keep
   that in its own key file.
3. Publish `session.commitment`.
4. When every commitment is final, publish `session.shares()`.
5. When every shares message is final, call
   `session.receive(commitments, shares)`.
   * An empty list means every share was good.  `session.final_share()` is
     now this trustee's share of the election key.  **Export and save the
     session again**: the new blob contains the final share.
   * Otherwise the list holds complaints to publish.
6. Anyone can compute the election key and every trustee's verification key
   with `ceremony_result(threshold, n, commitments, election_id=...)`.
   Always pass the election id; without it the proofs are not re-checked.

**If anything goes wrong, the ceremony is over.**  A valid complaint, either
verdict, or a trustee who never publishes, ends it.  There is no way to
continue without that trustee.  Define a new election (a new nonce gives a
new id) and start again.  Never use a key from a ceremony that had a
complaint.

**Never** use `crypto.threshold.run_local_dkg` or
`protocol.dkg.simulate_ceremony` for a real key.  They run every trustee in
one process and exist for tests.

**Custody of a trustee's share** **[manual]**:

* The share is in the exported session blob.  It is not on the chain and
  cannot be recomputed by anyone else.
* A lost share cannot be re-issued.  If more than `n - threshold` trustees
  lose theirs, the election can never be counted.
* A stolen share counts toward a colluding quorum.
* Keep at least two encrypted copies in separate places.  Node backups
  (section 2) are for chain data; a trustee's key files are the trustee's
  own to protect.
* `TrusteeSession.restore` rebuilds a session from the exported blob and the
  transport secret.

**At tally time** each trustee produces decryption batches with
`decryption.make_batch` **[library]**.  A trustee multiplies whatever it is
handed.  It must only be handed bases from ballots the chain accepted, and
only after the election has closed.  The chain logic that fixes those bases
is **[not built]**, and so is any tool that checks this for the trustee.

### 1.4 Voters

1. `VoterKey.generate()`, then `key.save(path, password)` **[library]**.
2. `key.registration(election_id)` gives the roll entry for the registrar
   **[library]**.  Sending it to the registrar is **[not built]**.
3. `key.key_image(election_id)` lets the voter find their ballot later.

Whoever gets the key file and its password can vote for the voter and can
find the voter's ballot.  A lost key cannot be recovered.

### 1.5 Backup operator and key custodians

1. The operator generates an Ed25519 key that signs archives **[library]**.
2. `backup.chain.generate_backup_key()` makes the 32-byte backup key.
3. `split_backup_key(key, threshold, n)` gives `n` text shares of the form
   `mvshare1-xxxx-xxxx-...`, one per custodian.  The threshold is at least 2.
4. Hand each custodian one share on paper or another offline medium
   **[manual]**.  Each share has a checksum, so a mistyped one is reported.
5. `recover_backup_key(shares)` rebuilds the key from at least `threshold`
   shares.  **Try this once, at the start**, with a different set of
   custodians than you expect to use.

This splitting is plain Shamir sharing: whoever does the split sees the key.
Fewer shares than the threshold reveal nothing.  A threshold of custodians
can read every backup.

## 2. Backups (`medivote/backup/`)

All of this is **[library]**.  Scheduling is **[not built]**.

### 2.1 Set up

```python
from medivote.backup import BackupManager, LocalDirectoryDestination

manager = BackupManager(
    destinations=[LocalDirectoryDestination("disk-b", "/mnt/b/medivote"),
                  LocalDirectoryDestination("disk-c", "/mnt/c/medivote")],
    key=backup_key,
    signer=operator_key,
    trusted_signers=[operator_key.public_key],
    work_dir="/var/lib/medivote/backup-work",
)
```

The paths are examples.  This call was run with the same arguments and
temporary directories in place of the paths.

* Use at least two destinations on separate hardware.  A backup counts as
  good when two copies verify (`min_copies`, default 2).
* Only local directories are implemented.  A destination directory is never
  created for you, so an unmounted drive fails instead of filling the system
  disk (run: a destination whose directory was missing made the backup fail
  with "only 0 of 1 required verified copies were written").  Remote object
  stores are **[not built]**.
* Destinations are not trusted.  Every copy is read back and verified after
  it is written.

### 2.2 Back up a node

`backup.chain.backup_node(manager, data_dir)` may be run while the node is
running.  It:

1. copies the data directory to a private staging directory;
2. checks that the copy opens as a valid chain against the genesis document;
3. archives, encrypts, signs and stores it;
4. reads every copy back.

Things to know:

* The staging directory holds a **plaintext** copy until the archive is
  written.  It needs as much room as the data directory.  Keep it on storage
  you trust.
* **Raw private keys stop the backup.**  A file that looks like an
  unencrypted key makes `backup_node` fail and name the file (run: a 32-byte
  file was refused as "exactly 32 bytes long, the size of a raw key").
  Encrypted keystore files are included; they stay protected by their own
  passwords.  Use `exclude=[...]` to leave files out.  The detection is a
  set of rules of thumb and can miss a key in an unusual shape.
* Check the report: `report.ok`, `report.verified_copies`, `report.failures`
  and `report.chain.height`.  Write the height down somewhere outside the
  backup storage.  You need it for `min_height` in a restore.
* Run one backup, prune or restore at a time.

### 2.3 Retention

`manager.prune()` keeps the newest 7 backups, the newest of each of the 7
most recent days that have a backup, and the newest of each of the 4 most
recent weeks (the defaults of `RetentionPolicy`).  It deletes only backups
it could verify, and always keeps the newest verified one.

### 2.4 Check the backups

`manager.verify_all()` reads and fully verifies every copy at every
destination.  Run it on a schedule, from a machine other than the node if
you can: a destination that lies consistently to the node is only caught
from another vantage point or by a restore.

## 3. Restore drills

A backup that has never been restored is a hope, not a backup.  Do a drill
before an election and after any change to the setup.

1. On a spare machine, rebuild the backup key from custodians' shares
   (`recover_backup_key`).  This also drills the custodians.
2. Build a `BackupManager` with the same destinations, key and trusted
   signers.
3. `backup.chain.restore_node(manager, dest_dir, genesis, min_height=H)`
   with `H` the last height you wrote down.  `dest_dir` must be absent or
   empty, in a parent directory only the operator can write to.
4. Read the report: which archive was used, `report.chain.height`,
   `report.chain.recovered_bytes` and `report.failures`.
5. Open the restored store with full verification (section 4).
6. Destroy the drill copy.

What a restore checks: the archive's signature and encryption; every file
against the manifest; every block, its link to the one before, its
transaction root and signatures; and every commit against the genesis
validators.  A backup that fails is skipped and the next older one is tried.

In the run for this guide, a restore with `min_height` equal to the backed
up height succeeded, one with `min_height` one higher was refused as a
rollback, and a restore into a directory that was not empty was refused.

What it does not check:

* **It does not re-execute transactions**, so `state_root` is not checked
  by the restore itself.  A `ChainDriver` built over the restored directory
  does that part: it loads a state snapshot only if its root equals the
  `state_root` of the stored block, and replays the later blocks (all of
  them, with no usable snapshot) through the application
  (`medivote/chain/driver.py`).  No application with election logic exists
  yet, so today this replays an application with no handlers.
* It cannot tell a complete chain from one that ends early.  Only
  `min_height` bounds that.  Without it, storage that hides the newer
  backups can hand you an old chain as the newest.

## 4. Verifying a block store

* Opening a store verifies it:
  `BlockStore(directory, genesis, verify="full")` re-checks every block and
  every commit signature.  `verify="fast"` checks checksums and hash links
  but no signatures **[library]**.
* `store.verify_all()` re-reads everything from disk and compares it with
  what the open store holds **[library]**.
* `backup.chain.check_restored_chain(directory, genesis)` does a full check
  of a data directory and reports the height, the tip hash and
  `recovered_bytes` **[library]**.
* After every open, look at `store.recovered_bytes`.  A non-zero value means
  an unfinished write was cut off the end.  That is normal after a crash and
  worth a question otherwise.
* A store that refuses to open because of its `HIGHWATER` mark has lost
  blocks it had stored.  Do not delete the mark to make the error go away
  unless you have decided to accept the loss.  Restore from a backup or
  fetch the blocks from peers instead.
* The mark lives next to the blocks.  It catches accidents, not someone who
  can rewrite the whole directory.

A standalone command that verifies a chain, and a universal verifier that
also re-checks ballots and the tally, are **[not built]**.

## 5. After restoring a validator: the double-signing risk

**Read this before a restored validator gets its signing key back.**

A validator must never sign two different messages for the same height,
round and step.  It remembers what it signed in a sign guard file
(`medivote/chain/consensus/signguard.py`), named
`signguard-<public key>.json` in the `guard_dir` given to the driver.

A restored node has lost that memory.  The guard file is either missing or
as old as the backup.  The node may have signed at heights after the backup
was taken.  If it starts signing again from the restored state, it can sign
a second, different message for a slot it already signed.  The consensus
core is built to stay safe only while the validators that do such things
hold at most `(T - 1) // 3` of the total voting power `T`.  A validator
that signs twice uses up part of that margin, and its two signatures are
evidence against it that anyone can check.  Nothing in the software can
know what was signed after the backup.

Two tests in `tests/unit/test_consensus_sim.py` show both sides in the
simulator: `test_sign_guard_prevents_double_signing_across_a_crash_and_restart`
and `test_without_a_sign_guard_file_the_restarted_validator_double_signs`.

Procedure:

1. Restore the data directory (section 3).  Treat any restored sign guard
   file as stale.
2. Start the node **without its key** (`ChainDriver(key=None, ...)`): it
   follows the chain and signs nothing **[library]**; running it as a
   networked node is **[not built]**.
3. Let it catch up to the live chain.  Then wait until the other validators
   have decided at least one height that began after the old process
   stopped.  Past that point the validator cannot have signed anything.
4. Only then start it with its key and a `guard_dir` on durable storage.

If the chain cannot advance without this validator, step 3 never completes.
The backup module's documentation names one alternative: set the sign guard
to the highest height the validator could have signed before it gets its
key back.  The guard refuses any position earlier than its record, so the
validator then signs nothing at or below that height.  There is no tool for
this, and no test exercises it as an operator procedure **[not built]**.
Get the other validators' view of the current height and round first, and
do not guess.  A height that is too low leaves the risk in place.

A missing sign guard file is read as "nothing signed yet".  The software
does not warn about it.

Related limits to know:

* `min_height` protects the chain from rollback.  It does not protect the
  signer.
* Never run two processes with the same validator key.
* Never copy a data directory, sign guard included, to a second machine and
  start both.
* The driver does not use the consensus write-ahead log
  (`consensus/wal.py`) yet.  After a crash a validator restarts from the
  sign guard alone and may refuse the value it was locked on.  If
  validators with more than `(T - 1) // 3` of the power crash at the same
  height, that height can stall.  On a one-validator chain a crash between
  the precommit and the block store stalls the chain for good; the test
  `test_a_lone_validator_recovers_after_dying_between_its_precommit_and_the_store`
  in `tests/unit/test_chain_driver.py` is an expected failure that records
  this.

## 6. When a validator is lost

"Lost" can mean three things.  Work out which before doing anything.

`T` is the total voting power and `Q = 2T // 3 + 1` the power a block needs
(`medivote/chain/validators.py`).  With four validators of power 1, `Q` is
3: the chain runs with one validator down and stops with two down.

**The first question: does the chain still advance?**  It does while the
validators that are up hold `Q` or more.  If it does, there is no hurry.
Take the slow, safe path below.  If it does not, the chain waits; it does
not fork by waiting.  Do not let the pressure push you past section 5.

### 6.1 The machine is lost, the key file is not

The data directory is gone or damaged, but you still have the key file (and
its password) from a copy you kept.

1. Make sure the old process is dead and can never come back: disk
   destroyed or wiped, machine off the network.  Two processes with one
   key are exactly the double-signing case **[manual]**.
2. Restore the data directory from a backup, or let a new node fetch the
   chain from its peers.  Fetching from peers is **[not built]**; the
   driver's `on_block` takes blocks, but there is no network code.
3. Follow section 5 before the key is used again.

### 6.2 The key is lost

The key file or its password is gone and no copy exists.

* The validator can never sign again.  **There is no way to replace a
  validator key**: the validator set is fixed in the genesis document and
  no transaction changes it **[not built]**.
* The chain continues only while the remaining validators hold `Q`.  Every
  further loss counts against the same margin, for the rest of the chain's
  life.
* If the remaining validators do not hold `Q`, the chain has stopped for
  good.  The data stays readable and verifiable.  Continuing means a new
  chain with a new genesis document.  Carrying an unfinished election over
  to a new chain is **[not built]** and has not been designed: an election
  id includes the chain id, so ballots and key shares do not carry over.

This is why each validator's key file needs more than one encrypted copy,
in separate places, with the password kept apart **[manual]**.

### 6.3 The key may be in someone else's hands

A stolen key file with a known or weak password lets the thief sign as the
validator.

* The software cannot revoke the key (same reason as 6.2).
* Stop the validator's own process and leave it stopped.  From then on,
  count that validator's power as faulty.  The chain stays safe while all
  faulty power together is at most `(T - 1) // 3`, and keeps running while
  the others hold `Q`.
* Watch `driver.evidence` on the other validators.  Double-signing evidence
  against that key shows the thief is using it.
* Plan a new chain with a new validator set.  That is the only way to
  remove the key.

### 6.4 Before any of this happens

* Choose the number of validators and their powers so that losing one, for
  good, leaves `Q` with room to spare.  With equal powers, four validators
  tolerate one loss, seven tolerate two.
* Do a restore drill (section 3) for each validator.
* Keep the list of who holds which key file copies up to date **[manual]**.

## 7. What an operator must monitor

There is no metrics endpoint or log format yet **[not built]**.  These are
the values a node process would have to expose; today they are attributes of
library objects.

| Watch | Where | Why |
|---|---|---|
| Chain height keeps rising | `driver.height` | A stall means the validators that are up and agree hold less than `Q` (section 6). |
| The driver has not halted | `driver.halted` | It halts when a decided block cannot be stored or applied.  Every later call fails.  A new driver must be built over the same directories; a decided block that was not stored is in `driver.unstored`. |
| Snapshot errors | `driver.snapshot_error` | The block is safe, but the next restart replays more blocks. |
| Rounds above zero | the consensus core (`driver.core`) | Repeated extra rounds mean a slow or faulty proposer, or bad clocks. |
| Evidence of double signing | `driver.evidence` | A validator signed two conflicting messages.  Find out why before anything else.  Nothing is done with evidence automatically. |
| Clock | system time | A block more than `max_clock_drift_ms` (default 10 s) ahead of a node's clock is refused by that node.  Run time synchronisation. |
| `recovered_bytes` after a restart | `store.recovered_bytes` | Non-zero without a crash needs an explanation. |
| Disk space | data, snapshot and staging directories | A failed write halts the driver.  A backup needs room for a full plaintext copy. |
| Every backup report | `report.ok`, `report.failures`, `report.verified_copies` | A backup that reached one destination only is not a backup. |
| Periodic `verify_all` of the backups | `manager.verify_all()` | Copies rot, and storage can lie. |
| Age and height of the newest verified backup | `manager.list_backups()` | It bounds what a restore can lose. |
| Key file permissions and location | file system | Mode 0600, on the machine that needs the key, nowhere else. |
| Sign guard file present and on durable storage | `guard_dir` | Without it a restart is unprotected. |
| The mempool is draining | `driver.mempool` | Transactions that wait too long may point at a censoring proposer. |

For an election, operators would also watch the key ceremony for complaints
and silent trustees, the number of ballots against the roll, and the
arrival of decryption batches.  All of that is **[not built]**.

## 8. Tooling that is not in this tree

In one place, so that nobody plans around it.  The first four are being
built separately; this guide will need another pass when they arrive.

* a `medivote` command (`pyproject.toml` declares one; its module is
  missing here);
* a node process, networking, an HTTP API;
* election transactions: create, key ceremony messages, roll, ballots,
  decryption, tally;
* an auditor that re-checks an election from the public record;
* a source for the tie-break seed;
* a way to change the validator set or replace a validator key;
* key file helpers for validators, administrators, the registrar and
  trustees;
* a tool to set a sign guard after a restore;
* use of the consensus write-ahead log by the driver;
* scheduling, metrics and alerting;
* remote backup destinations;
* a web page for voters.
