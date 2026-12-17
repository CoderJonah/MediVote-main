# MediVote 2 operations guide: backups and recovery of a node

For the person on call.  Each procedure is a numbered list of commands.
Read section 0 once in daylight; at night go straight to the section named
in the table below.

| What happened | Go to |
|---|---|
| Time for the daily backup | 2 |
| I want to know the backups are good | 3 |
| A validator's machine or disk is gone | 6.1 (it uses 4 and 5) |
| `node status` says `signing: BLOCKED` | 5 |
| A backup copy is damaged, missing, or will not restore | 6.3 |
| The backup key file is gone or its password is forgotten | 7.2 |
| A custodian leaves, joins, or lost their share | 7.3 |
| A backup or restore stopped with "File too large" or "No space left" | 6.4 |

## 0. Read this first

**What this guide covers.**  Backing up the data directory of a node,
checking the backups, restoring a node, and getting a restored validator to
sign again.  It does not cover running an election (see `medivote election
--help` and [`PROTOCOL.md`](PROTOCOL.md)) or the keys of trustees and voters:
those are not in a node's data directory and are **not in these backups**.

**How it was checked.**  Every `medivote` command below was run by a test,
with the real command line in real processes, against nodes on one machine
(`tests/integration/test_backup_drill.py`; section 9 says which test ran
what).  The disasters were made on purpose: a running validator killed with
SIGKILL and its directory deleted, stored copies damaged, writes made to
fail half way.  Nobody has done this across several machines, with real
drives, or during a real election.  The code has had no outside security
audit ([`THREAT_MODEL.md`](THREAT_MODEL.md)).

**Conventions.**  Words in capitals are yours to fill in.  Every password
is read from a file given with a `--...password-file` option (or from a
prompt if you leave the option out); no command takes a password, the backup
key or a share as an argument, and none prints one.  Add `--json` to any
command to get one JSON object instead of text.  Exit status: 0 it worked,
1 a check failed or it could not be done, 2 the command was typed wrong.
**A backup command that fails says on its last line what state it left.**

## 1. What a backup holds, and what you must keep yourself

### 1.1 In the backup

`backup create` copies the whole data directory of the node.  For a node
made by `medivote node init` that is exactly this (compared file by file,
byte by byte, in the drill):

| Path | What it is |
|---|---|
| `genesis.json` | the chain's genesis document |
| `config.json` | the node's addresses, ports and peers |
| `blocks/` | the block store (`store.json`, `blocks-NNNNNN.seg`, `HIGHWATER`, `LOCK`) |
| `snapshots/` | state snapshots |
| `keys/validator.json` | **the validator's signing key, encrypted under the node's password** |
| `guard/signguard-KEY.json` (and `.lock`) | the sign guard: the last thing the validator signed, **as old as the backup** |
| `guard/wal-KEY-HEIGHT.log` | the consensus log of the height the node was working on |

A restore adds one file, `restore-marker.json` (section 5).

The files are encrypted with the backup key.  Whoever stores a copy can
still read, without any key: when it was made, its size, how many files it
holds, the `--label` text (put nothing secret in a label), the public key
that signed it, and whether two backups hold identical data.

Two of these need care.

* **The signing key is in the backup**, encrypted under the node's password.
  Whoever has the backup key *and* the node's password can sign as your
  validator.  Keep the two apart.  A private key that is *not* encrypted
  (a raw key file) makes `backup create` fail and name the file; nothing is
  stored.
* **The sign guard in the backup is old.**  A validator that started from a
  restored key and an old guard could sign a second, different message for a
  height it already signed.  That is why a restored directory does not sign
  until you have done section 5.  Do not copy a data directory by hand to
  bring a validator back; use `backup restore`, which writes the marker.

### 1.2 Not in the backup: keep these yourself, somewhere else

| Keep | Why | Where it must not be |
|---|---|---|
| The node's password | opens `keys/validator.json` | with the backups or the backup key |
| The backup key: the key file, its password, and the custodians' shares (section 7) | without it no backup can be read | with the backups |
| The backup key id (16 hex digits, printed by `backup key-new`) | to know a recovered key is the right one | it is public |
| The public key that signs your backups (printed by `backup create` as `signer`) | `verify` and `restore` accept only backups signed by it | it is public |
| A copy of the genesis file | `restore` checks the chain against the copy **you** give it, not the one in the backup | it is public |
| The `chain height` of your last backup | `restore --min-height` (section 4) | it is public; write it down outside the backup storage |
| The validator key file you made with `medivote keys new` and its password | the only other copy of the signing key | with the backups |

`backup create --exclude keys` leaves the key file out (the output lists it
under `excluded`).  Then the backup alone cannot bring a validator back, and
this guide has no tested procedure for putting the key into a restored
directory.  Do not use it unless you have worked that out and tried it.

## 2. The daily backup

The node may be running.  Run this on the node's machine:

```
medivote backup create DATA_DIR \
    --to /mnt/disk-a/medivote /mnt/disk-b/medivote \
    --signer VALIDATOR_KEYFILE --signer-password-file SIGNER_PASSWORD_FILE \
    --key-file BACKUP_KEYFILE --key-password-file BACKUP_KEY_PASSWORD_FILE \
    --work-dir WORK_DIR --label "daily"
```

1. Give at least two `--to` directories on **separate drives**.  They must
   exist: a directory is never created, so that a drive that is not mounted
   fails instead of filling the system disk.
2. `WORK_DIR` briefly holds an **unencrypted** copy of the data directory.
   Put it on storage you trust as much as the node's own, with as much free
   room as the data directory.
3. Read the output.  It must say `verified copies: 2 (required: 2)` and
   every destination line must end in `ok`.
4. **Write down** `backup:` (the archive's name), `chain height:` and
   `signer:` somewhere that is not the backup storage.
5. Exit status 0 means: each copy was written, read back and verified, and
   the copied chain was checked block by block.  Anything else means **no
   usable new backup**; the last line says whether a copy was stored
   anywhere.  Yesterday's backups are untouched either way.

A backup taken while a block is being written is fine: the half block is
left out when it is restored (`recovered_bytes` in the restore output).

First time only: make the backup key (`medivote backup key-new --out
BACKUP_KEYFILE --password-file BACKUP_KEY_PASSWORD_FILE`), write down the
`backup key id` it prints, and split it among custodians (section 7.1)
**before** you rely on any backup.

## 3. Checking the backups without restoring

```
medivote backup verify --from /mnt/disk-a/medivote /mnt/disk-b/medivote \
    --trusted-signer SIGNER_PUBLIC_KEY \
    --key-file BACKUP_KEYFILE --key-password-file BACKUP_KEY_PASSWORD_FILE \
    --work-dir WORK_DIR
```

It reads every copy at every destination, decrypts it, and checks that it
is whole and signed by your signer.  **Exit status 0 and `failed: 0` is the
only good answer.**  It fails (status 1) and names the copy when:

| It says | It means |
|---|---|
| `the archive signature is not valid` | the copy was changed or is damaged (one flipped bit is enough) |
| `the archive is truncated` | part of the file is missing |
| `the object name does not match the signed archive stored under it` | another backup (for example an older one) was put under this name |
| `there is no copy of this backup here (another destination holds one)` | this destination lost the file, or the wrong drive is mounted |
| `is not an existing directory` | a destination is not there at all; nothing was checked |
| every copy fails, mentioning the backup key | you gave the wrong backup key |

`medivote backup list` with the same options shows the backups, newest
first, with each copy's verdict.

What this check cannot tell you:

* that the *newest* backup is there.  Storage that hides the newest backup
  at **every** destination passes the check.  Compare the newest name with
  the one you wrote down (step 4 of section 2).
* that the chain inside is complete and restorable on another machine.
  Only a restore does that (it re-checks every block).  Do a full restore
  drill (section 4, into a spare directory) before an election and after any
  change to the setup.

To repair a bad copy: copy the good file of the same name from the other
destination over it, then run `backup verify` again.  (The copy step is an
ordinary file copy; it was not part of the drills.)

## 4. Restoring a node

```
medivote backup restore --from /mnt/disk-a/medivote /mnt/disk-b/medivote \
    --trusted-signer SIGNER_PUBLIC_KEY \
    --key-file BACKUP_KEYFILE --key-password-file BACKUP_KEY_PASSWORD_FILE \
    --work-dir WORK_DIR \
    --into NEW_DATA_DIR --genesis GENESIS_FILE --min-height HEIGHT
```

1. `NEW_DATA_DIR` must not exist, or be empty.  Nothing is ever restored
   over existing data and there is no option to force it.
2. `HEIGHT` is the `chain height` you wrote down at the last backup.
   **Always give `--min-height`.**  Without it, storage that hides the newer
   backups can hand you an older state of the chain as if it were the
   newest; the command warns about this and cannot detect it.
3. The newest backup that passes every check is restored: decrypted,
   signature checked, and the whole chain verified against `GENESIS_FILE`.
   A copy that fails is passed over for the same backup at the next
   destination, then for the next older backup.  The output lists every
   copy that was passed over and why.
4. Read the output: `restored:` (which backup), `from:` (which
   destination), `chain height:` (**write this down, section 5 needs it**),
   `copies passed over:`.
5. To restore one particular backup add `--archive NAME`.
6. Optional check of the result:
   `medivote store verify NEW_DATA_DIR/blocks --genesis GENESIS_FILE`.

If it fails, the last line ends with `Nothing was restored: 'NEW_DATA_DIR'
is as it was before this command`.  That holds for every failure that was
tried, including a write that fails half way: the directory appears
complete, in one step, or not at all.

A `--from` directory that does not exist is left out with a warning and the
restore goes on with the others.

## 5. A restored validator does not sign: letting it sign again

**Read this before you do anything to a validator that says it is not
signing.**

A validator must never sign two different messages for the same height.
A restored validator has forgotten what it signed after the backup was
taken.  So a directory made by `backup restore` contains
`restore-marker.json`, and a validator started from it **follows the chain
and signs nothing**.  This is on purpose.  It costs nothing while the other
validators can decide blocks without it (with four equal validators: while
the other three run).

### 5.1 See it

```
medivote node status --url http://127.0.0.1:RPC_PORT
```

A restored validator answers with a line like

```
signing: BLOCKED: this validator was restored from a backup and signs nothing until the operator has said through which height it may have signed with 'medivote backup allow-signing' (medivote.backup.chain.allow_signing_after_restore) and the node was restarted
```

and a warning on standard error; with `--json` the same sentence is in
`signing_blocked`.  A healthy validator says `signing: not blocked`.  (The
sentence names the command, which is the one below, and the Python function
behind it, `medivote.backup.chain.allow_signing_after_restore`.)

### 5.2 Let it sign again

1. **Be sure the old validator process is dead and cannot come back**: its
   disk destroyed or wiped, or the machine off the network for good.  Two
   processes with one key is exactly the accident this section prevents,
   and no command can check it for you.
2. Ask the **other** validators how far the chain has got, each with
   `medivote node status --url http://THEIR_HOST:THEIR_RPC_PORT`.  Take the
   highest `height`.  Call it `T`.  Never use the restored node's own
   height or the height in the restore output.
3. Run, on the restored validator's machine:

   ```
   medivote backup allow-signing NEW_DATA_DIR --network-height T --restored-height H
   ```

   `H` is the `chain height` that `backup restore` printed for this
   directory (step 4 of section 4).  It is asked for so that the command
   cannot be run on the wrong directory.
4. Stop the node (Ctrl-C or SIGTERM) and start it again
   (`medivote node run NEW_DATA_DIR --password-file NODE_PASSWORD_FILE`).
   It reads the marker only when it starts.
5. `medivote node status` now says `this validator was restored from a
   backup and may have signed through height T+1: it follows the chain
   without signing and signs again from height T+2`.  When the chain has
   passed `T+1` it says `signing: not blocked`.  Done.

Why `T+1`: a validator starts on height `h` only after block `h-1` is
final, so before it died it cannot have signed anything above `T+1`.

The command cannot be done by accident.  It refuses, and changes nothing:

* without `--network-height` or without `--restored-height` (neither has a
  default);
* when `--restored-height` is not the height this directory was restored at;
* when `--network-height` is below that height;
* when `--network-height` *equals* that height, which is what you get by
  typing the restored copy's own height by mistake.  If the whole network
  really stopped at exactly the height of your backup, add
  `--network-stopped-at-restored-height`;
* on a directory that was not made by `backup restore`;
* when asked to **lower** a height that was already set.  A height that is
  too high only delays signing; one that is too low is the danger.  If you
  typed a number far too high, restore again into a new directory.

Restarting the node, however often, never unblocks it.  Do not delete
`restore-marker.json`: that removes the protection.

What the command cannot check is whether `T` is true.  If you give a
number lower than the height the network really reached, the validator can
sign a height twice.  Read `T` from the other validators, not from memory.

### 5.3 Other reasons a validator says it is not signing

The node gives these sentences too.  Each says in its own words when
signing resumes.  **They were not part of the drills**, and the code behind
them is not the backup code.

* `the sign guard record of this validator is missing although the node
  has blocks ...` or `... is an old copy ...`: the guard file was lost or
  put back from an old copy without a restore.  The sentence says from
  which height the node signs again by itself.  Find out how the file was
  lost before you trust the machine.
* a sentence about the consensus log having failed: look at the disk
  (space, errors), then restart the node.

If the chain itself has stopped (no validator's `height` rises), signing is
not the problem: fewer validators are running than a block needs.  With
four equal validators, three must run.

## 6. Recovery cases, step by step

### 6.1 A validator's machine or disk is lost

This is the drill that was run: a validator in a four-node network, backed
up while running, killed without warning, its data directory deleted.

1. Check the other validators still decide blocks (`node status` on two of
   them, twice; `height` rises).  If so there is no hurry.
2. Make sure the lost process cannot come back (section 5.2, step 1).
3. Get the backup key file.  If it was on the lost machine: section 7.2.
4. Restore (section 4) into the validator's data directory.
5. Start the node: `medivote node run DATA_DIR --password-file
   NODE_PASSWORD_FILE`.  It catches up from its peers and does not sign.
6. Do section 5.2.

The restored `config.json` has the old addresses, ports and peers.  On a
replacement machine with another address you must edit it, and the other
nodes' peer lists; that was not drilled.

### 6.2 The newest backup is old

Same steps.  The node fetches the blocks it lacks from its peers.  In the
drill the backup was about 25 blocks behind; a gap of thousands of blocks
(an hour or more of blocks) was **not** tried.  `H` in section 5.2 is the
old backup's height; `T` is still what the others say now.

### 6.3 A copy is damaged, missing, rolled back, or from another chain

You do nothing special: `backup restore` passes over a bad copy and uses
the next one, and tells you (section 4, step 3).  What was tried, one at a
time, against the stored copies:

| Damage | What restore did |
|---|---|
| one bit flipped | passed over it, restored the same backup from the other destination |
| file cut short | the same |
| file missing at one destination, or that destination empty or gone | restored from the other destination |
| an older backup put in place of the newest | passed over it (`object name does not match`), restored the real newest from the other destination |
| rubbish under a name that looks newest | passed over it |
| a backup of **another chain** (same backup key, same signer) | passed over it: it does not verify against your genesis file |
| the newest backup bad or hidden at **every** destination | with `--min-height`: refused, `rollback refused`, nothing restored.  Without it: the older backup is restored, with a warning |
| wrong backup key, or a signer you did not name | every copy fails; nothing restored |

If restore is refused with `rollback refused`: every copy of the backups at
or above your `--min-height` is bad or gone.  Your choices are an older
backup (run again with the lower height you accept; the node then fetches
the missing blocks from its peers) or a new node that fetches the whole
chain from its peers.  For a validator both end in section 5.

### 6.4 A write failed half way (disk full)

Messages contain `File too large` or `No space left on device`.

* During `backup create`: the last line says `No new backup was stored:
  every destination holds exactly what it held before`.  Free space in
  `WORK_DIR` and at the destinations, run it again.
* During `backup restore`: the last line says `could not write while
  restoring NAME from dest1, dest2 ...` and `Nothing was restored`.  An
  older, smaller backup is **not** restored in its place.  Free space in
  `WORK_DIR` and next to `NEW_DATA_DIR`, run the same command again.
  (`dest1` is the first `--from` directory, `dest2` the second.)  If the
  message names one source only and the file of that name there is far
  larger than your backups are, it is not one of yours: run the command
  again without that `--from` directory.

## 7. The backup key and its custodians

One 32-byte key encrypts every backup.  It exists as an encrypted key file
and as shares held by custodians; any `T` shares rebuild it and fewer say
nothing about it.

### 7.1 Split the key (first time)

```
medivote backup key-split --threshold 3 --shares 5 --out-dir SHARES_DIR \
    --key-file BACKUP_KEYFILE --key-password-file BACKUP_KEY_PASSWORD_FILE
```

It writes `SHARES_DIR/backup-key-share-1-of-5.txt` ... `-5-of-5.txt`.  Give
each file to one custodian (paper or an offline medium), then delete it
from this machine.  Write down the `backup key id` it prints next to each
share.  **Try a recovery once, now** (7.2), with three custodians.

Whoever runs the split sees the whole key on that machine.  Three
custodians together can read every backup.

### 7.2 Rebuild the key from shares

```
medivote backup key-recover SHARE_FILE SHARE_FILE SHARE_FILE \
    --out NEW_BACKUP_KEYFILE --password-file NEW_KEY_PASSWORD_FILE
```

1. Compare the `backup key id` it prints with the one you wrote down.
2. Use `NEW_BACKUP_KEYFILE` as `--key-file` from now on.

The rebuilt key is written only into the encrypted key file.  When it
fails, nothing is written and the message names a share by its position on
the command line, never by its content:

| It says | Do this |
|---|---|
| `too few shares: need 3, got 2` | bring one more custodian |
| `share 2 of 3: share checksum mismatch` | share 2 was mistyped or damaged; read it again |
| `share 2 of 3 is from a different split` | share 2 is from an older split or another key; bring the right one |
| `share 2 of 4 is wrong` | share 2 has a wrong value; leave it out |
| `at least one of them is wrong` (exactly the threshold given) | it cannot say which; bring one more share and run it again |

### 7.3 Add or replace a custodian

Shares cannot be changed one at a time.  Make a new split:

1. Have the key file (or rebuild it, 7.2).
2. Run `backup key-split` again (7.1) with the new numbers, into a new
   directory.  Hand out the new shares.
3. **Collect and destroy every old share.**  Old shares still rebuild the
   key among themselves; they do not mix with new ones (recovery says which
   share is from the other split).

If a share may be in the wrong hands, a new split is not enough: the old
shares still work.  Make a **new key** (`backup key-new`), split it, and use
it for backups from now on.  The old backups stay readable with the old
key; there is no command that re-encrypts them.  Keep the old key until the
old backups are no longer needed, then destroy both.

## 8. What this system does not do for you

You must arrange each of these yourself.

* **No off-site copies.**  A destination is a local directory.  Getting a
  copy to another building (a mounted remote drive, carrying a disk) is
  yours to set up.
* **No schedule.**  Nothing runs `backup create` or `backup verify` for
  you.  Use your system's scheduler, and remember the commands need the
  password files.
* **No alert.**  A failed backup or check is a non-zero exit status and a
  line on standard error, nothing more.  Wire both commands into whatever
  wakes you up.
* **No clean-up.**  No command deletes old backups; the destinations grow.
* **No re-encryption** of old backups under a new key (7.3).
* **Nothing outside the data directory is backed up**: not your key files,
  passwords, share files or genesis file (1.2), and no trustee's or voter's
  key.
* **A lost validator key cannot be replaced.**  The validators are fixed in
  the genesis document and no command changes them.  The backup holds the
  key file; if the node's password is lost too, that validator is gone for
  the life of the chain.
* **Nothing can tell that two machines run one validator key.**
* **A restore cannot know what the validator signed after the backup.**
  That is why section 5 asks you.

## 9. Which test ran what

All in `tests/integration/test_backup_drill.py`, run with
`python3 -m pytest tests/integration/test_backup_drill.py -m slow -p no:cacheprovider`.

| Section | Test |
|---|---|
| 2, 4, 5, 6.1, 6.2 | `test_a_validator_is_backed_up_while_running_killed_deleted_restored_and_signs_again_only_when_told` |
| 2 (a backup taken mid-block) | `test_a_backup_made_in_the_middle_of_a_block_restores_to_the_block_before_and_a_node_starts_from_it` |
| 3, 6.3 | `test_a_damaged_copy_is_refused_with_a_reason_and_the_other_destination_is_used`, `test_a_missing_copy_a_missing_destination_and_a_lying_destination_do_not_block_or_poison_a_restore`, `test_a_copy_from_another_chain_a_wrong_backup_key_and_an_unknown_signer_are_refused` |
| 1 | `test_what_a_backup_holds_exactly_and_what_it_does_not` |
| 6.4 | `test_a_write_error_half_way_leaves_the_old_state_or_the_new_one_and_says_which` |
| 7 | `test_the_backup_key_comes_back_from_exactly_the_threshold_of_custodians_and_is_never_on_disk_unencrypted` |

`tests/unit/test_review_backup.py` checks the same commands in one process,
including every refusal of `backup allow-signing`.
