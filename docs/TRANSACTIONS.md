# Election transactions

This is the reference for the election state machine in `medivote/election/`:
every transaction type, who may sign it, its exact payload, every reason it
is rejected, the state it writes, the phases of an election, how the
tie-break seed is derived, the read-only views, the limits and the costs.
It describes the code as built.  Where the two disagree, that is a bug.

Every rule here is enforced by every node from the public state alone.
Clients, including the builders in `medivote/election/txs.py`, are untrusted.

## 1. Installing

```python
from medivote.election import install
install(app)          # app: medivote.chain.app.ChainApp
```

`install(app)` registers one handler for each of the nine transaction types
below and one end-of-block hook (`medivote.election.end_block`).  Every node
of a chain must call it before it executes anything.  Nothing else needs
setting up: the handlers read the administrators and the chain id from the
genesis document.

A block's transactions are executed in order with the block's time, then the
hook runs once with the same time.  "Block time" below always means
`header.time_ms` of the block the transaction is in (for
`ChainApp.check_tx`, the time it is told).

## 2. Conventions

* Bytes are lower-case hex.  A point is 66 hex digits (33-byte compressed
  secp256k1), a scalar or a hash 64, an Ed25519 key 64.
* An election is named by its id: 32 bytes, `ElectionConfig.election_id`, a
  hash of the whole definition, chain id included.
* Every payload is an object with **exactly** the keys listed.  A missing or
  extra key, a wrong type, or `true`/`false` where an integer is expected
  makes the transaction invalid.  Nested objects are decoded by the strict
  `from_obj` of their class in `medivote/protocol` or `medivote/crypto`.
* A handler rejects by raising `ValidationError` with a short message.  A
  rejected transaction changes nothing.
* **Envelope checks** come first, for every type (`medivote/chain/app.py`):
  the transaction is for this chain, is at most `max_tx_bytes`, has a known
  type, and a signed type carries a valid Ed25519 signature while
  `ballot_cast` carries no signer at all.
* **Common rejections** of every type except `election_create`:
  `malformed <type> payload`; `election_id must be 64 lower-case hex digits`;
  `unknown election`.
* Trustee `i` (1-based) is `config.trustees[i - 1]`; a transaction is "signed
  by trustee `i`" when its signer is that trustee's `sign_key`.  A signer
  that is no trustee gets `the signer is not a trustee of this election`.

## 3. Phases

The state stores one of four statuses; two more are derived from the time.

| Status | Stored | Meaning |
|---|---|---|
| `setup` | yes | Created.  Key ceremony and roll in progress or done. |
| `ready` | derived | Stored `setup`, ceremony complete, roll sealed, block time before `opens_at_ms`. |
| `open` | derived | Stored `setup`, ready, `opens_at_ms <= block time < closes_at_ms`.  Ballots are accepted. |
| `closed` | yes | Voting is over, the decryption bases are fixed, decryption shares are accepted. |
| `tallied` | yes, final | The result is in the state. |
| `failed` | yes, final | Aborted; `meta.failure` says why. |

"Ready" means: all `n` trustees have sent `dkg_ready` (the election key
exists) **and** the roll is sealed.

What moves an election from one status to the next:

| From | To | Cause |
|---|---|---|
| (nothing) | `setup` | `election_create` accepted. |
| `setup` | `failed` | `dkg_complaint` accepted (either verdict). |
| `setup` | `failed` | Hook of the first block with time `>= opens_at_ms` finds the election not ready (`failure.reason = "not_ready"`). |
| `setup` | `ready`, `open` | Nothing is written: the ceremony completes, the roll is sealed, time passes. |
| `setup` (open) | `closed` | Hook of the first block with time `>= closes_at_ms`, at least one ballot accepted.  Fixes the decryption bases. |
| `setup` (open) | `tallied` | Same hook, no ballot accepted: finishes at once with an empty result. |
| `closed` | `tallied` | Hook of the block after whose transactions every decryption position has been combined. |
| `closed` | `failed` | That hook cannot make a tally from the combined values (`"tally_failed"`), or hits an unreadable state (`"internal_error"`). |

Consequences worth knowing:

* Everything of the ceremony and the roll must be in blocks with time
  `< opens_at_ms`.  There is no extension.
* In the block that closes an election its ballots are already refused (their
  time check fails) and decryption shares are not yet accepted (the status
  is written by the hook, after the transactions).  Shares go into the next
  block.
* One block with a time past both `opens_at_ms` and `closes_at_ms` closes a
  ready election directly.
* `tallied` and `failed` are final.  No transaction of that election is
  accepted again and no later block changes any of its keys.
* No robustness is attempted in the key ceremony: a trustee who never shows
  up means the election fails at `opens_at_ms`, and any judged complaint,
  true or false, aborts it.  The administrator creates a new election (a new
  `nonce` gives a new id).  Likewise, if fewer than `threshold` trustees ever
  publish decryption shares the election stays `closed`.

`queries.get_status(view, election_id, time_ms)` returns the status a
transaction in a block with that time would find.  Before the hook has
written `closed` or `failed` down it already answers `closed` or `failed`
from the time alone; `stored_status` in the views is what the state records.

## 4. Transaction types

`E/` stands for the election's state prefix, `election/<election id hex>/`.
Rejections are listed in the order they are checked, after the envelope and
common ones.

### 4.1 `election_create`

Signed by a key in `genesis.admins`.

```json
{"config": {"allow_truncation": true, "ballot_mode": "encrypted_ranking",
            "candidates": ["A", "B"], "chain_id": "...", "closes_at_ms": 0,
            "nonce": "<32 hex>", "opens_at_ms": 0, "registrar": "<64 hex>",
            "ring_size": 16, "tally_rule": "condorcet_irv", "threshold": 2,
            "title": "...",
            "trustees": [{"name": "...", "sign_key": "<64 hex>", "transport_key": "<66 hex>"}]}}
```

`config` is `ElectionConfig.to_obj()`; `medivote/protocol/election.py` has
its rules (2 to 64 candidates, at most 10 in `pairwise` mode; 1 to 32
trustees with distinct keys; `1 <= threshold <= n`; `2 <= ring_size <= 256`;
`opens_at_ms < closes_at_ms`; a 16-byte nonce).

Rejected when:

* `malformed election_create payload`
* `only an administrator may create an election`
* the definition does not decode or breaks one of its rules (`malformed election definition`, or the rule's own message)
* `the election is defined for another chain` (`config.chain_id` is not this chain's)
* `an election must open after the block that creates it` (`opens_at_ms <= block time`)
* `this election already exists` (this is also what stops a replay)
* `at most 64 elections may be in progress at once`

Writes `E/config`, `E/meta`, `index/election/<id>`, `index/active/<id>`.

### 4.2 `dkg_commit`

Signed by trustee `i`.  Its Feldman commitment for the key ceremony.

```json
{"commitment": {"coefficients": ["<66 hex>", "..."], "index": 1,
                "proof": {"c": "<64 hex>", "s": "<64 hex>"}},
 "election_id": "<64 hex>"}
```

`commitment` is `DkgCommitment.to_obj()`: exactly `threshold` coefficients.

Rejected when:

* `the signer is not a trustee of this election`
* `the election is closed|tallied|failed` (stored status is not `setup`)
* `the setup phase ended at the election's opening time` (block time `>= opens_at_ms`)
* `the key ceremony is already complete`
* `malformed DKG commitment: ...`
* `a trustee may only publish its own commitment` (`commitment.index` is not the signer's index)
* `this trustee has already published a commitment`
* `the DKG commitment does not verify` (`verify_commitment_msg`: wrong number of coefficients, or a proof of knowledge not made for this election, these parameters and this index)

Writes `E/dkg/commit/<ii>`, `E/meta`.

### 4.3 `dkg_shares`

Signed by trustee `i`.  One sealed share for every other trustee.

```json
{"election_id": "<64 hex>",
 "shares": {"boxes": [{"ct": "<96 hex>", "ephemeral": "<66 hex>",
                       "proof": {"c": "<64 hex>", "s": "<64 hex>"}}],
            "dealer": 1}}
```

`shares` is `DkgShares.to_obj()`: `n - 1` boxes, for the recipients in index
order with the dealer left out.

Rejected when:

* not a trustee; not `setup`; setup phase ended; ceremony already complete (as in 4.2)
* the message does not decode (`malformed DKG shares message`, ...)
* `a trustee may only publish its own shares` (`shares.dealer` is not the signer's index)
* `the trustee must publish its commitment before its shares`
* `this trustee has already published its shares`
* `the DKG shares message does not verify` (`verify_shares_msg`: a box missing, of the wrong size, or not made for its recipient's transport key and its (election, dealer, recipient) slot)

The chain cannot check that a box *contains* the right share.  Only the
recipient can, and complains if it does not.

Writes `E/dkg/shares/<ii>`, `E/meta`.

### 4.4 `dkg_complaint`

Signed by trustee `i`, the complainer.  It reveals the shared point of the box
dealer `d` sealed to `i`, with a proof, so that everyone can open that box.

```json
{"complaint": {"complainer": 2, "dealer": 1,
               "proof": {"c": "<64 hex>", "s": "<64 hex>"}, "shared": "<66 hex>"},
 "election_id": "<64 hex>"}
```

`complaint` is `DkgComplaint.to_obj()` (`protocol.dkg.make_complaint`).

Rejected when:

* not a trustee; not `setup`; setup phase ended; ceremony already complete
* the complaint does not decode (`malformed DKG complaint`, `a trustee cannot complain about itself`, ...)
* `a trustee may only complain in its own name`
* `this trustee has already declared its shares good` (it sent `dkg_ready`)
* `that dealer has not published a commitment and shares to complain about`
* `the complaint cannot be judged` (`judge_complaint` returns `None`: the proof of the shared point fails)

An accepted complaint always aborts the election: status `failed` with
`failure = {"reason": "dkg_complaint", "verdict": "dealer" | "complainer",
"dealer": d, "complainer": i}`.  Verdict `dealer`: the box does not hold the
share the dealer committed to.  Verdict `complainer`: it does, the complaint
was false (and has made that share public).

Writes `E/dkg/complaint`, `E/meta`; deletes `index/active/<id>`.

### 4.5 `dkg_ready`

Signed by trustee `i`: "the shares sealed to me verify against the commitments".

```json
{"election_id": "<64 hex>"}
```

Rejected when:

* not a trustee; not `setup`; setup phase ended; ceremony already complete
* `every trustee's commitment and shares must be on the chain first` (all `n` of each)
* `this trustee has already declared its shares good`
* the commitments do not form a ceremony (`ceremony_result`, which is called with the election id and so checks every proof of knowledge again)

When the `n`-th trustee is ready the chain computes
`ceremony_result(threshold, n, commitments, election_id=election_id)` and
stores the election key and the `n` verification keys.

Writes `E/dkg/ready/<ii>` (the height), `E/meta`; the last one also `E/key`.

### 4.6 `roll_add`

Signed by the election's `registrar`.  1 to 200 voter keys, each with a proof
of possession made for this election.

```json
{"election_id": "<64 hex>",
 "entries": [{"proof": {"c": "<64 hex>", "s": "<64 hex>"}, "public": "<66 hex>"}]}
```

Each entry is `RollEntry.to_obj()` (`VoterKey.registration(election_id)`).

Rejected when:

* `the signer is not the registrar of this election`
* not `setup`; setup phase ended
* `the roll is sealed`
* `a roll_add carries between 1 and 200 entries`
* `a roll holds at most 20000 keys`
* `malformed roll entry`
* `a key is already on the roll` (on the chain, or twice in this transaction)
* `the negation of a key is already on the roll` (same x-coordinate: `P` and `-P` never both register, on the chain or within one transaction)
* `a proof of possession does not verify`

All entries are accepted or none.  The duplicate checks run before any proof.

Writes `E/roll/<x hex64>` for each key, `E/meta`.

### 4.7 `roll_seal`

Signed by the registrar.  It names the roll it believes it is sealing.

```json
{"count": 5, "digest": "<64 hex>", "election_id": "<64 hex>"}
```

`digest` is `protocol.roll.roll_digest` of the keys, `count` their number
(`roll_json` returns both).

Rejected when:

* not the registrar; not `setup`; setup phase ended
* `the roll is already sealed`
* `the roll digest must be 64 lower-case hex digits`
* `the count does not match the roll on the chain`
* `a roll needs at least 2 voters`
* `the digest does not match the roll on the chain`

The chain stores the rings from `assign_rings(election_id, keys, ring_size)`.
A ring has at least 2 and at most `protocol.roll.max_ring_members(ring_size)`
members (383 for the largest ring size, 256; 3 for the smallest, 2): a short
last run joins the ring before it.

Writes `E/ring/<8 digits>` for each ring, `E/rings`, `E/meta`.

### 4.8 `ballot_cast`

**Unsigned**: a transaction with a signer is refused by the envelope.  The
ballot authenticates itself with its ring signature.

```json
{"ballot": {"...": "..."}, "election_id": "<64 hex>"}
```

`ballot` in an `encrypted_ranking` election is `RankedBallot.to_obj()`:

```json
{"box": {"ct": "<hex>", "ephemeral": "<66 hex>", "proof": {"c": "<64 hex>", "s": "<64 hex>"}},
 "election_id": "<64 hex>", "ring_index": 0,
 "signature": {"c0": "<64 hex>", "key_image": "<66 hex>", "s": ["<64 hex>", "..."]}}
```

and in a `pairwise` election `PairwiseBallot.to_obj()`:

```json
{"bit_proofs": [{"c": ["<64 hex>", "<64 hex>"], "s": ["<64 hex>", "<64 hex>"]}],
 "ciphertexts": [{"a": "<66 hex>", "b": "<66 hex>"}],
 "election_id": "<64 hex>", "ring_index": 0,
 "triple_proofs": [{"c": ["...", "..."], "s": ["...", "..."]}],
 "signature": {"c0": "<64 hex>", "key_image": "<66 hex>", "s": ["<64 hex>", "..."]}}
```

with one ciphertext and one bit proof per pair of candidates and one triple
proof per triple.

Checked in order of cost.  Nothing expensive runs before the cheap checks:

1. Shape: `malformed ballot_cast payload`; `election_id must be ...`; `malformed ballot` (not an object); `unknown election`.
2. Status: `the election is not open` (stored status is not `setup`, or the ceremony is not complete, or the roll is not sealed); `the election is not open at this block time` (not `opens_at_ms <= block time < closes_at_ms`).
3. Ring: `the ballot names a ring the election does not have`.
4. Nullifier: `malformed key image`; `this key has already voted`.
5. Strict decoding: `malformed ranked ballot` / `malformed pairwise ballot`, `the ballot is for another election`, `the ballot ciphertext has the wrong size for this election`, `a ballot of this election has exactly N ciphertexts`, a signature for a ring size the election cannot have.
6. Cryptography: `the ballot does not verify` (`verify_ranked_ballot` or `verify_pairwise_ballot` against the stored ring `ring_index` and the election key).
7. `pairwise` only: `the ballot would make a pairwise total with a component at infinity`.

Rules behind these:

* **The nullifier is the pair (election id, key image) and nothing else.**
  The election id is the ring signature's link tag.  The used-image record
  is keyed by the 33-byte image alone: not by the ring index, the signature
  bytes or the transaction id.  The first valid ballot of a key counts.
  There is no re-voting.
* **Replay.**  The transaction is unsigned, so anyone can submit the same
  bytes again or re-wrap the ballot.  All of that is decided by the
  nullifier.  A ballot names its election inside what its signature covers,
  the election id covers the chain id, and an election can only be created
  on the chain its definition names: a ballot cannot be replayed in another
  election or on another chain.
* **Copying.**  Every proof in a ballot (the box's proof in
  `encrypted_ranking` mode, every bit and triple proof in `pairwise` mode)
  is bound to the ballot's key image, so another voter cannot put a copy of
  somebody's vote under a signature of their own.
* **Totals.**  In `pairwise` mode the chain keeps the running homomorphic
  sum of every accepted ballot's ciphertexts.  A sum whose first component
  is the point at infinity has no decryption base; it is an error, never "a
  total of zero" (a sum whose second component is at infinity is refused
  with it: neither has an encoding).  Only voters who chose their randomness
  together can produce one; the ballot that would complete it is refused,
  the ballots before it stand.

Writes `E/ballot/<8 digits>`, `E/ballot_tx/<8 digits>` (this transaction's
`tx_id`), `E/image/<key image hex>`, `E/meta` (count and running digest);
in `encrypted_ranking` mode appends the ballot's `box.ephemeral` to
`E/bases/<chunk>`, in `pairwise` mode rewrites `E/totals`.

### 4.9 `decrypt_share`

Signed by trustee `i`.  Its shares for a contiguous range of decryption
positions, with one batch proof.

```json
{"batch": {"first_position": 0, "points": ["<66 hex>", "..."],
           "proof": {"c": "<64 hex>", "s": "<64 hex>"}, "trustee": 1},
 "election_id": "<64 hex>"}
```

`batch` is `DecryptionBatch.to_obj()` (`protocol.decryption.make_batch` over
the bases at `first_position ..`): 1 to 512 points.

Rejected when:

* `the signer is not a trustee of this election`
* `decryption shares are accepted only while the election is closed` (stored status is not `closed`)
* the batch does not decode (`malformed decryption batch`, `a decryption batch has between 1 and 512 points`, ...)
* `a trustee may only publish its own decryption shares` (`batch.trustee` is not the signer's index)
* `the batch covers positions the election does not have`
* `this trustee has already covered one of these positions` (this is also what stops a replay)
* `the decryption batch does not verify` (`verify_batch` against trustee `i`'s verification key and the stored bases)

A trustee may split its positions over batches as it likes, but covers each
position once.  For each position the **first `threshold` batches in chain
order** decide: when the `threshold`-th arrives, the handler combines the
shares for that position and, in `encrypted_ranking` mode, opens that ballot
(`open_ranked_ballot`; a ballot that does not decode is recorded as spoiled).
Later shares for a decided position are stored but not used.

Writes `E/batch/<8 digits>`, `E/cover/<ii>/<chunk>`, `E/dec/<chunk>`, `E/meta`.

## 5. The end-of-block hook

For every election listed under `index/active/` (not yet `tallied` or
`failed`), with the block's time:

* stored `setup`, time `>= opens_at_ms`, not ready: `failed`,
  `failure = {"reason": "not_ready", "dkg_complete": bool, "roll_sealed": bool}`.
* stored `setup`, ready, time `>= closes_at_ms`: no ballots, then `tallied`
  with the empty result (section 7); otherwise `closed`, and the decryption
  bases are fixed (section 6).
* stored `closed`, every position combined: compute and store the result,
  `tallied`.

The hook never raises.  Each election is advanced on a fork of the state; if
anything goes wrong the fork is dropped and that election alone is marked
`failed`: `{"reason": "tally_failed", "detail": "<at most 200 characters>"}`
when the combined values do not make a tally (a pairwise total that is not a
number in `[0, ballots]`, a matrix complete rankings cannot produce), or
`{"reason": "internal_error", "detail": "<exception class>"}` for a state the
handlers would never write.

Writes `E/meta`, `E/bases/*`, `E/result`; deletes `index/active/<id>` when the
election is finished.

## 6. Decryption bases and the tie-break seed

When an election closes it has `positions` decryption bases, stored in chunks
of 512 under `E/bases/<chunk>`:

* position 0: the **tie-break base** (below);
* `encrypted_ranking`: position `k + 1` is `box.ephemeral` of ballot `k`, so
  `positions = ballots + 1`;
* `pairwise`: position `p + 1` is the `a` component of the running total of
  pair `p` in `protocol.pairwise.pairs(n)` order, so
  `positions = n(n-1)/2 + 1`.

The seed that breaks ties in the count is derived in four steps.
`tagged_hash` and `hash_to_point` are those of `medivote/codec.py` and
`medivote/crypto/group.py`; the tags are constants in `schema.py`.

1. **Ballot digest.**  `d_0 = tagged_hash("medivote/election/ballot-digest", election_id)`
   and, for accepted ballot `k` in chain order,
   `d_(k+1) = tagged_hash("medivote/election/ballot-digest", d_k, canonical_bytes(ballot_k.to_obj()))`.
   The current value is `meta.ballot_digest`.
2. **Tie-break base.**  At closing,
   `H = hash_to_point("election/tie-break-base", election_id, d_final)`.
   Nobody knows its discrete logarithm, and it is not fixed until the ballot
   box is.
3. **Shared point.**  `S = x * H` for the election secret key `x`, combined
   from the first `threshold` trustees' verified shares of position 0, exactly
   like any other position.
4. **Seed.**  `tie_seed = tagged_hash("medivote/election/tie-seed", election_id, S)`
   with `S` as its 33-byte compressed encoding.

Fewer than `threshold` trustees cannot compute `S`, so nobody below the
threshold can predict the seed, and no voter can steer it: the last ballot
changes `H`, not what `x * H` will be.  The helpers
`medivote.election.tie_break_base(election_id, ballot_digest)` and
`tie_seed_from(election_id, shared)` compute steps 2 and 4.

## 7. The result

`E/result`, once `tallied`:

| Field | Meaning |
|---|---|
| `winner` | Winning candidate's index, or `null` when no counted ballot ranks anyone (none cast, all blank or all spoiled). |
| `tally` | The full `TallyResult.to_obj()` of `tally(rule, n, rankings=... or pairwise=..., tie_seed=...)`; `null` when no ballot was cast. |
| `pairwise` | The pairwise matrix. |
| `condorcet_winner` | The Condorcet winner, or `null`. |
| `irv_winner` | The instant-runoff winner; `null` in `pairwise` mode, where no ranking is ever opened. |
| `winners_differ` | `true` when both exist and are different candidates. |
| `ballots`, `spoiled`, `counted` | Accepted ballots, those that did not open to an acceptable ranking, and the difference. |
| `tie_seed` | The seed in hex; `null` when no ballot was cast. |
| `mode`, `rule` | The election's ballot mode and tally rule. |
| `note` | `null`, or `"no ballots were cast"`. |

In `encrypted_ranking` mode the count runs on the opened rankings of the
ballots that are not spoiled; in `pairwise` mode on the matrix decoded from
the decrypted totals (`matrix_from_totals`).

## 8. State layout

Everything of one election is under `E/ = election/<election id hex>/`.
Values are canonical JSON and small.

| Key | Value |
|---|---|
| `E/config` | `ElectionConfig.to_obj()` |
| `E/meta` | The mutable record (below) |
| `E/dkg/commit/<ii>` | Trustee `ii`'s `DkgCommitment` |
| `E/dkg/shares/<ii>` | Trustee `ii`'s `DkgShares` |
| `E/dkg/ready/<ii>` | Height at which trustee `ii` sent `dkg_ready` |
| `E/dkg/complaint` | The complaint that aborted the ceremony |
| `E/key` | `{"election_key": hex, "verification_keys": [hex, ...]}` |
| `E/roll/<x hex64>` | A roll key (hex66), under its x-coordinate |
| `E/rings` | The ring sizes, once sealed |
| `E/ring/<8 digits>` | One ring: its members (hex66), in the sealed order |
| `E/ballot/<8 digits>` | An accepted ballot, as its `to_obj()` |
| `E/ballot_tx/<8 digits>` | `tx_id` (hex) of the transaction that carried it |
| `E/image/<hex66>` | A used key image, with the index of its ballot |
| `E/totals` | `pairwise`: the running totals, `[{"a": hex, "b": hex}, ...]` |
| `E/bases/<6 digits>` | Decryption bases, 512 positions per chunk |
| `E/batch/<8 digits>` | An accepted `DecryptionBatch`, in chain order |
| `E/cover/<ii>/<6 digits>` | A string of `0`/`1`: the positions of a chunk trustee `ii` has covered |
| `E/dec/<6 digits>` | Per chunk: `used` (batch numbers per position), `combined` (hex or `null`), `opened` (ranking, `false` for spoiled, or `null`) |
| `E/result` | The result |
| `index/election/<id hex>` | Every election: the height it was created at |
| `index/active/<id hex>` | Elections the hook still has to look at |

`<ii>` is the trustee index as two digits.  The largest values are a ring
(at most 383 keys, 26 KB), a chunk of bases (512 points, 35 KB) and a chunk's
`E/dec` record.

`E/meta` holds `status`, `failure`, `created_height`, `created_time_ms`,
`closed_height`, `finished_height`, `dkg_commits`, `dkg_shares`, `dkg_ready`,
`dkg_complete`, `roll_count`, `roll_sealed`, `roll_digest`, `ring_count`,
`ballots`, `ballot_digest`, `positions`, `combined`, `batches`.

Other code should not read these keys directly: use the queries.

## 9. Reading the state

All of these take a `StateView` (`app.state`, or a `State`) and write nothing.
For an election the state does not have, the views and getters return
`None`, counts return 0 and sequences are empty (`elections_json` returns an
empty list for a chain without elections).

### 9.1 JSON-ready views

Importable from `medivote.election`.  They return only `dict`, `list`, `str`,
`int`, `bool` and `None`: ready for `json.dumps` or `canonical_bytes`.

| Function | Returns |
|---|---|
| `elections_json(view, time_ms)` | A list, oldest first, of `{election_id, title, ballot_mode, tally_rule, opens_at_ms, closes_at_ms, created_height, ballot_count, status, stored_status}`. |
| `election_json(view, election_id, time_ms)` | `{election_id, config, status, stored_status, failure, election_key, ceremony_complete, roll_count, roll_sealed, ring_sizes, ballot_count, decryption: {combined, positions}, created_height, closed_height, finished_height, result}`.  The same as `queries.summary`. |
| `ceremony_json(view, election_id)` | `{election_id, threshold, complete, election_key, commitments, shares, ready, complaint, failure, trustees}`; each trustee `{index, name, sign_key, transport_key, commitment, shares, ready, ready_height, verification_key}`, with the stored `DkgCommitment` and `DkgShares` objects or `null`. |
| `roll_json(view, election_id, *, include_keys=True)` | `{election_id, count, sealed, digest, ring_size, ring_sizes, keys, rings}`.  `keys` in x-coordinate order; `rings[i]` the members of ring `i`; `digest` and `count` are what `roll_seal` must carry. |
| `ring_json(view, election_id, index)` | `{election_id, index, members}`. |
| `ballots_json(view, election_id, start=0, limit=100)` | `{election_id, ballot_mode, count, digest, start, ballots}`; each ballot `{index, tx_id, key_image, ring_index, ballot}` in chain order. |
| `decryption_json(view, election_id, start=0, limit=100)` | `{election_id, status, threshold, positions, combined, batch_count, start, batches}`; each batch `{sequence, trustee, first_position, count, batch}` in chain order. |
| `decryption_positions_json(view, election_id, first=0, limit=512)` | `{election_id, threshold, positions, first, items}`; each item `{position, base, used, combined, opened}`. |
| `result_json(view, election_id)` | `{election_id, status, failure, closed_height, finished_height, result}`. |

The election id is the 32 bytes; `parse_election_id(text)` turns the 64 hex
digits of a URL or a command line into them and raises `ValidationError` for
anything else.  `limit` is at most 512; page until
`start + len(items) == count`.  `status`
in the first two is the status at `time_ms`: pass the time of the last block
(`app.last_time_ms`).  A bad `time_ms`, `start` or `limit` raises
`ValidationError`.

### 9.2 Typed getters

In `medivote.election.queries`, returning the protocol's own objects:
`list_elections`, `get_config`, `get_meta`, `get_status`, `get_election_key`,
`get_verification_keys`, `ring_sizes`, `ring_count`, `get_ring`, `get_rings`,
`roll_count`, `get_roll`, `ballot_count`, `get_ballot`, `iter_ballots`,
`get_ballot_tx_id`, `key_image_used`, `ballot_index_of`,
`get_dkg_transcript`, `get_decryption_bases`, `get_decryption_batches`,
`decryption_progress`, `get_result`, `summary`.

### 9.3 Builders

`medivote.election.txs` returns a ready `Tx` for every type:
`election_create(config, admin_key)`,
`dkg_commit(chain_id, election_id, commitment, trustee_key)`,
`dkg_shares(chain_id, election_id, shares, trustee_key)`,
`dkg_complaint(chain_id, election_id, complaint, trustee_key)`,
`dkg_ready(chain_id, election_id, trustee_key)`,
`roll_add(chain_id, election_id, entries, registrar_key)`,
`roll_seal(chain_id, election_id, digest, count, registrar_key)`,
`ballot_cast(chain_id, ballot)`,
`decrypt_share(chain_id, election_id, batch, trustee_key)`.

## 10. Limits

| Limit | Value | Where |
|---|---|---|
| Entries in one `roll_add` | 200 | `schema.MAX_ROLL_ADD` |
| Keys on a roll, so ballots in an election | 20,000 | `schema.MAX_ROLL_KEYS` |
| Elections neither `tallied` nor `failed` at once | 64 | `schema.MAX_ACTIVE_ELECTIONS` |
| Decryption positions per batch and per state chunk | 512 | `schema.CHUNK` |
| Characters of a failure detail | 200 | `schema.MAX_REASON_CHARS` |
| Items in one page of a view | 512 (default 100) | `queries.MAX_PAGE` |
| Trustees, ring size, candidates | 1 to 32; 2 to 256; 2 to 64 (10 in `pairwise`) | `protocol/election.py` |

An election that stays `closed` because its trustees never decrypt keeps one
of the 64 places.

## 11. Cost

Measured on the shared build machine with the pure-Python curve arithmetic
(about 1.2 ms per scalar multiplication); read them as orders of magnitude.

| Step | Cost |
|---|---|
| `ballot_cast`, `encrypted_ranking`, ring of 256 | 0.45 s (18 KB); a 383-member ring about 0.65 s |
| `ballot_cast`, `pairwise`, 10 candidates | 0.45 s (54 KB) |
| `ballot_cast` refused by a cheap check (status, ring, used key image) | 0.1 ms |
| `roll_add`, 200 entries | 0.3 s |
| `roll_seal` | 0.1 ms per key to decode it: about 2.5 s for 20,000 keys, once per election |
| `decrypt_share` below the threshold | 0.7 ms per position: 0.35 s for 512 |
| `decrypt_share` that reaches the threshold | adds, per position, one `threshold`-term multiplication and (ranked) opening one ballot: about 1 s for 512 positions at threshold 2, an estimated 10 s at threshold 32 |
| Hook, ordinary block | a few state reads per unfinished election (at most 64) |
| Hook, the block that tallies | the count itself, plus in `pairwise` mode at most 45 small discrete logarithms; 0.15 s for 60 ranked ballots including the block's own transaction |

**Worst case of one block.**  The handlers bound the work per transaction,
not per block.  A block full of valid ballots costs (number of ballots) x
(the figures above), and the number is bounded only by the genesis
parameters: with the defaults (4 MiB, 2000 transactions) that is about 230
ballots for 256-member rings, roughly 100 s of verification, far above the
2 s block interval.  A chain that expects such elections should lower
`max_block_bytes` or `max_txs_per_block`, or have its proposer stop filling
a block by time.  The other worst case left in is the `decrypt_share` that
brings 512 positions to a high threshold at once (the 10 s above); trustees
can keep it small by sending smaller batches, but the chain does not make
them.

## 12. Differences from the architecture document

`docs/ARCHITECTURE.md` section 5 writes `dkg_share`; the type on the chain is
`dkg_shares`.  There is a fifth ceremony transaction, `dkg_ready`, and any
judged complaint aborts the election, not only a valid one.
