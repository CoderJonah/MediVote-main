# MediVote 2 cryptographic protocol, as built

This is the specification of the cryptography in this tree.  Every detail
was taken from the code, not from a design document.  Where the code and
this document differ, the code is what runs: report the difference.

How it was checked: when this document was first written, the hashes,
contexts and verification equations in sections 4 to 15 were recomputed by
hand in a script (plain SHA-256, SHA-512, HKDF and AES-GCM calls, and the
group operations) and compared with what the modules produce.  The script
is not part of the repository, so that check cannot be repeated from this
tree.  The parts written since (the hash round of the key ceremony, the
ring seed, the proof of a share, the tie-break seed and section 19) were
taken from the code by reading it; `tests/unit/test_election_beacon.py`
asserts the bases and the seed of section 11.7.  This is a check that the
document matches the code.  It is not a security proof and not an audit:
nothing here has been reviewed by anyone outside the project.

Each section names its module.  Sections 2 to 15 describe library
functions.  Which transaction carries which message, who may send it and
in what order the chain accepts them is in
[`TRANSACTIONS.md`](TRANSACTIONS.md); section 19 says which checks the
chain adds.  Section 20 lists places where two modules, or a module and a
document, disagree.

The security claims that these constructions support, and their limits, are
in [`THREAT_MODEL.md`](THREAT_MODEL.md).

## 1. Notation

* `G` is the generator of the group, `N` its order, `P` the field prime.
* Scalars are integers modulo `N`.  Points are written with capital letters.
  `x * B` is scalar multiplication.
* `||` joins bytes.  `[a, b]` after a hash name lists its *parts* (see 4.1).
* `hex64` is 32 bytes as 64 lower-case hex digits.  `hex66` is 33 bytes.
* "Usable point" means a point that is not the point at infinity.

## 2. The group (`medivote/crypto/group.py`)

The group is secp256k1: the curve `y^2 = x^3 + 7` over the field of
`P = 2^256 - 2^32 - 977`, with the standard generator and prime order `N`.
The cofactor is 1, so every curve point other than infinity generates the
group, and decoding needs only an on-curve check.

**Point encoding.**  33 bytes, compressed SEC1: one byte `02` (y even) or
`03` (y odd), then `x` as 32 bytes big endian.  Decoding refuses any other
length or prefix, `x >= P`, and an `x` with no point on the curve.  The
point at infinity has no encoding: `to_bytes` raises for it and `from_bytes`
cannot produce it.  On the wire a point is `hex66`, lower case only.

**Scalar encoding.**  32 bytes big endian, value below `N`.  `N` or more is
refused, never reduced.  Zero is refused unless the caller allows it.  On
the wire a scalar is `hex64`, lower case only.

**Random scalars** come from `secrets.randbelow(N - 1) + 1`.

The arithmetic is pure Python and not constant time.

## 3. Canonical encoding (`medivote/codec.py`)

Every hash and signature over structured data is computed over canonical
JSON:

* Values are objects, arrays, strings, integers, `true`, `false`, `null`.
  Floats are forbidden.
* Integers lie in `[-(2^53 - 1), 2^53 - 1]`.  Larger numbers travel as hex
  strings.
* Object keys are non-empty printable ASCII strings, emitted in sorted
  order.  Duplicate keys are refused when decoding.
* No insignificant white space.  Strings are UTF-8.  Only the characters
  JSON requires to be escaped are escaped.  Lone surrogates are refused.
* Nesting depth is at most 32.
* String values are not Unicode-normalised.  Two spellings of one name are
  two values.

`canonical_loads` accepts only bytes that re-encode to themselves, so one
value has one byte string.

## 4. Hashing

### 4.1 Tagged hash (`codec.tagged_hash`)

```
tagged_hash(tag, [p1, p2, ...]) =
    SHA256( SHA256(tag) || SHA256(tag) || len(p1) || p1 || len(p2) || p2 || ... )
```

`tag` is UTF-8 text.  Each length is 8 bytes big endian.  Because every part
is length-prefixed, different splits of the same bytes give different
hashes.

`hash_obj(tag, obj) = tagged_hash(tag, [canonical_bytes(obj)])`.

### 4.2 Hash to scalar (`group.hash_to_scalar`)

```
seed = tagged_hash("medivote/h2s/" + tag, parts)
wide = SHA512( "medivote/h2s/expand" || seed )        (plain SHA-512, 64 bytes)
result = int(wide, big endian) mod N
```

### 4.3 Challenges and nonces (`medivote/crypto/sigma.py`)

```
challenge(tag, parts)            = hash_to_scalar("medivote/challenge/" + tag, parts)
derive_nonce(secret, tag, parts) = hash_to_scalar("medivote/nonce/" + tag,
                                       [ secret mod N as 32 bytes, 32 fresh random bytes ] + parts)
```

`derive_nonce` repeats with new random bytes if the result is zero.  The
rule every prover follows: everything the challenge will hash, other than
the commitments made from the nonce, is also given to `derive_nonce`.  Then
a random generator that repeats gives the same proof again, not a second
proof with the same nonce.

### 4.4 Hash to point (`group.hash_to_point`)

Try and increment:

```
for counter = 0, 1, 2, ...:
    digest = tagged_hash("medivote/h2c/" + tag, parts + [counter as 4 bytes big endian])
    x = int(digest, big endian)
    if x < P and x^3 + 7 is a square modulo P:
        return the point (x, y) with y the even square root
```

The construction is meant to give a point whose discrete logarithm nobody
knows; that rests on SHA-256 behaving like a random function.  The function
is variable time and is only given public input.

## 5. Role signatures (`medivote/crypto/sigs.py`)

Validators, administrators, the registrar and trustees sign with Ed25519
from the `cryptography` package.  What is signed is never the raw message:

```
signature = Ed25519.sign(key, tagged_hash("medivote/sig/" + tag, [message]))
```

`verify` refuses the small-order points as public keys before calling the
library (the module's notes count eight points in fourteen 32-byte
encodings; `tests/unit/test_review_crypto2.py` holds the tests the module
cites).  Voters do not use these keys.

## 6. Basic proofs (`medivote/crypto/sigma.py`)

A proof is a pair `(c, s)` of scalars.  Wire form: `{"c": hex64, "s": hex64}`.
Zero is a legal value for either.  The verifier recomputes the commitment
and compares challenges.  Verifiers return false and never raise.

### 6.1 Schnorr: knowledge of a discrete logarithm

* **Statement.**  `Y = x * B` for a base `B` (default `G`).
* **Prove.**
  `k = derive_nonce(x, "schnorr", [B, Y, context])`,
  `R = k * B`,
  `c = challenge("schnorr", [B, Y, R, context])`,
  `s = k + c * x mod N`.
* **Verify.**  `B` and `Y` usable, `0 <= c, s < N`, `context` is bytes.
  Compute `R' = s * B - c * Y`.  Reject if `R'` is infinity.  Accept iff
  `c == challenge("schnorr", [B, Y, R', context])`.

### 6.2 Chaum-Pedersen: equality of discrete logarithms

* **Statement.**  `Y1 = x * B1` and `Y2 = x * B2` for the same `x`.
* **Prove.**
  `k = derive_nonce(x, "dleq", [B1, Y1, B2, Y2, context])`,
  `R1 = k * B1`, `R2 = k * B2`,
  `c = challenge("dleq", [B1, Y1, B2, Y2, R1, R2, context])`,
  `s = k + c * x mod N`.
* **Verify.**  All four points usable, scalars in range.  Compute
  `R1' = s * B1 - c * Y1` and `R2' = s * B2 - c * Y2`.  Reject if either is
  infinity.  Accept iff
  `c == challenge("dleq", [B1, Y1, B2, Y2, R1', R2', context])`.

In both proofs a witness that is zero modulo `N` is refused by the prover.

## 7. Exponential ElGamal (`medivote/crypto/elgamal.py`, `dlog.py`)

A ciphertext of the integer `m` under the key `K` with randomness `r` is

```
a = r * G        b = m * G + r * K
```

Wire form: `{"a": hex66, "b": hex66}`.  Randomness that is zero modulo `N`
is refused.  Adding ciphertexts component-wise adds the messages and the
randomness.  A decoded ciphertext never has a component at infinity.  A sum
may; such a value cannot be encoded.

Decryption gives the point `m * G = b - x * a`.  `dlog.solve` recovers `m`
from it by baby-step giant-step when `0 <= m <= max_value`, with
`max_value <= 2^32`.  The search time depends on `m`, so it is only for
values that are about to be published.

## 8. Set-membership proof (`medivote/crypto/bitproof.py`)

"This ciphertext encrypts one of these values."  A disjunction of
Chaum-Pedersen proofs (Cramer, Damgard, Schoenmakers).

* **Statement.**  A key `K`, a ciphertext `(a, b)`, and a list of allowed
  values `v_0 .. v_{m-1}`: 1 to 16 integers, distinct modulo `N`.  For some
  `i` there is an `r` with `a = r * G` and `b - v_i * G = r * K`.
* **Statement bytes**, five parts:
  `[G, K, a, b, v_0 || v_1 || ... ]` with each `v` as 32 bytes, reduced
  modulo `N`, in list order.
* **Proof.**  One pair `(c_i, s_i)` per allowed value, in list order.  Wire
  form: `{"c": [hex64, ...], "s": [hex64, ...]}`.  Zero is legal.
* **Verify.**  `K`, `a` and `b` usable.  The number of pairs equals the
  number of allowed values.  For every branch compute

  ```
  T1_i = s_i * G - c_i * a
  T2_i = s_i * K - c_i * (b - v_i * G)
  ```

  Reject if any of them is infinity.  Accept iff

  ```
  c_0 + c_1 + ... + c_{m-1}  ==  challenge("bitproof/set-membership",
        statement parts + [ T1_0 || T2_0 || T1_1 || T2_1 || ... , context ])   (mod N)
  ```

* **Prove**, with the true value at position `t` and encryption randomness
  `r`:
  * true branch: `k = derive_nonce(r, "bitproof/set-membership/nonce",
    statement + [context])`, `T1_t = k * G`, `T2_t = k * K`;
  * every other branch `i`: `c_i` and `s_i` come from `derive_nonce` with the
    tags `.../sim-challenge` and `.../sim-response` over
    `statement + [i as 4 bytes, context]`, and `T1_i`, `T2_i` are computed
    as the verifier does;
  * then `c_t = c - sum(other c_i)` and `s_t = k + c_t * r`.

The proof is bound to the key, both ciphertext components, the allowed list
in its order, and the context.  It does not verify for a rerandomised
ciphertext.

A bit proof is this proof with the allowed list `(0, 1)`.

## 9. Linkable ring signature and key image (`medivote/crypto/ring.py`)

LSAG (Liu, Wei, Wong 2004), per link tag.

* **Ring.**  An ordered list `P_0 .. P_{n-1}` of 1 to 1024 distinct usable
  points.  (The election layer narrows this: see 13.3.)
* **Ring digest.**  `tagged_hash("medivote/ring/digest", [P_0, ..., P_{n-1}])`,
  one part per member, in ring order.
* **Link base.**  `H = hash_to_point("ring/link", [link_tag])`.  It depends
  only on the link tag.
* **Key image.**  `I = x * H` for the secret key `x`.  The same key under the
  same link tag always gives the same image, whichever ring it is in.
* **Statement**, four parts hashed into every challenge:
  `[ring digest, link_tag, I, message]`.
* **Step.**  From a challenge `c` at member `i` with response `s_i`:

  ```
  L_i = s_i * G + c * P_i
  R_i = s_i * H + c * I
  next c = challenge("lsag", statement + [L_i, R_i])
  ```

  A step is unusable if `L_i` or `R_i` is infinity or the next challenge is
  zero.
* **Signature.**  `(I, c_0, s_0 .. s_{n-1})`.  Wire form:
  `{"c0": hex64, "key_image": hex66, "s": [hex64, ...]}`.
* **Verify.**  `I` usable; `c_0` and every `s_i` in `[1, N - 1]`; exactly one
  response per member.  Start with `c = c_0`, take the step for
  `i = 0 .. n-1`, reject on an unusable step, and accept iff the final `c`
  equals `c_0`.
* **Sign**, for the signer at position `p`:
  `k = derive_nonce(x, "lsag", statement + [attempt])`,
  first challenge from `L = k * G`, `R = k * H`.  Walk from `p + 1` round to
  `p`.  Every other member's response is
  `derive_nonce(x, "lsag/sim-response", statement + [attempt, i])`.
  Close with `s_p = k - c_p * x mod N`.  `attempt` and `i` are 4 bytes big
  endian.  If anything comes out zero, start again with the next attempt
  number.

The verifier does not check that the image is new.  The caller keeps the set
of images per link tag; for elections the chain does
(`medivote/election/handlers.py`).  The nullifier is the pair (link tag, 33-byte image)
and nothing else.

## 10. Sealed box (`medivote/crypto/kem.py`)

Public-key encryption that anyone can check without being able to read.

**Seal** `plaintext` (at most 65,536 bytes) to the key `K` under `context`:

```
r      = derive_nonce(random scalar, "kem/ephemeral", [K, context, plaintext])
         or, when the sealer passes secret hedge bytes (a ballot does, section 14):
         derive_nonce(hash_to_scalar("kem/hedge", hedge), "kem/ephemeral/hedged",
                      [K, context, plaintext])
R      = r * G                                  (the ephemeral point)
S      = r * K                                  (the shared point)
salt   = tagged_hash("medivote/kem/salt", [R, K, context])
key    = HKDF-SHA256(ikm = S as 33 bytes, salt = salt, info = "medivote/kem/key", 32 bytes)
aad    = tagged_hash("medivote/kem/aad", [R, K, context])
ct     = AES-256-GCM(key, nonce = 12 zero bytes, plaintext, aad)     (tag included)
proof  = Schnorr proof of r for R = r * G,
         with context tagged_hash("medivote/kem/pok", [K, context, ct])
```

Wire form: `{"ct": hex, "ephemeral": hex66, "proof": {"c": ..., "s": ...}}`.

The nonce is fixed because each key encrypts once: the key depends on a
fresh `r` and is salted with `(R, K, context)`.

**Public check** (`verify_box`): `K` and `R` usable, the ciphertext between
16 and 65,552 bytes, and the Schnorr proof valid under that context.  The
check cannot tell whether the ciphertext decrypts.

**Open.**  With the recipient's secret `k`: `S = k * R`.  With a shared
point from elsewhere: `open_with_shared_point(K, S, box, context)`.  Both
verify the box first, derive the key as above and decrypt.  A failed tag is
an error, not a result.

The proof makes the box non-malleable: reusing `R` with another ciphertext,
recipient or context needs `r`.  AES-GCM does not commit to its key, so
whoever opens a box for others must use a shared point that is *proven*
correct.  Sections 11.4 and 12 are the two places that do.

**Padding** (`pad`, `unpad`): 2 bytes big-endian length, the data, then zero
bytes up to the fixed size.  Unpadding is strict.

## 11. Key ceremony (`medivote/crypto/threshold.py`, `medivote/protocol/dkg.py`)

Joint-Feldman distributed key generation for trustees `1 .. n` with
threshold `t`, with a hash round in front.  All messages are public.  Shares
travel in sealed boxes.

Trustee `j`'s transport key `T_j` is `transport_keys[j - 1]`; in an election
that is `trustees[j - 1].transport_key` of the definition.

### 11.1 Commit

Trustee `i` picks a polynomial `f_i` of degree `t - 1` with non-zero
coefficients `a_0 .. a_{t-1}` and publishes a commitment:

```
C_k = a_k * G                  for k = 0 .. t-1
ceremony context = tagged_hash("medivote/dkg/ceremony", [election_id])
pok context      = tagged_hash("medivote/threshold/dkg-pok",
                       [ceremony context, bytes(t, n, i), C_0, ..., C_{t-1}])
proof            = Schnorr proof of a_0 for C_0 with the pok context
```

Wire form: `{"coefficients": [hex66, ...], "index": i, "proof": {...}}`.

**Check** (`dkg.verify_commitment_msg`): `1 <= i <= n`, exactly `t`
coefficients, all usable, and the proof.  The proof of knowledge is what
stops a late dealer from publishing `X - sum(other C_0)` and owning the key.

**The hash round** (`dkg.commitment_hash`, `dkg.verify_commitment_opening`).
Before any commitment is published, every trustee publishes

```
commitment hash = tagged_hash("medivote/dkg/commitment-hash",
                      [election_id, salt (32 bytes), canonical JSON of the commitment])
```

and later the commitment together with the salt.  A commitment is accepted
only when all `n` hashes are on the chain and it opens its trustee's hash.
So every polynomial is fixed before anybody has seen anybody else's.

### 11.2 Share

Trustee `i` publishes one message with a sealed box for every other trustee
`j`, in index order with `i` left out (`n - 1` boxes):

```
plaintext = f_i(j) as 32 bytes big endian
context   = tagged_hash("medivote/dkg/share", [election_id, bytes(i, j)])
box       = seal(T_j, plaintext, context)             (ciphertext is exactly 48 bytes)
```

Wire form: `{"boxes": [...], "dealer": i}`.

**Check** (`dkg.verify_shares_msg`): the dealer is a trustee, there are
exactly `n - 1` boxes of 48 ciphertext bytes, and every box passes
`verify_box` for its recipient's key and its slot's context.  Nobody but the
recipient can check what a box contains.

### 11.3 Check, and complain

Trustee `j` opens each box addressed to it and accepts the share `v` iff the
plaintext is 32 bytes, `v < N`, and the Feldman check holds:

```
v * G == C_0 + j * C_1 + j^2 * C_2 + ... + j^(t-1) * C_{t-1}       (dealer i's commitment)
```

For a box that does not decrypt, or whose content fails that test, trustee
`j` publishes a complaint that opens the box to everyone:

```
shared = t_j * R                     (t_j: transport secret; R: the box's ephemeral point)
proof  = Chaum-Pedersen proof that log_G(T_j) == log_R(shared),
         with context tagged_hash("medivote/dkg/complaint",
                          [election_id, bytes(i, j), box ciphertext])
```

Wire form: `{"complainer": j, "dealer": i, "proof": {...}, "shared": hex66}`.

A trustee refuses to complain about a box that fails `verify_box` for its
own key and slot: revealing the shared point of a copied box would decrypt
someone else's share.

### 11.4 Judging a complaint (`dkg.judge_complaint`)

From public data alone:

* **rejected** (`None`): the indices are not two different trustees, the
  messages given are not that dealer's accepted commitment and shares
  message, or the Chaum-Pedersen proof fails;
* **`"dealer"`**: the proven shared point does not open the box, or opens
  something that is not the committed share;
* **`"complainer"`**: the box holds the right share.  The complaint has made
  that share public.

Either verdict ends the ceremony.  There is no disqualification and no
second attempt under the same election id.

### 11.5 Result (`dkg.ceremony_result`)

With one accepted commitment from every trustee and no complaint:

```
election key          K   = sum over dealers i of C_{i,0}
joint coefficient     A_k = sum over dealers i of C_{i,k}
verification key      V_j = A_0 + j * A_1 + ... + j^(t-1) * A_{t-1}
trustee j's share     s_j = sum over dealers i of f_i(j)  mod N        (so V_j = s_j * G)
```

A ceremony whose joint coefficient, verification key or final share is the
identity or zero is refused.  `ceremony_result` takes the election id and
re-checks every commitment's proof of knowledge.

**Known limits** (from `dkg.py`): one complaint or one silent trustee stops
the ceremony.  The hash round stops a trustee from choosing its polynomial
after seeing the others'; it does not stop the last trustee to reveal from
staying silent once it knows what the key would be.

### 11.6 A trustee's private state

`TrusteeSession.export_secret()` returns the polynomial, the commitment's
proof and, once known, the final share, as one byte string bound to the
election, the seat and the transport keys
(`tagged_hash("medivote/dkg/session", ...)`).  It does not contain the
transport secret.  It is meant to be stored with the keystore
(`medivote/crypto/keystore.py`: scrypt and AES-256-GCM).

### 11.7 Values the trustees make together (`medivote/protocol/beacon.py`)

For a public base `B` that is hashed to the curve, trustee `i` publishes
`D_i = s_i * B` with a Chaum-Pedersen proof that `D_i` has the same discrete
logarithm to `B` as its verification key `V_i` has to `G`
(`threshold.partial_decrypt`, with the context
`tagged_hash("medivote/beacon/context", [purpose, election_id, B])`).  Any
`t` proven points combine to `x * B` for the election secret `x`.

```
ring seed:      B    = hash_to_point("election/ring-seed-base", [election_id, roll digest])
                seed = tagged_hash("medivote/election/ring-seed", [election_id, x * B])
proof of share: B    = hash_to_point("election/share-proof-base", [election_id])
```

The ring seed needs `t` trustees and exists only after the roll is sealed
(section 13.3).  The proof of a share is what a trustee publishes at the end
of the ceremony; the election key is used only when all `n` have done so.
A threshold of colluding trustees can compute the ring seed for any roll
before it is sealed.

## 12. Decryption batches (`medivote/protocol/decryption.py`)

After the election closes, each trustee multiplies an ordered list of public
points (the *bases*) by its share and proves all the products with one
proof.

* In `encrypted_ranking` mode the bases are the ephemeral points of the
  ballots' sealed boxes, one per ballot.
* In `pairwise` mode the bases are the `a` components of the summed
  ciphertexts, one per pair of candidates.

The chain fixes the order of the bases when the election closes
(`medivote/election/handlers.py`).  Position 0 is the tie-break base
(section 17); in `encrypted_ranking` mode ballot `k` is position `k + 1`,
and in `pairwise` mode the totals follow in the order of the pairs.

**A batch** from trustee `j` covers the bases `B_0 .. B_{m-1}` at positions
`first .. first + m - 1`, with `1 <= m <= 512`:

```
D_k     = s_j * B_k
context = tagged_hash("medivote/decryption/context",
              [election_id, byte(j), first as 8 bytes big endian])
seed    = tagged_hash("medivote/decryption/statement",
              [context, V_j, m as 4 bytes, B_0, ..., B_{m-1}, D_0, ..., D_{m-1}])
rho_k   = challenge("decryption/batch-coefficient", [seed, k as 4 bytes, attempt as 4 bytes])
          (attempt counts up from 0 until rho_k is not zero)
B*      = sum of rho_k * B_k          D* = sum of rho_k * D_k
proof   = Chaum-Pedersen proof that log_G(V_j) == log_{B*}(D*),
          with context tagged_hash("medivote/decryption/proof", [context, seed])
```

Wire form: `{"first_position": int, "points": [hex66, ...], "proof": {...},
"trustee": j}`.

**Verify** (`verify_batch`): recompute `seed`, the `rho_k`, `B*` and `D*`
from the chain's bases and the batch's points, and check the proof against
the verification key of trustee `batch.trustee`.  The key must be looked up
from the index inside the batch.

**Combine** (`combine`): take the `t` trustees with the lowest indices among
those given.  With Lagrange coefficients `lambda_i` for evaluation at zero
over that set, the result for each base is

```
x * B_k = sum of lambda_i * D_{i,k}
```

`combine` verifies nothing.  A wrong point or a lower threshold gives an
unrelated point and no error.

**Opening.**

* A ranked ballot: `ballot.open_ranked_ballot(config, K, ballot, x * R)`
  opens the box with the combined point (section 14).
* A pairwise total `(a, b)`: the message point is `b - x * a` and
  `dlog.solve` turns it into the count.  `elgamal.decrypt` takes a whole
  secret key, so the caller subtracts and calls `dlog.solve` itself; the
  chain does this when it counts (`medivote/election/handlers.py`).

`medivote/crypto/threshold.py` also has `partial_decrypt`, `verify_partial`
and `combine_partials`: one Chaum-Pedersen proof per point, with context
`tagged_hash("medivote/threshold/partial", [context, byte(index)])`.  The
ring seed and the proof of a share use them (section 11.7); the decryption
of ballots and totals uses batches.  A partial decryption and a batch of
one are different formats with different proofs.

## 13. Election definition and voter roll

### 13.1 Election id (`medivote/protocol/election.py`)

```
election_id = hash_obj("medivote/election/id", definition)       (32 bytes)
```

The definition is the object with exactly the keys `allow_truncation`,
`ballot_mode`, `candidates`, `chain_id`, `closes_at_ms`, `nonce`,
`opens_at_ms`, `registrar`, `ring_size`, `tally_rule`, `threshold`, `title`,
`trustees`.  Each trustee is `{"name", "sign_key", "transport_key"}`.  The
id therefore commits to the chain, the candidates and their order, the mode,
the rule, the window, the registrar, the trustees in order with their
transport keys, the threshold and the ring size.  The 16-byte nonce keeps
two otherwise equal elections apart.

Limits: 2 to 64 candidates; 1 to 32 trustees; `ring_size` 2 to 256; mode
`pairwise` allows at most 10 candidates, no truncation, and only the rules
that can be counted from the pairwise matrix: `ranked_pairs`, `schulze`,
`minimax`, `copeland` and `borda`.  The default rule `condorcet_irv` and
`irv` need the rankings and are refused in `pairwise` mode.

### 13.2 Proof of possession (`medivote/protocol/roll.py`)

A roll entry is a voter's public key `Q = x * G` with a Schnorr proof of
`x` (base `G`) under the context

```
tagged_hash("medivote/roll/possession", [election_id])
```

Wire form: `{"proof": {...}, "public": hex66}`.  The proof is useless in
another election.

### 13.3 Ring assignment (`roll.assign_rings`)

Input: the election id, the set of at least two distinct roll keys, the
election's `ring_size`, and a 32-byte seed.

```
roll digest = tagged_hash("medivote/roll/digest", [distinct key encodings, sorted])
order key   = tagged_hash("medivote/roll/order/seeded", [election_id, roll digest, seed, key encoding])
```

1. Sort the keys by order key (ties, which need a hash collision, by
   encoding).
2. Cut the sorted list into consecutive runs of `ring_size` keys.
3. If there is more than one run and the last has fewer than
   `max(2, ceil(ring_size / 2))` keys, append it to the run before it.
4. Inside each run, sort the keys by encoding.  Each run is a ring; its
   index is its position.

The result depends only on the election id, the set of keys, the ring size
and the seed.  Every key is in exactly one ring.  Ring sizes are between
`max(2, ceil(ring_size / 2))` and `ring_size + max(2, ceil(ring_size / 2)) - 1`
when the roll has at least `ring_size` keys; a smaller roll is one ring.  The
largest possible ring has 383 members.  A roll in which two keys share an
x-coordinate (a key and its negation) is refused.

Ballot verifiers accept a ring of 2 up to that maximum for the election's
`ring_size`, and a signature with exactly one response per member.

**The seed.**  On the chain the seed is the trustees' ring seed of section
11.7, made from the digest of the sealed roll.  Nobody with fewer than `t`
trustee shares can compute it before the roll is sealed, so neither the
registrar nor whoever registers the last key can try rolls until the rings
suit them (`tests/unit/test_election_hardening.py`).  A threshold of
trustees working with the registrar can.

`assign_rings` without a seed still exists and uses the order key
`tagged_hash("medivote/roll/order", [election_id, roll digest, key
encoding])`.  That form can be steered by whoever fixes the last key of the
roll: one new key regroups everyone.  The chain never uses it.

## 14. Ballot format `encrypted_ranking` (`medivote/protocol/ballot.py`)

For an election with `n` candidates, election id `E`, election key `K`, and
a voter with secret `x` in ring number `q`:

```
I         = x * hash_to_point("ring/link", [E])                    (key image; link tag = E)
plaintext = pad(ranking as one byte per candidate, most preferred first; to n + 2 bytes)
context   = tagged_hash("medivote/ballot/context", [E, I])
box       = seal(K, plaintext, context, hedge = tagged_hash("medivote/ballot/ranked/hedge",
                                                        [x as 32 bytes, context]))
                                                                   (ciphertext: n + 18 bytes)
digest    = hash_obj("medivote/ballot/ranked/digest",
                {"box": box, "election_id": hex(E), "ring_index": q})
signature = LSAG signature on digest, ring q, link tag E
```

Wire form: `{"box": {...}, "election_id": hex64, "ring_index": int,
"signature": {...}}`.

**What each part binds.**

| Part | Bound to | By |
|---|---|---|
| Box | the election key | the box's proof of knowledge hashes the recipient |
| Box | this election and this voter's key image | the box context |
| Box, election id, ring index | each other and the signer | the signed digest |
| Key image | this election only | link tag = election id |

A box copied into another voter's ballot has another key image in its
context and does not verify.

**Verify** (`verify_ranked_ballot`), in this order: the definition is a
valid `encrypted_ranking` election and the ballot names its id; the ring
index is an integer in `[0, 2^40 - 1]`; the ring has a legal size; the
ciphertext has exactly `n + 18` bytes; `verify_box(K, box, context)`; the
ring signature over the digest.

**Not checked there**, and left to the caller: that the key image is new;
that the ring passed in is the election's ring number `ring_index`.  The
plaintext cannot be checked before it is opened.

**Open** (`open_ranked_ballot`): decrypt with the proven shared point,
unpad, and accept the ranking iff every entry is a distinct candidate index
and, unless the election allows truncation, all `n` are present.  Anything
else is a spoiled ballot, not an error.  Every ballot of an election has the
same ciphertext length, whether complete, truncated or blank.

## 15. Ballot format `pairwise` (`medivote/protocol/pairwise.py`)

For `n` candidates (at most 10), with pairs `(i, j)`, `i < j`, in
lexicographic order and triples `(i, j, k)`, `i < j < k`, in lexicographic
order:

```
x_ij       = 1 if the voter ranks i above j, else 0
ct_ij      = ElGamal encryption of x_ij under K with randomness r_ij that is hedged
             with the voter's secret (`pairwise.encryption_hedges`,
             `elgamal.hedged_randomness`; not spelled out here)
bit proof  = set-membership proof that ct_ij holds 0 or 1,
             context tagged_hash("medivote/pairwise/bit",    [E, I, bytes(i, j)])
triple proof = set-membership proof that ct_ij + ct_jk - ct_ik holds 0 or 1,
             context tagged_hash("medivote/pairwise/triple", [E, I, bytes(i, j, k)])
             (witness: x_ij + x_jk - x_ik and r_ij + r_jk - r_ik)
digest     = hash_obj("medivote/pairwise/digest",
                 {"bit_proofs", "ciphertexts", "election_id", "ring_index", "triple_proofs"})
signature  = LSAG signature on digest, ring q, link tag E
```

`I` is the key image as in section 14.  Wire form: the digest's object plus
`"signature"`.  There are `n(n-1)/2` ciphertexts and bit proofs and
`n(n-1)(n-2)/6` triple proofs: 45 and 120 for ten candidates.

**Why the triples.**  Of the eight values of three bits, `x_ij + x_jk - x_ik`
is outside `{0, 1}` for exactly the two cyclic patterns.  Bits with no
cyclic triple are the pairwise bits of exactly one strict ranking.  A ballot
that verifies therefore encodes one complete ranking.

**What each proof context binds.**  The election, the casting ballot's key
image, and the position (which pair, or which triple; the two kinds use
different tags).  The statement of each proof also hashes the election key
and both ciphertext components.  Copying another voter's ciphertexts and
proofs into a ballot with a different key image fails, and making new proofs
needs the encryption randomness.

**Verify** (`verify_pairwise_ballot`), in this order: definition and id;
counts and shapes of all lists; ring size; the ring signature over the
digest; every triple proof, with the combined ciphertext recomputed by the
verifier; every bit proof.  A combined ciphertext with a component at
infinity is refused.  The signature is checked first so that only a roll
member can make a verifier spend time on the proofs.

**Not checked there**: the same two things as in section 14.

**Adding up** (`add_ballots`): the component-wise sum of all ballots'
ciphertexts, one total per pair.  It refuses two ballots with the same key
image.  It does not verify ballots.  Decrypting total `(i, j)` gives the
number of ballots that rank `i` above `j`.  `matrix_from_totals` builds the
pairwise matrix: `M[i][j] = total`, `M[j][i] = ballots - total`, and refuses
totals that complete rankings could not produce.

Honest trustees are only ever asked for the totals.  Each ballot's own
ciphertexts remain on the public record under the same key; see section 16.

## 16. What each ballot kind reveals

Both kinds are public objects.  Anyone who can read the chain sees the
following.

| | `encrypted_ranking` | `pairwise` |
|---|---|---|
| In the clear on every ballot | election id, ring index, key image, the sealed box (same length for every ballot of the election), the ring signature | election id, ring index, key image, one ciphertext and one proof per pair, one proof per triple, the ring signature |
| Who cast it | one member of the named ring; not which one | the same |
| That two ballots come from one key | yes, in the same election: the key image repeats | the same |
| The ranking, before decryption | hidden from anyone with fewer than `threshold` trustee shares | the same |
| The ranking, after an honest tally | **public, ballot by ballot**: the tally opens every box.  It stays unlinked to a name, but it stays attached to its ring and key image | not opened: honest trustees decrypt only the per-pair totals |
| The result data | every ranking, so every rule and the full pairwise matrix | the pairwise matrix: for each pair, how many ballots rank one above the other |
| What a colluding threshold of trustees can read | every ballot, at any time, also before the election closes | **also every ballot**: each ballot's ciphertexts are under the same key, and a threshold can decrypt them one ballot at a time.  This was tried by hand when the document was first written.  `tests/unit/test_review_protocol.py` shows the same for a ranked ballot; a test that does it for a `pairwise` ballot was not found |
| What the voter can prove to someone else | how they voted, by handing over the secret key (the key image then identifies the ballot) | the same, or by revealing the encryption randomness |

Three things follow for both kinds:

* "Only totals are decrypted" in `pairwise` mode is a rule that honest
  trustees follow.  The cryptography does not enforce it.
* Published rankings in `encrypted_ranking` mode can identify a voter in
  ways that cryptography cannot prevent: a ring whose members all rank the
  same way reveals each member's vote, and an unusual complete ranking can
  serve as a mark that the voter agreed on with someone beforehand.
* The pairwise totals of a very small election reveal more than they seem
  to.  With one ballot, the totals are the ballot.

## 17. Counting rules, and a decision the owner must make

The counting rules are in `medivote/tally/`.  They are pure functions on
integers.  The entry point is

```
tally(rule, n_candidates, rankings=... or pairwise=..., tie_seed=...)
```

and the rules are `condorcet_irv` (the default, `DEFAULT_RULE`), `irv`,
`ranked_pairs`, `schulze`, `minimax`, `copeland` and `borda`.
[`TALLY_RULES.md`](TALLY_RULES.md) is the specification: which variant of
each rule is implemented, how truncated ballots count, and how ties are
broken.  This section only records what the protocol layer needs from it.

* The rule is a field of the election definition and is therefore hashed
  into the election id (13.1).
* `condorcet_irv` and `irv` need the rankings.  Given only a pairwise matrix
  they raise an error, which is why they cannot be used with `pairwise`
  ballots.  The other five rules are counted from the matrix.
* Every result (`TallyResult`) carries the pairwise matrix and
  `condorcet_winner`, and, when the rankings were given, `irv_winner` and
  `winners_agree`.
* Every call needs a tie-break seed, and an empty seed is refused unless the
  caller passes `allow_unseeded=True`.  On the chain the seed is

  ```
  base     = hash_to_point("election/tie-break-base", [election_id, ballot digest])
  tie seed = tagged_hash("medivote/election/tie-seed", [election_id, x * base])
  ```

  where the ballot digest is a running hash of every accepted ballot
  (`medivote/election/handlers.py`), so the base is fixed only when the
  ballot box closes.  `x * base` is position 0 of the decryption (section
  12).  A threshold of trustees can compute it before the count.
* The chain calls `tally()` with the election's rule in the block that
  completes the decryption.  An election definition has no default rule:
  every definition names one.

### The open question

The owner of the project has to decide which candidate an election should
elect when two reasonable readings of "ranked choice" disagree.

* The **median voter theorem** points to the **Condorcet winner**, the
  candidate who beats every other candidate head to head.  The theorem has
  conditions: the candidates can be placed on one line so that every
  voter's ranking is single peaked on that line, and the number of voters
  is odd (or ties are otherwise excluded).  Then the favourite of the
  median voter is the Condorcet winner.  Real ballots need not be single
  peaked, and then there may be no Condorcet winner at all.
* **"Ranked choice voting"**, as the term is commonly used, means **instant
  runoff**: eliminate the candidate with the fewest first choices, transfer
  those ballots, repeat.

They can elect different candidates from the same ballots.  An example, run
through `tally()` for this document: 101 ballots over candidates A, B, C.

```
36 ballots  A > B > C
34 ballots  C > B > A
31 ballots  B > A > C
```

* Head to head, B beats A by 65 to 36 and beats C by 67 to 34.  B is the
  Condorcet winner.  The ballots are single peaked on the line A, B, C, and
  the median voter's favourite is B.
* Instant runoff eliminates B first (31 first choices against 36 and 34).
  B's ballots go to A, and A wins by 67 to 34.
* `tally("condorcet_irv", ...)` returned B as the winner, with
  `irv_winner` A and `winners_agree` false.  `tally("irv", ...)` returned A.

What the code does today:

* The rule the code names as its default (`DEFAULT_RULE`) is
  `condorcet_irv`: elect the Condorcet winner if there is one, otherwise the
  instant-runoff winner.  Every election definition still has to name its
  rule.
* The rule is switchable per election, among the seven rules above.
* Whichever rule is chosen, the result reports both winners when the
  rankings are available, so a disagreement is visible.

What is left to decide, and is not a question the code can answer:

1. Whether the named default should stay the Condorcet winner, or be plain
   instant runoff because that is what "ranked choice voting" usually
   means.
2. Whether an election that announces "ranked choice voting" may use
   `condorcet_irv` at all without saying so in plain words on the ballot.
3. That `pairwise` ballots, the mode that opens no individual ranking, can
   use neither `condorcet_irv` nor `irv`.  Choosing instant runoff means
   choosing `encrypted_ranking` ballots, where every ranking is published.

## 18. Tags in use

Tagged-hash tags (`codec.tagged_hash`) used by the cryptography above:

```
medivote/election/id            medivote/roll/possession       medivote/roll/digest
medivote/roll/order             medivote/roll/order/seeded     medivote/ring/digest
medivote/ballot/context         medivote/ballot/ranked/digest  medivote/ballot/ranked/hedge
medivote/pairwise/bit           medivote/pairwise/triple       medivote/pairwise/digest
medivote/pairwise/hedge         medivote/kem/salt              medivote/kem/aad
medivote/kem/pok                medivote/threshold/dkg-pok     medivote/threshold/partial
medivote/dkg/ceremony           medivote/dkg/share             medivote/dkg/complaint
medivote/dkg/session            medivote/dkg/commitment-hash   medivote/dkg/commitment-salt
medivote/beacon/context         medivote/election/ring-seed    medivote/election/tie-seed
medivote/election/ballot-digest medivote/decryption/context    medivote/decryption/statement
medivote/decryption/proof       medivote/keystore/aad          medivote/tally/tie
```

`tests/unit/test_docs.py` checks that every tag in this block is in the
code.

Challenge tags (prefixed with `medivote/challenge/`, then hashed through
4.2): `schnorr`, `dleq`, `bitproof/set-membership`, `lsag`,
`decryption/batch-coefficient`.

Nonce tags (prefixed with `medivote/nonce/`): `schnorr`, `dleq`,
`bitproof/set-membership/nonce`, `.../sim-challenge`, `.../sim-response`,
`lsag`, `lsag/sim-response`, `kem/ephemeral`, `kem/ephemeral/hedged`,
`elgamal/randomness`.  The hedges are hashed to a scalar under `kem/hedge`
and `elgamal/hedge`.

Hash-to-point tags (prefixed with `medivote/h2c/`): `ring/link`,
`election/ring-seed-base`, `election/share-proof-base`,
`election/tie-break-base`.

Signature tags are prefixed with `medivote/sig/`.

The Merkle tree (`medivote/crypto/merkle.py`) uses `medivote/merkle/leaf`,
`medivote/merkle/node`, `medivote/merkle/root` and `medivote/merkle/empty`.
The chain, the block store and the backups have tags of their own, which
this document does not list; they are defined in their modules.

## 19. What the chain adds, and what is not built

Sections 9, 11, 12, 14 and 15 leave checks to the caller.  For an election
on the chain the caller is `medivote/election/handlers.py`, and
[`TRANSACTIONS.md`](TRANSACTIONS.md) is its specification.  It keeps the set
of used key images, looks every ring up by its index, takes one message per
trustee and step, enforces the voting window, and fixes which bases may be
decrypted and when.

Not built:

* **Recovery of a key ceremony.**  A complaint or a silent trustee fails the
  election; there is no disqualification and no second attempt under the
  same election id.
* **Re-voting, and any defence against coercion.**
* **The trustee side in JavaScript.**  `web/js/medivote/` ports what a voter
  needs (sections 2 to 10, the election id, the roll and rings, both ballot
  formats, the key file).  It has no key ceremony and no decryption.

## 20. Where modules or documents disagree

Found while writing this document.  None was changed; they are for the
owners of those files.

1. **Trustee limits.**  `protocol/election.py` allows 1 to 32 trustees.
   `crypto/threshold.py`, `protocol/dkg.py` and `protocol/decryption.py`
   accept trustee indices up to 255.  Harmless for a valid election, but the
   lower layers do not enforce the election's limit.
2. **Election id length.**  An election id is exactly 32 bytes
   (`election.py`, `roll.py`, `ballot.py`).  `dkg.py` and `decryption.py`
   accept any id of 1 to 128 bytes.
3. **Ring size limits.**  `crypto/ring.py` allows rings of 1 to 1024.  The
   election layer allows a `ring_size` of 2 to 256 and rings of 2 to 383
   members.  A ring of one is valid for `ring.verify` and gives no
   anonymity; only the election layer refuses it.
4. **Related roll keys.**  Settled: `roll.assign_rings` refuses a roll in
   which two keys share an x coordinate, and the chain refuses a key whose
   negation is already on the roll.
5. **"Every hash is a tagged hash."**  `ARCHITECTURE.md` section 7 said so.
   Exceptions in the code: the SHA-512 expansion in `hash_to_scalar`, the
   HKDF calls in `kem.py` and the backup archive, scrypt in the keystore,
   and the plain SHA-256 file digests of the backup archive.  The
   architecture document now says "every protocol hash".
6. **Two decryption-share formats.**  `threshold.partial_decrypt` and
   `decryption.make_batch` (section 12).  The ring seed uses the first; the
   tie-break seed is decrypted with the second, as position 0.
7. **A stale sentence.**  `backup/chain.py` says a restore does not check
   `state_root` because "there is no state machine to run yet".  A state
   machine exists (`chain/app.py`, `election/handlers.py`).  The behaviour
   is unchanged: a restore does not re-execute transactions.  A node that
   starts on the restored directory compares the state it rebuilds with the
   `state_root` of the stored blocks (`chain/driver.py`, "Restart").
8. Settled: the `medivote` command that `pyproject.toml` declares exists
   (`medivote/cli/`).
9. Settled: `roll.py` now says that whoever fixes the last key of an
   unseeded roll chooses the rings, and the chain uses the seeded form
   (13.3).
10. **The named default rule and `pairwise` ballots.**  `election.py` has
    `DEFAULT_TALLY_RULE` (`condorcet_irv`) and refuses that same rule in
    `pairwise` mode.  No definition gets a rule without naming one, so this
    is consistent, but easy to miss.
