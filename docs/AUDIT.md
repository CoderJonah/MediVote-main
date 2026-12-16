# Auditing an election

Anyone can re-check a finished election from the chain's public record.
Nothing secret is needed, and nothing a node says has to be believed: the
audit takes one file exported from the blocks, and the genesis document.

    medivote audit export --store DIR --genesis FILE --election ID --out FILE
    medivote audit verify FILE --genesis FILE [--json]

`audit verify` prints every check with `pass`, `FAIL` or `skip` and the
reason, and exits 0 only when every check passed.

## How to run it

1. Get the **genesis document** of the chain from somewhere you trust (the
   election authority's published copy, not the node you are checking).
   Everything else is checked against it.
2. Get the blocks.  `audit export` reads a block store directory (a node's
   `blocks` directory or a copy of it; it is opened read-only and nothing
   in it is created, locked or repaired) and writes the transcript.  A
   program can use `medivote.election.export.export_election(pairs,
   genesis, election_id)` with any iterable of `(block, commit)` from
   height 1, for instance blocks fetched over HTTP.
3. Run `audit verify` on the file.  It can be run on another machine, by
   someone else, with another copy of the genesis document.

In a program: `medivote.audit.audit_chain(ChainTranscript.decode(data),
genesis_bytes)` returns a `ChainAuditReport` and never raises.

Exit status of `audit verify`: 0 for verdict `verified`; 1 for `failed`
(a check failed on its own evidence) and for `incomplete` (nothing failed
but something could not be checked, for instance the election is not
finished).  The checks are printed in both cases.

An election that **failed** (the ceremony, the ring seed or the decryption
missed its deadline, a trustee complained, the election opened before it
was ready) verifies when the chain recorded exactly that failure at exactly
that block: the report says `election: failed (<reason>)` and
`outcome.status` says "failed for reason X ... correctly".

## The transcript file (version 2)

Canonical JSON:

    {"blocks": [{"block": {"header", "last_commit", "txs"}, "commit": {...}}, ...],
     "election_id": hex64,
     "meta_proof": null | {"index", "key", "path", "size", "value"},
     "result_proof": null | {"index", "key", "path", "size", "value"},
     "version": 2}

`blocks` is every block from height 1 to the block in which the election
finished, each with the commit that made it final.  The two proofs are
Merkle proofs of the state entries `election/<id>/meta` and
`election/<id>/result` under the `state_root` of the last block: the
chain's own record of how the election ended and the published result.
Neither is in any transaction, so the exporter replays the blocks through a
fresh application to obtain them (it reads no node's state database); the
auditor does not trust the exporter for them, it checks the proofs against
a header the validators signed.

Version 1 files (the election record without blocks) cannot be checked
against a chain and are refused with a message that says so.  The library
type `ElectionTranscript` still reads and writes version 1, and writes
version 2 when it carries the commit-then-reveal and ring seed messages.

## What the audit proves

Each line is one or more checks; the name before the dot is the area a
failure is reported under.

| Area | What is established | Checks |
| --- | --- | --- |
| chain | Block 1 extends the genesis document and each block the one before (hash, height, time, same validator set); each block's transactions hash to its `tx_root`; every block has a commit with valid signatures, for exactly that block, of more than 2/3 of the genesis voting power, and the commit inside the next block is one too; every signed transaction's signature verifies; the two state proofs verify under the last header. | `chain.genesis`, `chain.links`, `chain.tx_roots`, `chain.commits`, `chain.tx_signatures`, `chain.state` |
| record | The election was created once by a genesis administrator; every message decodes strictly, was signed by the role it belongs to (trustee, registrar) and came in a phase that accepts it. | `record.create`, `record.decode`, `record.signers`, `record.order`, `definition.valid`, `definition.binding`, `definition.id` |
| ceremony | Every trustee's commitment hash was on the chain before the first commitment was visible; each revealed commitment opens its hash with its salt; proofs of knowledge; shares for every trustee; the election key and the trustees' public shares follow from the commitments; each trustee's ready proof verifies against its public share. | `ceremony.order`, `ceremony.precommit`, `ceremony.commitments`, `ceremony.shares`, `ceremony.complaints`, `ceremony.keys`, `ceremony.ready` |
| roll | Every entry's proof of possession; no key twice; the sealed digest and count are those of the entries; sealed once, by the registrar, before the opening time. | `roll.entries`, `roll.distinct`, `roll.digest`, `roll.count`, `roll.order` |
| ring | Each part of the ring seed verifies against the trustee's public share; the first `threshold` parts combine to the seed; they came after the ceremony and the seal; the rings are what the seed and the sealed roll define. | `ring.order`, `ring.seed`, `roll.rings` |
| ballots | Every ballot on the chain: ring signature over the right ring, key image not seen before, well-formed ciphertexts and proofs, cast inside the voting window after the rings existed.  The count is over exactly these ballots, in chain order (the ballot digest covers them): a valid ballot on the chain cannot be left out, and none can be added. | `ballots.window`, `ballots.valid`, `ballots.unique`, `ballots.digest`, `ballots.totals` (pairwise mode) |
| decryption | Every partial decryption's proof against the trustee's public share; enough trustees; the combination gives the plaintexts; in `encrypted_ranking` mode a decrypted ranking that is not a valid ballot is counted as spoiled exactly as the rule says. | `decryption.bases`, `decryption.batches`, `decryption.threshold`, `decryption.combine`, `result.open` |
| result | The count is done again with `medivote/tally/` under the election's rule, with the tie-break seed derived again, and compared with the published result number for number; the chain's record of the outcome (status, failure reason, block, counts) is what the audit worked out. | `result.tally`, `result.rule`, `result.counts`, `result.winner`, `result.pairwise`, `result.tie_seed`, `result.published`, `outcome.status`, `outcome.scope` (failed elections) |

Tampering tests for every area are in
`tests/integration/test_audit_end_to_end.py`.  Most of them tamper as
validators who sign anything would (the chain is sealed again so that every
hash and commit fits), so the check that fails is the one for the lie
itself.

## What the audit takes on trust

* **The genesis document.**  It names the validators and the
  administrators.  An audit against a genesis document from the party being
  audited proves nothing.
* **Fewer than a third of the validators' voting power is dishonest** for
  two things only: that the transcript is *the* chain (validators holding
  more than 2/3 can sign a second chain; an auditor who has the block hash
  at some height from another source should compare it), and that nothing
  was censored (a ballot never put in a block is not in the public record;
  only the voter, who can look for the ballot's key image in the blocks,
  can notice).  Everything else in the table holds even if every validator
  signs anything.
* **The trustees' threshold** for secrecy only: `threshold` trustees can
  decrypt any ballot.  They cannot change the count without failing a
  check.
* **The registrar** for who is on the roll: the audit shows that the roll
  is consistent and sealed, not that every key belongs to an eligible
  voter.
* **The code**: `medivote.audit` re-implements the chain's hashing, commit
  and quorum rules, the election's phase rules and every tag derivation
  (constants at the top of `chain_audit.py` and `election_audit.py`), and
  imports nothing from `medivote.chain` or `medivote.election`; tests
  compare each copy with the main code.  It shares the cryptographic
  primitives (`medivote.crypto`), the message formats and proof verifiers
  of `medivote.protocol` (ballots, decryption batches, the ceremony
  messages, ring assignment) and the count (`medivote.tally`).  A bug in
  shared code is a bug in both.

## Limits

* The transcript holds the whole chain from height 1 to the end of the
  election, and the exporter executes it once.  There is no checkpoint.
* For an election that failed, the audit checks that the failure is
  recorded correctly (reason and block), not the cryptography of messages
  sent before it failed, and it expects no result.
* The failure `tally_failed` (the chain could not count) is never
  predicted: an election the chain recorded that way does not verify, and
  needs a person.
* The timeline is replayed under the protocol's deadlines (43,200 blocks
  for the ceremony and for the ring seed, 302,400 for the decryption), not
  under what the chain's record says they were; a record that states other
  deadlines fails `outcome.status`.  A chain built with other deadlines
  needs `audit_chain(..., deadlines={...})`; the command has no option for
  it.
* The election key and the trustees' public shares are not written to the
  chain as such; the audit derives them from the commitments and uses its
  own.
* A hand-built version 1 `ElectionTranscript` without ring seed parts is
  audited with the rings of the old unseeded assignment
  (`audit_election`); everything `audit_chain` builds carries them.
