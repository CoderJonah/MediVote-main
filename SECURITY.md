# Security policy

## Status: read this first

MediVote 2 is a **reference implementation**.  Be clear about what that means
before you rely on it:

* **It has not had an independent security audit.**  No independent party
  has audited the design, the cryptography or the code.
* **Its elliptic-curve arithmetic is not constant time.**  The group
  operations are written in pure Python.  Their running time depends on secret
  values, so an attacker who can measure timing precisely may learn something
  about keys or nonces.  This is a known limit of the reference
  implementation: see section 7 of
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
* **It must not be used for binding public elections as is.**  Use it to
  study, test and review the design.
* **It is unfinished.**  The version is `2.0.0.dev0`; there is no stable
  release, and parts of the design in `docs/ARCHITECTURE.md` may not be
  implemented yet.

The code under `legacy/` is the previous implementation.  It is retired and
known to be broken and insecure: see [`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md).

## Reporting a vulnerability

Use **GitHub's private vulnerability reporting** for this repository: open the
repository's **Security** tab and choose **Report a vulnerability**.  That
creates a report only the maintainers can see.

* Do not put details of a vulnerability in a public issue, pull request or
  discussion.
* If the *Report a vulnerability* button is missing, private reporting is not
  switched on for the repository.  In that case open a public issue that says
  only that you need a private channel for a security report, with no
  details.

A good report says:

* what an attacker can do (for example: link a ballot to a voter, cast a
  second ballot, make the verifier accept a wrong tally);
* which commit you looked at, and which files and functions;
* the smallest input, script or test that shows the problem;
* what the attacker needs: a role key, network position, timing access.

Please give the maintainers reasonable time to respond and fix before you
publish.

## What is in scope

The design in `docs/ARCHITECTURE.md` and the code that implements it: the
`medivote/` package, its tests, and the build and CI configuration at the top
of the repository.  Reports of this kind are especially useful:

* **Secrecy and anonymity:** anything that links a ballot to a voter, or lets
  anyone holding fewer trustee shares than the threshold read a ballot.
* **Integrity:** a ballot that is accepted without an eligible key, accepted
  twice, altered or dropped after it is final; a result that the public record
  does not support.
* **Proofs and signatures:** a proof or signature that verifies for a false
  statement; a Fiat-Shamir challenge that leaves out part of the statement; a
  reused or predictable nonce.
* **Verifiability:** the verifier accepting a chain it should reject, or two
  honest verifiers disagreeing about the same chain.
* **Consensus:** a block becoming final without signatures from more than two
  thirds of the voting power; a validator made to sign two different blocks at
  one height; the chain halted or forked by fewer validators than section 2 of
  `docs/ARCHITECTURE.md` says it takes.
* **Input handling:** input that crashes or hangs a decoder or a node, is
  accepted in more than one encoding, or passes a strict decoder with the
  wrong type or size.
* **Keys and backups:** a weakness in how keys are protected at rest, or a
  backup that restores without being fully re-verified.
* **Documentation that promises more than the code does.**

## What is out of scope

* **Everything under `legacy/`.**  Its problems are recorded in
  `docs/LEGACY_AUDIT.md` and will not be fixed.  One exception: if you find a
  credential or personal data still present in the repository or its history
  that the audit record does not list, please report it privately.
* **The known limits above**, stated without a new attack.  A practical attack
  that uses one of them (for example a measured timing attack that recovers a
  key) is in scope.
* **Vulnerabilities in dependencies** (Python itself, the `cryptography`
  package, OpenSSL).  Report those to their own projects.  If MediVote uses a
  dependency in a way that makes a problem exploitable, that is in scope.
* **Behaviour the design accepts.**  Section 2 of `docs/ARCHITECTURE.md` lists
  what each role can do if it misbehaves, for example that more than two
  thirds of the validators can fork the chain, or that a threshold of trustees
  can decrypt early.  Those are trust assumptions, not vulnerabilities.
* Social engineering, physical attacks, and denial of service by sheer
  traffic volume.

## Secrets do not belong in this repository

Never commit keys, keystores, passwords, voter data, chain data or backups.
The `.gitignore` covers the usual paths, but it is not a guarantee.  If a
secret is committed by mistake, treat it as public, replace it, and tell the
maintainers through the private channel above.  Deleting it in a later commit
does not remove it from history.
