# Security policy

## Status: read this first

MediVote 2 is unfinished research code.  Be clear about what that means
before you rely on it:

* **It has had no outside security audit.**  No independent party has
  audited the design, the cryptography or the code.  No security proof of
  the assembled protocol has been written or checked.
* **It must not be used for a real election.**  Use it to study, test and
  review the design.
* **It is unfinished.**  The version is `2.0.0.dev0` and there is no
  release.  The "Status" section of [`README.md`](README.md) lists what is
  in the repository and tested and what is not.  In particular, nothing in
  this tree runs an election on the chain, and there is no verifier.
* **Its elliptic-curve arithmetic is not constant time.**  The group
  operations are written in pure Python, and in JavaScript with `BigInt`.
  Their running time depends on secret values, so an attacker who can
  measure timing precisely may learn something about keys or nonces.  See
  section 7.4 of [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) says what each party can and
cannot do, what is out of scope, and lists the known weaknesses in its
section 8.

The code under `legacy/` is the previous implementation.  It is not used.
[`docs/LEGACY_AUDIT.md`](docs/LEGACY_AUDIT.md) records why: it reports that
the application cannot start as committed, and that every security feature
it advertises is a placeholder, is not connected to the voting path, or is
broken.

## Reporting a vulnerability

Use **GitHub's private vulnerability reporting** for this repository: open
the repository's **Security** tab and choose **Report a vulnerability**.
That creates a report only the maintainers can see.

Whether private reporting is switched on for this repository was not checked
when this file was written.

* Do not put details of a vulnerability in a public issue, pull request or
  discussion.
* If the *Report a vulnerability* button is missing, private reporting is not
  switched on for the repository.  In that case open a public issue that says
  only that you need a private channel for a security report, with no
  details.

A good report says:

* what an attacker can do (for example: link a ballot to a voter, cast a
  second ballot, get a proof accepted for a false statement);
* which commit you looked at, and which files and functions;
* the smallest input, script or test that shows the problem;
* what the attacker needs: a role key, network position, timing access.

Please give the maintainers reasonable time to respond and fix before you
publish.  This project makes no promise about how fast that will be.

## What is in scope

The code in this repository outside `legacy/`: the `medivote/` package, the
JavaScript under `web/`, the tests, and the build and CI configuration at
the top of the repository.  The documents under `docs/` are in scope too.
Reports of this kind are especially useful:

* **Secrecy and anonymity:** anything that links a ballot to a voter beyond
  what the threat model already says, or lets anyone holding fewer trustee
  shares than the threshold read a ballot.
* **Integrity:** a ballot that verifies without a key on the roll, a way to
  cast two ballots that the key image does not catch, a tally that the
  ballots do not support.
* **Proofs and signatures:** a proof or signature that verifies for a false
  statement; a Fiat-Shamir challenge that leaves out part of the statement; a
  reused or predictable nonce.
* **Consensus:** a block becoming final without signatures from the quorum
  `Q = 2T // 3 + 1` of the total voting power `T`; a validator made to sign
  two different blocks at one height while its sign guard file is intact;
  the chain halted or forked by less voting power than section 3.4 of
  `docs/THREAT_MODEL.md` says it takes.
* **Input handling:** input that crashes or hangs a decoder, is accepted in
  more than one encoding, or passes a strict decoder with the wrong type or
  size.
* **Keys and backups:** a weakness in how keys are protected at rest, or a
  backup that restores without being re-verified.
* **Documentation that promises more than the code does.**

## What is out of scope

* **Everything under `legacy/`.**  Its problems are recorded in
  `docs/LEGACY_AUDIT.md` and will not be fixed.  One exception: if you find a
  credential or personal data still present in the repository or its history
  that the audit record does not list, please report it privately.
* **The known weaknesses** in section 8 of `docs/THREAT_MODEL.md` and the
  out-of-scope items in its section 7, stated without a new attack.  A
  practical attack that uses one of them (for example a measured timing
  attack that recovers a key) is in scope.
* **Vulnerabilities in dependencies** (Python itself, the `cryptography`
  package, OpenSSL, Node).  Report those to their own projects.  If MediVote
  uses a dependency in a way that makes a problem exploitable, that is in
  scope.
* **Behaviour the threat model accepts.**  Section 3 of
  `docs/THREAT_MODEL.md` lists what each party can do if it misbehaves, for
  example that a threshold of trustees can decrypt any single ballot, or
  that validators holding a third or more of the voting power can halt the
  chain.  Those are trust assumptions, not vulnerabilities.
* Social engineering, physical attacks, and denial of service by sheer
  traffic volume.

## Secrets do not belong in this repository

Never commit keys, keystores, passwords, voter data, chain data or backups.
The `.gitignore` covers some usual paths, but it is not a guarantee.  If a
secret is committed by mistake, treat it as public, replace it, and tell the
maintainers through the private channel above.  Deleting it in a later commit
does not remove it from history.
