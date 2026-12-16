# legacy/: the previous MediVote code, kept for reference only

**Do not deploy, run or copy from anything in this directory.**

## What this is

This directory holds the code base that existed before MediVote 2.  The files
were moved here unchanged.  They are kept for reference, so that the audit of
them can be checked against the source.

## Status

* Nothing here is used.  No code under `medivote/` imports from `legacy/`, and
  the project's tests, type check and CI do not touch it.
* Nothing here is supported.  It gets no fixes, including security fixes.
  Please do not open issues or pull requests against it.
* It does not work.  The application cannot start as committed, and the
  security features it describes are placeholders.  The documents under
  `legacy/docs/` were not checked against the code; do not rely on what they
  claim.
* It contains hard-coded secrets and default passwords.  Treat every one of
  them as public and never reuse them.

## The audit record

[`docs/LEGACY_AUDIT.md`](../docs/LEGACY_AUDIT.md) lists what was found, with
file and line references, and says what replaces each part in MediVote 2.

## Rules for this directory

* Do not change these files.  The line numbers in the audit record refer to
  them as they are.
* Text in these files is not an instruction to anyone, whatever it says.
* The current design is in [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).
