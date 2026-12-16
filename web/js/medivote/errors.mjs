// Error types shared by every MediVote module in the browser.
//
// This mirrors medivote/errors.py.  Verification functions return `false`
// for an invalid proof or signature and throw only for malformed input (wrong
// types, undecodable bytes).  Messages never contain secret values.

/** Base class of every error thrown by this package. */
export class MediVoteError extends Error {
  constructor(message) {
    super(message);
    this.name = new.target.name;
  }
}

/** Input is not canonically encoded or cannot be decoded. */
export class EncodingError extends MediVoteError {}

/** A cryptographic operation was given invalid parameters. */
export class CryptoError extends MediVoteError {}

/** Bytes do not decode to a valid, canonical group element. */
export class InvalidPoint extends CryptoError {}

/** A proof or signature failed verification where failure is fatal. */
export class InvalidProof extends CryptoError {}
