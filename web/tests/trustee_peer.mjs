// One JavaScript trustee for tests/interop/test_js_trustee.py: reads a job as
// JSON on standard input, answers with JSON on standard output.
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../js/medivote/codec.mjs';
import { Point, scalarFromHex } from '../js/medivote/group.mjs';
import { DkgCommitment, TrusteeSession, ceremonyResult, combineShares, decodeShares, ringSeed, verifyBatch, verifyReadyProof, verifyRingSeedShare, verifyShares } from '../js/medivote/trustee.mjs';

import { ElectionConfig } from '../js/medivote/election.mjs';
import { MediVoteError } from '../js/medivote/errors.mjs';
import { batchSize, owedPieces } from '../site/trustee.mjs';

const job = JSON.parse(readFileSync(0, 'utf8'));
const id = job.election_id && fromHex(job.election_id);
const keys = (job.transport_keys ?? []).map((hex) => Point.fromHex(hex));
const points = (list) => list.map((hex) => Point.fromHex(hex));
const seat = [id, job.threshold, keys, job.index, job.transport_secret && scalarFromHex(job.transport_secret)];

const kinds = {
  async start() {
    const session = new TrusteeSession(...seat);
    const again = TrusteeSession.restore(...seat, session.exportSecret());
    return {
      blob: toHex(session.exportSecret()), again: toHex(again.exportSecret()), hash: toHex(session.commitHash), hash_again: toHex(again.commitHash),
      commitment: session.commitment.toObj(), salt: toHex(session.commitSalt), shares: await session.shares(), printed: `${session} ${JSON.stringify(session)}`,
    };
  },
  async finish() {
    const session = TrusteeSession.restore(...seat, fromHex(job.blob));
    const commitments = job.commitments.map((obj) => DkgCommitment.fromObj(obj));
    let complaints;
    try {
      complaints = await session.receive(commitments, job.messages.map(decodeShares));
    } catch (error) {
      return { refused: error.message, has_share: session.hasShare };
    }
    if (complaints.length > 0) return { complaints, has_share: session.hasShare };
    const { electionKey, verificationKeys } = ceremonyResult(id, job.threshold, keys.length, commitments);
    return {
      election_key: electionKey.toHex(), verification_keys: verificationKeys.map((key) => key.toHex()), blob: toHex(session.exportSecret()),
      ready: session.readyProof(), seed: session.ringSeedShare(fromHex(job.digest)), batch: session.decryptionBatch(job.first, points(job.bases)),
    };
  },
  async cut() {
    const size = (config, limit) => {
      try {
        return batchSize(config, limit);
      } catch (error) {
        if (error instanceof MediVoteError) return null;
        throw error;
      }
    };
    return { sizes: job.configs.map((obj) => job.limits.map((limit) => size(ElectionConfig.fromObj(obj), limit))), pieces: job.sizes.map((most) => owedPieces(job.covers, most)) };
  },
  async judge() {
    const verification = points(job.verification_keys);
    const digest = fromHex(job.digest);
    const bases = points(job.bases);
    const batches = job.batches.map((batch) => verifyBatch(id, verification[batch.trustee - 1], bases, batch));
    return {
      shares: job.messages.map((message) => verifyShares(id, keys, decodeShares(message))),
      ready: job.ready.map((proof) => verifyReadyProof(id, verification, proof)),
      seeds: job.seeds.map((share) => verifyRingSeedShare(id, digest, verification, share)),
      batches: batches.map((found) => found !== null),
      seed: toHex(ringSeed(id, job.threshold, job.seeds.slice(0, job.threshold)).seed),
      combined: combineShares(job.threshold, new Map(job.batches.slice(0, job.threshold).map((batch, i) => [batch.trustee, batches[i]]))).map((point) => point.toHex()),
    };
  },
};
process.stdout.write(JSON.stringify(await kinds[job.kind]()));
