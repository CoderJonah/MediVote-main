// The voting page: wires index.html to the logic in ui/session.mjs,
// ui/ranking.mjs and ui/result.mjs.  All decisions are made there (and are
// tested under Node); this file only reads inputs and writes text.
//
// `start(document, environment)` is what runs; the page calls it with the
// real document, the tests with a stand-in.

import { el, facts, fill, renderChecks, renderSections, say } from './ui/dom.mjs';
import * as rank from './ui/ranking.mjs';
import { agreementSentence, explainedResult, parseExplanation, summariseResult } from './ui/result.mjs';
import { FlowError, VotingSession, decodeReceipt, encodeReceipt, explain, platformProblem, refusedByNode } from './ui/session.mjs';

export const KEY_FILE_NAME = 'medivote-voter-key.json';
export const RECEIPT_FILE_NAME = 'medivote-receipt.json';

/** What the page needs from the browser besides the document. */
function browserEnvironment(doc) {
  return {
    fetch: (...args) => globalThis.fetch(...args),
    origin: /^https?:$/.test(globalThis.location?.protocol ?? '') ? globalThis.location.origin : '',
    readFile: async (file) => new Uint8Array(await file.arrayBuffer()),
    download(name, bytes) {
      const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json' }));
      const link = el(doc, 'a', '', { href: url, download: name });
      doc.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    },
  };
}

export function start(doc, environment = browserEnvironment(doc)) {
  const $ = (id) => doc.getElementById(id);
  const platform = environment.platform ?? globalThis;
  const session = new VotingSession({ fetch: environment.fetch, platform });
  let ranking = null; // a ui/ranking.mjs state, once an election is loaded
  let names = [];
  let allowTruncation = false;

  say($('script-notice'), '');
  $('node-address').value = environment.origin;
  $('cast-button').disabled = true;
  $('confirm-final').disabled = true;

  const buttons = ['connect-button', 'election-button', 'key-load-button', 'key-create-button', 'review-button', 'check-button', 'result-button'];

  // Without the browser's random numbers and cryptography the page does
  // nothing at all, and says why: no button works, no listener is attached.
  const cannotWork = platformProblem(platform);
  if (cannotWork !== '') {
    say($('error-box'), cannotWork);
    for (const id of [...buttons, 'cast-button', 'key-forget-button', 'receipt-download-button']) $(id).disabled = true;
    return session;
  }

  let busy = false;

  /**
   * Run one step: show errors in the alert box, and let one step run at a
   * time (a press while another step is still running does nothing; the
   * buttons are disabled meanwhile, this is for the press that gets through).
   */
  async function step(status, working, action) {
    if (busy) return;
    busy = true;
    say($('error-box'), '');
    if (status) say(status, working);
    for (const id of buttons) $(id).disabled = true;
    $('cast-button').disabled = true;
    try {
      await action();
    } catch (error) {
      if (status) say(status, '');
      say($('error-box'), explain(error));
    } finally {
      busy = false;
      for (const id of buttons) $(id).disabled = false;
      // "Cast" can be pressed exactly when a reviewed ballot is waiting and the box under it is ticked.
      $('cast-button').disabled = !(session.pendingReceipt() !== null && $('confirm-final').checked && !$('confirm-final').disabled);
    }
  }

  /** Clear the review.  The ballot it showed is thrown away with it: what is not on the screen is never cast. */
  function resetReview() {
    session.discardBallot();
    fill($('review-output'));
    $('confirm-final').checked = false;
    $('confirm-final').disabled = true;
    $('cast-button').disabled = true;
  }

  // -- step 4: the ranking -------------------------------------------------------------------

  function control(label, candidate, change, focusId) {
    const button = el(doc, 'button', label, { type: 'button', id: focusId });
    button.addEventListener('click', () => {
      ranking = change(ranking, candidate);
      resetReview();
      drawRanking(focusId);
    });
    return button;
  }

  function drawRanking(focusId = null) {
    if (ranking === null) {
      fill($('unranked-list'));
      fill($('ranked-list'));
      say($('ranking-status'), '');
      return;
    }
    fill(
      $('unranked-list'),
      ...rank.unranked(ranking).map((candidate) => {
        const item = el(doc, 'li');
        item.append(el(doc, 'span', names[candidate], { class: 'candidate-name' }), control(`Add ${names[candidate]} to my ranking`, candidate, rank.add, `add-${candidate}`));
        return item;
      }),
    );
    const last = ranking.ranked.length - 1;
    fill(
      $('ranked-list'),
      ...ranking.ranked.map((candidate, place) => {
        const item = el(doc, 'li');
        const up = control(`Move ${names[candidate]} up`, candidate, rank.moveUp, `up-${candidate}`);
        const down = control(`Move ${names[candidate]} down`, candidate, rank.moveDown, `down-${candidate}`);
        up.disabled = place === 0;
        down.disabled = place === last;
        item.append(el(doc, 'span', names[candidate], { class: 'candidate-name' }), up, down, control(`Remove ${names[candidate]} from my ranking`, candidate, rank.remove, `remove-${candidate}`));
        return item;
      }),
    );
    const problem = rank.rankingProblem(ranking, allowTruncation);
    say($('ranking-status'), rank.describeRanking(ranking, names) + (problem ? ` ${problem}` : ''));
    // Keep the keyboard with the candidate that was just moved: on the same
    // button if it can still be pressed, else on another button of that
    // candidate, else on the heading of the ranking.
    if (focusId === null) return;
    const candidate = focusId.slice(focusId.indexOf('-') + 1);
    const wanted = [focusId, `up-${candidate}`, `down-${candidate}`, `remove-${candidate}`, `add-${candidate}`];
    const target = wanted.map((id) => $(id)).find((node) => node && !node.disabled);
    (target ?? $('ranked-heading')).focus();
  }

  // -- step 1 ----------------------------------------------------------------------------------

  $('connect-button').addEventListener('click', () =>
    step($('chain-output'), 'Connecting...', async () => {
      const file = $('genesis-file').files?.[0];
      if (!file) throw new FlowError('Choose the genesis file first.');
      const genesis = session.loadGenesis(await environment.readFile(file));
      const node = await session.connect($('node-address').value);
      ranking = null;
      drawRanking();
      resetReview();
      fill(
        $('chain-output'),
        facts(doc, [
          ['Chain', genesis.chainId],
          ['Fingerprint of the genesis file (compare it with the published one)', genesis.hashHex],
          ['Validators', `${genesis.validators}; a block needs signatures holding ${genesis.quorumPower} of ${genesis.totalPower} voting power`],
          ['Node', node.origin],
          ['Height the node reports (not verified)', node.height === null ? 'unknown' : node.height],
        ]),
      );
    }),
  );

  // -- step 2 ----------------------------------------------------------------------------------

  function showElection(summary) {
    names = summary.candidates;
    allowTruncation = summary.allowTruncation;
    const list = el(doc, 'ol');
    list.append(...names.map((name) => el(doc, 'li', name)));
    fill(
      $('election-output'),
      facts(doc, [
        ['Title', summary.title],
        ['Kind of ballot', summary.mode === 'pairwise' ? 'pairwise (encrypted comparisons; single rankings are never published)' : 'encrypted ranking (rankings are published without names after the count)'],
        ['Counting rule', summary.rule],
        ['Ranking every candidate', summary.allowTruncation ? 'not required: you may rank only some, or none' : 'required'],
        ['Opens', summary.opens],
        ['Closes', summary.closes],
        ['Status the node reports', summary.status ?? 'unknown'],
        ['Ballots the node reports', summary.ballotCount ?? 'unknown'],
        ['Voters on the roll', summary.canVote ? summary.voters : 'the roll is not sealed yet, or the election key is not ready'],
      ]),
      el(doc, 'p', 'Candidates, in ballot order:'),
      list,
    );
    renderChecks(doc, $('election-checks'), summary.checks);
  }

  $('election-button').addEventListener('click', () =>
    step($('election-output'), 'Loading the election...', async () => {
      ranking = null;
      drawRanking();
      resetReview();
      fill($('election-checks'));
      const summary = await session.loadElection($('election-id').value);
      showElection(summary);
      $('receipt-election').value = summary.idHex;
      ranking = rank.emptyRanking(names.length);
      drawRanking();
      if (session.hasKey) showKey();
    }),
  );

  // -- step 3 ----------------------------------------------------------------------------------

  function showKey(publicHex = null) {
    const lines = [];
    if (publicHex !== null) lines.push(el(doc, 'p', `Your public key: ${publicHex}`));
    $('registration-line').value = '';
    if (session.election !== null) {
      $('registration-line').value = session.registrationLine();
      const eligible = session.eligibility();
      lines.push(
        el(doc, 'p', eligible.onRoll ? `This key is on the voter roll. Your ballot will hide among ${eligible.ringSize} voters (ring ${eligible.ringIndex}).` : eligible.reason),
      );
      // The rings were proved to be the chain's, and rings exist only once the roll is closed for good.
      if (!eligible.onRoll && session.rings !== null) {
        lines.push(el(doc, 'p', 'The voter roll of this election is closed: no key can be added to it any more, so this key cannot vote in this election. Sending its registration line to the registrar will not change that.'));
      }
    } else {
      lines.push(el(doc, 'p', 'Load the election (step 2) to see the registration line and whether this key is on the roll.'));
    }
    fill($('key-output'), ...lines);
  }

  $('key-load-button').addEventListener('click', () =>
    step($('key-output'), 'Opening the key file (this takes a moment)...', async () => {
      const file = $('key-file').files?.[0];
      const password = $('key-password').value;
      $('key-password').value = '';
      if (!file) throw new FlowError('Choose your key file first.');
      const key = await session.loadKey(await environment.readFile(file), password);
      resetReview();
      showKey(key.publicHex);
    }),
  );

  $('key-create-button').addEventListener('click', () =>
    step($('key-output'), 'Making a key and encrypting its file (this takes a moment)...', async () => {
      const password = $('new-password').value;
      const again = $('new-password-again').value;
      const key = session.createKey();
      let bytes;
      try {
        bytes = await session.exportKey(password, again);
      } catch (error) {
        session.forgetKey(); // never keep a key that has no file
        throw error;
      }
      $('new-password').value = '';
      $('new-password-again').value = '';
      environment.download(KEY_FILE_NAME, bytes);
      resetReview();
      showKey(key.publicHex);
      $('key-output').append(el(doc, 'p', `The key file was handed to your browser to save as ${KEY_FILE_NAME}. Check that it is there before you close this page: the key exists nowhere else.`));
    }),
  );

  $('key-forget-button').addEventListener('click', () => {
    session.forgetKey();
    resetReview();
    $('registration-line').value = '';
    say($('key-output'), 'The key was removed from this page.');
  });

  // -- step 5 ----------------------------------------------------------------------------------

  $('review-button').addEventListener('click', () =>
    step($('review-output'), 'Building your ballot...', async () => {
      resetReview();
      if (ranking === null) throw new FlowError('Load an election first.');
      const problem = rank.rankingProblem(ranking, allowTruncation);
      if (problem) throw new FlowError(problem);
      const preview = await session.prepare(Array.from(ranking.ranked));
      const order = el(doc, 'ol');
      order.append(...preview.rankingNames.map((name) => el(doc, 'li', name)));
      const parts = [
        el(doc, 'p', preview.blank ? 'You ranked no candidate. This is a blank ballot.' : 'Your ranking, best first:'),
        order,
      ];
      if (preview.unrankedNames.length > 0 && !preview.blank) parts.push(el(doc, 'p', `Not ranked: ${preview.unrankedNames.join(', ')}.`));
      parts.push(
        el(doc, 'p', 'What will be sent to the node (your ranking is inside, encrypted):'),
        facts(doc, [
          ['Election', `${preview.title} (${preview.electionId})`],
          ['Chain', preview.chainId],
          ['Node', preview.node],
          ['Transaction', `${preview.txType}, ${preview.txBytes} bytes, id ${preview.txId}`],
          ['Ring', `number ${preview.ringIndex}: your ballot hides among ${preview.ringSize} voters`],
          ['Key image (your receipt; the same for any ballot you cast in this election)', preview.keyImage],
        ]),
      );
      if (preview.unverified.length > 0) {
        const warning = el(doc, 'ul');
        renderChecks(doc, warning, preview.unverified);
        parts.push(el(doc, 'p', 'Not everything about this election could be verified. If the election key or your ring is not the real one, your ranking or your anonymity may be exposed to whoever runs the node:'), warning);
      }
      fill($('review-output'), ...parts);
      $('confirm-final').disabled = false;
    }),
  );

  $('confirm-final').addEventListener('change', () => {
    $('cast-button').disabled = busy || !$('confirm-final').checked || session.pendingReceipt() === null;
  });

  $('cast-button').addEventListener('click', () =>
    step($('cast-status'), 'Sending your ballot...', async () => {
      if (!$('confirm-final').checked) throw new FlowError('Tick the box above the button first.');
      // The receipt is known before anything is sent.  If the node's answer gets lost,
      // or the node refuses, it is the one thing that lets the voter find out where the
      // ballot is; so it is put into step 6 first, and the message says what to do.
      const pending = session.pendingReceipt();
      let receipt;
      try {
        receipt = await session.cast();
      } catch (error) {
        // The node answered and refused (for example: this key has already voted): its words, and no
        // receipt for a ballot it says it did not take.  A receipt already in step 6 stays there.
        if (pending === null || refusedByNode(error)) throw error;
        $('receipt-election').value = pending.electionId;
        $('receipt-tx').value = pending.txId;
        $('receipt-image').value = pending.keyImage;
        throw new FlowError(
          `${explain(error)} This page cannot tell from that whether your ballot is on the chain. Its receipt is filled in at step 6: press "Check that my ballot is on the chain" there. ` +
            'If the ballot is found, you have voted and need do nothing more. If it is still not found after a minute, press "Cast my ballot" again: the same ballot is sent, and a key can never vote twice.',
        );
      }
      // The key has done its work: it does not stay in the page after the ballot is sent.
      // (If the ballot never reaches the chain, the key file opens it again.)
      session.forgetKey();
      $('registration-line').value = '';
      say($('key-output'), 'Your ballot was sent, so your key was removed from this page. The key file still holds it.');
      resetReview();
      $('receipt-election').value = receipt.electionId;
      $('receipt-tx').value = receipt.txId;
      $('receipt-image').value = receipt.keyImage;
      say($('cast-status'), 'Your ballot was sent and the node took it. It cannot be changed now. Your receipt is in step 6: save it, then check that the ballot is on the chain.');
    }),
  );

  // -- step 6 ----------------------------------------------------------------------------------

  const receiptFromInputs = () => ({
    electionId: $('receipt-election').value.trim().toLowerCase(),
    txId: $('receipt-tx').value.trim().toLowerCase(),
    keyImage: $('receipt-image').value.trim().toLowerCase(),
  });

  $('receipt-download-button').addEventListener('click', () => {
    say($('error-box'), '');
    try {
      const text = encodeReceipt(decodeReceipt(encodeReceipt(receiptFromInputs())));
      environment.download(RECEIPT_FILE_NAME, new TextEncoder().encode(text));
    } catch (error) {
      say($('error-box'), 'There is no complete receipt to save yet.');
    }
  });

  $('receipt-file').addEventListener('change', async () => {
    say($('error-box'), '');
    try {
      const file = $('receipt-file').files?.[0];
      if (!file) return;
      const receipt = decodeReceipt(new TextDecoder().decode(await environment.readFile(file)));
      $('receipt-election').value = receipt.electionId;
      $('receipt-tx').value = receipt.txId;
      $('receipt-image').value = receipt.keyImage;
    } catch (error) {
      say($('error-box'), explain(error));
    }
  });

  $('check-button').addEventListener('click', () =>
    step($('check-output'), 'Looking for your ballot...', async () => {
      fill($('check-list'));
      const report = await session.checkReceipt(receiptFromInputs());
      if (!report.found) {
        say($('check-output'), 'The node does not know this transaction (yet). A new ballot needs a few seconds to get into a block. If it stays missing, ask another node.');
        return;
      }
      const sentence =
        report.summary === 'verified'
          ? `Verified: your ballot is in block ${report.height} (${report.time}), and that block is signed by the validators of your genesis file.`
          : report.summary === 'FAILED'
            ? `FAILED: the node's answer about block ${report.height} does not hold up. Do not trust this node; ask another one.`
            : `Not fully verified: the node says your ballot is in block ${report.height} (${report.time}). See what could not be verified below.`;
      say($('check-output'), sentence);
      renderChecks(doc, $('check-list'), report.checks);
    }),
  );

  // -- step 7 ----------------------------------------------------------------------------------

  $('result-button').addEventListener('click', () =>
    step($('result-output'), 'Loading the result...', async () => {
      fill($('result-head'));
      fill($('result-body'));
      fill($('agreement-output'));
      fill($('explanation-output'));
      say($('result-caption'), '');
      // Loading the election again starts it afresh in the session: a ballot reviewed before is gone,
      // so the review goes with it (and the ranking, when this is another election than the one ranked).
      const before = session.election?.idHex ?? null;
      resetReview();
      const summary = await session.loadElection(before ?? $('election-id').value);
      showElection(summary);
      if (ranking === null || before !== summary.idHex) {
        ranking = rank.emptyRanking(names.length);
        drawRanking();
      }
      const result = summariseResult(summary.result, summary.candidates);
      if (!result.ok) {
        say($('result-output'), `${result.problem} The node reports the status: ${summary.status ?? 'unknown'}.`);
        return;
      }
      const resultCheck = summary.checks.filter((item) => item.what.startsWith('the result'));
      const checks = el(doc, 'ul');
      renderChecks(doc, checks, resultCheck);
      fill(
        $('result-output'),
        ...result.warnings.map((text) => el(doc, 'p', `Warning: ${text}`)),
        ...result.sentences.map((text) => el(doc, 'p', text)),
        el(doc, 'p', `Counting rule: ${result.rule ?? 'unknown'}. Ballots counted: ${result.ballots ?? 'unknown'}.`),
        checks,
      );
      say($('result-caption'), 'Head to head: each cell says how many voters ranked the candidate of its row above the candidate of its column. "wins" marks the larger of the two numbers.');
      const head = el(doc, 'tr');
      head.append(el(doc, 'th', 'Candidate', { scope: 'col' }), ...result.table.columns.map((name) => el(doc, 'th', `over ${name}`, { scope: 'col' })));
      fill($('result-head'), head);
      fill(
        $('result-body'),
        ...result.table.rows.map((row) => {
          const line = el(doc, 'tr');
          line.append(
            el(doc, 'th', row.name, { scope: 'row' }),
            ...row.cells.map((cell) => (cell === null ? el(doc, 'td', 'not applicable') : el(doc, 'td', cell.wins ? `${cell.count} (wins)` : String(cell.count), cell.wins ? { class: 'wins' } : {}))),
          );
          return line;
        }),
      );

      // Whether the two winners agree, and the explanation of the count.  The
      // page's own sentence comes from the numbers of the result; an
      // explanation (from a file the voter chose, else from the node) is laid
      // out by tallyview.mjs once its numbers are found to be the ones of
      // this result.  Its sentences are never checked: the page says whose they are.
      say($('agreement-output'), agreementSentence(result));
      const file = $('explanation-file').files?.[0];
      let parsed;
      if (file) {
        parsed = parseExplanation(new TextDecoder().decode(await environment.readFile(file)));
      } else {
        let fromNode;
        try {
          fromNode = await session.loadExplanation();
        } catch (error) {
          // The result above stays: only the explanation is missing.
          say($('explanation-output'), `The node's explanation of the count could not be loaded. ${explain(error)}`);
          return;
        }
        if (!fromNode.found) {
          say($('explanation-output'), 'No explanation file was chosen, and the node has no explanation of this count. If the organisers published one, choose it above and show the result again.');
          return;
        }
        parsed = { ok: true, obj: fromNode.explanation };
      }
      const explained = parsed.ok ? explainedResult(parsed.obj, summary.result, summary.candidates) : parsed;
      if (!explained.ok) {
        say($('explanation-output'), `${file ? 'The explanation file' : "The node's explanation"} is not shown. ${explained.problem}`);
        return;
      }
      if (explained.agreement.length > 0) fill($('agreement-output'), ...explained.agreement.map((text) => el(doc, 'p', text)));
      fill(
        $('explanation-output'),
        el(
          doc,
          'p',
          `This explanation comes from ${file ? 'the file you chose' : 'the node'}. Its candidates and its numbers (the head-to-head table, the winners, the counting rule) were compared with the result above and are the same. Its sentences were written by the counting software and are not checked by this page.`,
        ),
        ...renderSections(doc, explained.sections),
      );
    }),
  );

  return session;
}

if (typeof document !== 'undefined') start(document);
