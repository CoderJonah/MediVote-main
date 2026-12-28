"""Record the practice chain that the website runs inside the browser.

    python3 tools/record_practice_chain.py            # writes web/practice/chain.json
    python3 tools/record_practice_chain.py --check    # checks the committed file, writes nothing

The site at ``web/index.html`` has a practice mode for people who want to try
voting before there is a real election.  It needs no server: a small stand-in
for a node (``web/site/practice.mjs``) answers from this file.

Everything in the file was made by the real code: the election handlers of
``medivote/election`` execute every transaction in a ``ChainApp``, and every
block is signed by a quorum of the four practice validators.  So the page
checks the practice chain exactly as it would check a real one, and its checks
mean the same thing.

**Nothing in it is secret and nothing in it is real.**  Every key is derived
from a public label, and the file even contains the secret keys of the
validators and of the practice trustees, because the page has to go on
writing blocks and has to open the ballots at the end.  The choices, the
voters and the ballots are made up.

The file is one JSON object:

``format``, ``version``
    ``"medivote-practice-chain"``, 1.
``genesis``
    The genesis document (``Genesis.to_obj()``).
``validators``
    ``[{"public_key": hex64, "seed": hex64}]``: the practice validators' keys.
``state``
    Every state entry after the last block, ``{key: value}``.
``blocks``
    ``[{"header", "commit", "txs"}]`` in height order from 1; ``txs`` holds the
    ``tx_id`` and the ``type`` of each transaction.  The transactions of old
    blocks are left out to keep the file small; the last block has none.
``explanations``
    ``{election id: Explanation.to_obj()}`` for the tallied elections.
``elections``
    ``[{"id", "slug", "note"}]``: what each practice election is there to show.
``secrets``
    The administrator's and registrar's seeds, the trustees' keys (signing
    seed and transport secret), what each trustee keeps between its steps in
    the elections that are not over (``sessions``, without the final share,
    which follows from it and the chain), and the keys of the voters who have
    not voted yet.

Ballots are made with fresh randomness, so two runs differ; ``--check``
therefore decodes the committed file and verifies it instead of comparing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from medivote.chain.app import ChainApp  # noqa: E402
from medivote.chain.block import Block, Header, commit_finalises  # noqa: E402
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes  # noqa: E402
from medivote.chain.genesis import Genesis  # noqa: E402
from medivote.chain.state import State  # noqa: E402
from medivote.chain.tx import Tx  # noqa: E402
from medivote.chain.validators import Validator, ValidatorSet  # noqa: E402
from medivote.codec import canonical_bytes  # noqa: E402
from medivote.crypto.group import N, base_mul  # noqa: E402
from medivote.crypto.sigs import SigningKey  # noqa: E402
from medivote.election import install, queries, txs  # noqa: E402
from medivote.node.routes import explanation_obj  # noqa: E402
from medivote.protocol.decryption import make_batch  # noqa: E402
from medivote.protocol.dkg import TrusteeSession  # noqa: E402
from medivote.protocol.election import ElectionConfig, TrusteeInfo  # noqa: E402
from medivote.protocol.roll import roll_digest  # noqa: E402
from medivote.protocol.voter import VoterKey, cast_ballot  # noqa: E402

OUT = ROOT / "web" / "practice" / "chain.json"
FORMAT, VERSION = "medivote-practice-chain", 1
CHAIN = "practice"
GENESIS_TIME = 1_796_083_200_000  # 2026-12-01 00:00:00 UTC
STEP_MS = 2_000
MINUTE, HOUR, DAY = 60_000, 3_600_000, 86_400_000
FAR = 1_924_992_000_000  # 2031-01-01 00:00:00 UTC: when the open practice election would close by itself
LATER = 1_956_528_000_000  # 2032-01-01 00:00:00 UTC
N_VALIDATORS = 4


def signing_key(label: str) -> SigningKey:
    """The same practice key for the same label in every run.  Public, and worthless on purpose."""
    return SigningKey(hashlib.sha256(b"medivote-practice-key:" + label.encode()).digest())


def scalar(label: str) -> int:
    return int.from_bytes(hashlib.sha256(b"medivote-practice-scalar:" + label.encode()).digest(), "big") % (N - 1) + 1


ADMIN, REGISTRAR = signing_key("admin"), signing_key("registrar")
TRUSTEE_NAMES = ("Practice trustee 1", "Practice trustee 2", "Practice trustee 3")
TRUSTEE_SIGN = [signing_key(f"trustee-{i}-sign") for i in (1, 2, 3)]
TRUSTEE_TRANSPORT = [scalar(f"trustee-{i}-transport") for i in (1, 2, 3)]


@dataclass
class Vote:
    """One practice election and how far it is taken."""

    slug: str
    title: str
    candidates: tuple[str, ...]
    note: str
    opens: int
    closes: int
    rankings: tuple[tuple[int, ...], ...] = ()
    voters: int = 0
    mode: str = "encrypted_ranking"
    rule: str = "condorcet_irv"
    ring_size: int = 6
    truncation: bool = True
    sessions: list[TrusteeSession] = field(default_factory=list)
    kept: list[bytes] = field(default_factory=list)  # each session as it was before its first step

    def config(self) -> ElectionConfig:
        return ElectionConfig(
            chain_id=CHAIN, title=self.title, candidates=self.candidates, ballot_mode=self.mode, tally_rule=self.rule,
            allow_truncation=self.truncation, opens_at_ms=self.opens, closes_at_ms=self.closes, registrar=REGISTRAR.public_key,
            trustees=tuple(
                TrusteeInfo(name, sign.public_key, base_mul(transport))
                for name, sign, transport in zip(TRUSTEE_NAMES, TRUSTEE_SIGN, TRUSTEE_TRANSPORT)
            ),
            threshold=2, ring_size=self.ring_size, nonce=hashlib.sha256(b"practice:" + self.slug.encode()).digest()[:16],
        )  # fmt: skip

    @property
    def eid(self) -> bytes:
        return self.config().election_id

    def keys(self) -> list[VoterKey]:
        return [VoterKey(scalar(f"{self.slug}-voter-{i}")) for i in range(self.voters)]


def spread(*groups: tuple[int, tuple[int, ...]]) -> tuple[tuple[int, ...], ...]:
    """``(how many, ranking)`` groups as one list, dealt out in turn so the groups are mixed on the chain."""
    left = [[count, ranking] for count, ranking in groups]
    out: list[tuple[int, ...]] = []
    while any(count for count, _ in left):
        for item in left:
            if item[0]:
                item[0] -= 1  # type: ignore[operator]
                out.append(item[1])  # type: ignore[arg-type]
    return tuple(out)


class Recorder:
    """A chain whose every block is signed by three of four validators."""

    def __init__(self) -> None:
        keys = sorted((signing_key(f"validator-{i}") for i in range(N_VALIDATORS)), key=lambda k: k.public_key)
        self.validator_keys = keys
        self.validators = ValidatorSet([Validator(k.public_key, 1, f"Practice validator {i + 1}") for i, k in enumerate(keys)])
        self.genesis = Genesis(CHAIN, GENESIS_TIME, self.validators, (ADMIN.public_key,))
        self.app = ChainApp(self.genesis)
        install(self.app)
        self.blocks: list[tuple[Block, Commit]] = []

    @property
    def state(self) -> Any:
        return self.app.state

    def block(self, transactions: Sequence[Tx] = (), time_ms: Optional[int] = None) -> None:
        height = self.app.height + 1
        when = self.app.last_time_ms + STEP_MS if time_ms is None else time_ms
        rejected: list[Tx] = []
        previous = self.blocks[-1] if self.blocks else None
        block = self.app.build_block(
            height=height, time_ms=when,
            prev_hash=self.genesis.hash() if previous is None else previous[0].hash(),
            proposer=self.validators.proposer(height, 0),
            last_commit=None if previous is None else previous[1],
            candidates=list(transactions), rejected=rejected,
        )  # fmt: skip
        if rejected or len(block.txs) != len(transactions):
            raise SystemExit(f"block {height}: {len(rejected)} transactions refused ({[tx.type for tx in rejected]})")
        self.app.apply_block(block)
        message = vote_sign_bytes(CHAIN, height, 0, PRECOMMIT, block.hash())
        signers = sorted(self.validator_keys[1:], key=lambda k: k.public_key)
        commit = Commit(height, 0, block.hash(), tuple(CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, message)) for k in signers))
        if not commit_finalises(commit, self.genesis, height, block.hash()):
            raise SystemExit(f"block {height}: the commit does not finalise it")
        self.blocks.append((block, commit))

    # -- the phases of an election ---------------------------------------------------------------

    def create(self, vote: Vote) -> None:
        self.block([txs.election_create(vote.config(), ADMIN)])

    def ceremony(self, vote: Vote, *, steps: int = 4, complete: bool = True) -> None:
        """The first ``steps`` rounds of the key ceremony; not ``complete``: the last trustee has not done round 4."""
        config, eid = vote.config(), vote.eid
        transport = [trustee.transport_key for trustee in config.trustees]
        vote.sessions = [TrusteeSession(eid, config.threshold, transport, i, TRUSTEE_TRANSPORT[i - 1]) for i in (1, 2, 3)]
        vote.kept = [session.export_secret() for session in vote.sessions]
        rounds = [
            lambda i, s: txs.dkg_precommit(CHAIN, eid, s.commit_hash, TRUSTEE_SIGN[i]),
            lambda i, s: txs.dkg_commit(CHAIN, eid, s.commitment, s.commit_salt, TRUSTEE_SIGN[i]),
            lambda i, s: txs.dkg_shares(CHAIN, eid, s.shares(), TRUSTEE_SIGN[i]),
            lambda i, s: txs.dkg_ready(CHAIN, eid, s.ready_proof(), TRUSTEE_SIGN[i]),
        ]
        for number, make in enumerate(rounds[:steps], start=1):
            who = vote.sessions if number < 4 else vote.sessions[: 3 if complete else 2]
            self.block([make(i, session) for i, session in enumerate(who)])
            if number == 3:
                transcript = queries.get_dkg_transcript(self.state, eid)
                assert transcript is not None
                for session in vote.sessions:
                    if session.receive(transcript.commitments, transcript.shares):
                        raise SystemExit("a practice trustee complained")

    def roll(self, vote: Vote, *, seal: bool = True) -> None:
        eid = vote.eid
        self.block([txs.roll_add(CHAIN, eid, [key.registration(eid) for key in vote.keys()], REGISTRAR)])
        if not seal:
            return
        keys = queries.get_roll(self.state, eid)
        self.block([txs.roll_seal(CHAIN, eid, roll_digest(keys), len(keys), REGISTRAR)])
        digest = queries.get_roll_digest(self.state, eid)
        assert digest is not None
        self.block([txs.ring_seed_share(CHAIN, eid, vote.sessions[i].ring_seed_share(digest), TRUSTEE_SIGN[i]) for i in (0, 1)])

    def ballots(self, vote: Vote) -> None:
        config, eid = vote.config(), vote.eid
        election_key, rings = queries.get_election_key(self.state, eid), queries.get_rings(self.state, eid)
        if self.app.last_time_ms < vote.opens:
            self.block(time_ms=vote.opens)
        pending = [txs.ballot_cast(CHAIN, cast_ballot(config, election_key, rings, key, ranking)) for key, ranking in zip(vote.keys(), vote.rankings)]
        for start in range(0, len(pending), 6):
            self.block(pending[start : start + 6], time_ms=self.app.last_time_ms + 7 * MINUTE)

    def close(self, vote: Vote) -> None:
        self.block(time_ms=vote.closes)

    def decrypt(self, vote: Vote, trustees: Sequence[int]) -> None:
        eid = vote.eid
        bases = queries.get_decryption_bases(self.state, eid)
        for i in trustees:
            batch = make_batch(eid, i, vote.sessions[i - 1].final_share(), 0, bases)
            self.block([txs.decrypt_share(CHAIN, eid, batch, TRUSTEE_SIGN[i - 1])], time_ms=self.app.last_time_ms + 3 * MINUTE)
        self.block()


def practice_votes() -> dict[str, Vote]:
    t = GENESIS_TIME
    votes = [
        # Five closing times on a line; the middle one loses an instant runoff and wins head to head.
        Vote(
            "library-hours", "How late should the town library stay open?", ("6 PM", "7 PM", "8 PM", "9 PM", "10 PM"),
            "Counted. Head to head and instant runoff pick different winners from the same ballots.",
            opens=t + 2 * DAY, closes=t + 5 * DAY, voters=33, ring_size=8,
            rankings=spread(
                (9, (0, 1, 2, 3, 4)), (3, (1, 0, 2, 3, 4)), (3, (2, 1, 3, 0, 4)), (4, (2, 3, 1, 4, 0)),
                (2, (3, 2, 4, 1, 0)), (3, (3, 4, 2, 1, 0)), (7, (4, 3, 2, 1, 0)),
            ),
        ),  # fmt: skip
        Vote(
            "ferry-name", "What should the new ferry be called?", ("Heron", "Lantern", "Tidewater", "Morning Bell"),
            "Counted. Only the totals were opened: no single ballot was ever read.",
            opens=t + 3 * DAY, closes=t + 6 * DAY, voters=11, mode="pairwise", rule="ranked_pairs", truncation=False,
            rankings=spread((4, (2, 0, 1, 3)), (3, (0, 2, 3, 1)), (2, (1, 2, 0, 3)), (1, (3, 0, 2, 1))),
        ),
        Vote(
            "market-day", "Which day should the street market be?", ("Wednesday", "Friday", "Saturday", "Sunday"),
            "Closed. One of the two trustees needed has done their part, so the count is waiting.",
            opens=t + 8 * DAY, closes=t + 12 * DAY, voters=14,
            rankings=spread((4, (2, 3, 1)), (3, (3, 2)), (3, (1, 2, 0, 3)), (2, (0, 1))),
        ),
        Vote(
            "bus-shelter", "What color should the bus shelters be?", ("Green", "Yellow", "Grey"),
            "Called off. The trustees did not finish making the key before the opening time.",
            opens=t + 13 * DAY, closes=t + 15 * DAY, voters=4,
        ),
        Vote(
            "empty-lot", "What should go on the empty lot on Mill Street?",
            ("Community garden", "Playground", "Skate park", "Dog run", "Picnic tables"),
            "Open now. You can vote in this one.",
            opens=t + 16 * DAY, closes=FAR, voters=20,
            rankings=spread(
                (4, (0, 4, 1, 3, 2)), (3, (1, 0, 4, 2, 3)), (3, (2, 1, 4)), (2, (3, 0, 4)), (2, (4, 0, 1, 3, 2)), (1, (2,)), (1, ()),
            ),
        ),
        Vote(
            "pool-lanes", "How many pool lanes should be kept for lap swimming?", ("Two lanes", "Three lanes", "Four lanes"),
            "Ready, but not open yet.",
            opens=LATER, closes=LATER + 7 * DAY, voters=8,
        ),
        Vote(
            "mural-theme", "What should the mural on the water tower show?", ("Local birds", "The old mill", "The night sky", "A map of the town"),
            "Being set up. The registrar is still adding voters and one trustee has a step left.",
            opens=LATER + 30 * DAY, closes=LATER + 37 * DAY, voters=5,
        ),
    ]  # fmt: skip
    return {vote.slug: vote for vote in votes}


def record() -> dict[str, Any]:
    chain, votes = Recorder(), practice_votes()
    chain.block()
    for vote in votes.values():
        chain.create(vote)
    done = ("library-hours", "ferry-name", "market-day", "empty-lot", "pool-lanes")
    for slug in done:
        chain.ceremony(votes[slug])
        chain.roll(votes[slug])
    chain.ceremony(votes["bus-shelter"], steps=2)
    chain.roll(votes["bus-shelter"], seal=False)
    chain.ceremony(votes["mural-theme"], complete=False)
    chain.roll(votes["mural-theme"], seal=False)

    for slug in ("library-hours", "ferry-name"):
        chain.ballots(votes[slug])
    for slug in ("library-hours", "ferry-name"):
        chain.close(votes[slug])
        chain.decrypt(votes[slug], (1, 2) if slug == "library-hours" else (3, 1))
    chain.ballots(votes["market-day"])
    chain.close(votes["market-day"])
    chain.decrypt(votes["market-day"], (2,))
    chain.block(time_ms=votes["bus-shelter"].opens)
    chain.ballots(votes["empty-lot"])
    chain.block()

    expected = {
        "library-hours": "tallied", "ferry-name": "tallied", "market-day": "closed", "bus-shelter": "failed",
        "empty-lot": "open", "pool-lanes": "ready", "mural-theme": "setup",
    }  # fmt: skip
    for slug, status in expected.items():
        found = queries.get_status(chain.state, votes[slug].eid, chain.app.last_time_ms)
        if found != status:
            raise SystemExit(f"{slug}: {found}, not {status}")

    state = {key: value for key, value in chain.state.iter_prefix("")}
    return {
        "format": FORMAT,
        "version": VERSION,
        "genesis": chain.genesis.to_obj(),
        "validators": [{"public_key": k.public_key.hex(), "seed": k.seed.hex()} for k in chain.validator_keys],
        "state": state,
        "blocks": [
            {
                "header": block.header.to_obj(),
                "commit": commit.to_obj(),
                "txs": [{"tx_id": tx.tx_id.hex(), "type": tx.type} for tx in block.txs],
            }
            for block, commit in chain.blocks
        ],
        "explanations": {
            votes[slug].eid.hex(): explanation_obj(chain.state, votes[slug].eid) for slug in ("library-hours", "ferry-name")
        },
        "elections": [{"id": vote.eid.hex(), "note": vote.note, "slug": vote.slug} for vote in votes.values()],
        "secrets": {
            "admin": ADMIN.seed.hex(),
            "registrar": REGISTRAR.seed.hex(),
            "trustees": [
                {
                    "name": name, "seed": sign.seed.hex(), "sign_key": sign.public_key.hex(),
                    "transport_key": base_mul(transport).to_hex(), "transport_secret": f"{transport:064x}",
                }  # fmt: skip
                for name, sign, transport in zip(TRUSTEE_NAMES, TRUSTEE_SIGN, TRUSTEE_TRANSPORT)
            ],
            "sessions": {votes[slug].eid.hex(): [blob.hex() for blob in votes[slug].kept] for slug in ("empty-lot", "market-day", "mural-theme", "pool-lanes")},
            "voters": {
                votes[slug].eid.hex(): [f"{scalar(f'{slug}-voter-{i}'):064x}" for i in range(len(votes[slug].rankings), votes[slug].voters)]
                for slug in ("empty-lot", "pool-lanes")
            },
        },
    }


def check(data: Any) -> list[str]:
    """What is wrong with a recorded chain, as sentences; empty when it is sound."""
    problems: list[str] = []
    if not isinstance(data, dict) or data.get("format") != FORMAT or data.get("version") != VERSION:
        return ["not a practice chain"]
    genesis = Genesis.from_obj(data["genesis"])
    if genesis.chain_id != CHAIN:
        problems.append("the chain is not called 'practice'")
    previous = genesis.hash()
    for height, entry in enumerate(data["blocks"], start=1):
        header, commit = Header.from_obj(entry["header"]), Commit.from_obj(entry["commit"])
        if header.height != height or header.prev_hash != previous or not commit_finalises(commit, genesis, height, header.hash()):
            problems.append(f"block {height} does not follow or is not signed")
        previous = header.hash()
    state = State()
    for key, value in data["state"].items():
        state.set(key, value)
    if state.root() != Header.from_obj(data["blocks"][-1]["header"]).state_root:
        problems.append("the state is not the one the last block commits to")
    if data["blocks"][-1]["txs"]:
        problems.append("the last block is not empty")
    for item in data["elections"]:
        if queries.get_config(state, bytes.fromhex(item["id"])) is None:
            problems.append(f"election {item['slug']} is not in the state")
    for election_id, explanation in data["explanations"].items():
        if explanation_obj(state, bytes.fromhex(election_id)) != explanation:
            problems.append(f"the explanation of {election_id[:8]} is not what the code says today")
    transport = [int(trustee["transport_secret"], 16) for trustee in data["secrets"]["trustees"]]
    for election_id, blobs in data["secrets"]["sessions"].items():
        eid = bytes.fromhex(election_id)
        config, transcript = queries.get_config(state, eid), queries.get_dkg_transcript(state, eid)
        keys = [base_mul(secret) for secret in transport]
        assert config is not None and transcript is not None
        for index, blob in enumerate(blobs, start=1):
            session = TrusteeSession.restore(eid, config.threshold, keys, index, transport[index - 1], bytes.fromhex(blob))
            stored = state.get(f"election/{election_id}/dkg/keys")["verification_keys"][index - 1]
            if session.receive(transcript.commitments, transcript.shares) or base_mul(session.final_share()).to_hex() != stored:
                problems.append(f"what trustee {index} keeps for {election_id[:8]} does not belong to its key")
    return problems


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Record (or check) the practice chain of the website.")
    parser.add_argument("--check", action="store_true", help="verify the committed file; write nothing")
    parser.add_argument("--out", type=pathlib.Path, default=OUT)
    args = parser.parse_args(argv)
    if args.check:
        problems = check(json.loads(args.out.read_text(encoding="utf-8")))
        for problem in problems:
            print(f"practice chain: {problem}")
        print("practice chain: " + ("NOT sound" if problems else "sound"))
        return 1 if problems else 0
    data = record()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(canonical_bytes(data) + b"\n")
    print(f"{args.out}: {args.out.stat().st_size} bytes, {len(data['blocks'])} blocks, {len(data['state'])} state entries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
