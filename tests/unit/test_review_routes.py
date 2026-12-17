"""Round 6 review of the election routes: each promise of ``medivote/node/routes.py`` tried to be broken.

What is tried here:

* paging can neither skip nor repeat an entry, at any page size and from any start;
* a parameter is plain ASCII decimal digits or it is refused (no sign, no space, no other script's digits);
* the handlers read nothing but the elections' part of the chain state, and the module reaches for nothing else;
* how large an answer can get (long names, a full ring, the largest roll);
* a stored result that cannot be explained is counted once, not on every request.

One test is marked ``xfail(strict=True)``: it states a fault that is not repaired, and its reason says why.
"""
import ast
import dataclasses
import json
import re
import types
from pathlib import Path

import pytest

from medivote.codec import canonical_bytes
from medivote.election import queries, schema
from medivote.errors import ValidationError
from medivote.node import routes
from medivote.node.routes import DEFAULT_LIMIT, EXPLANATION_CACHE, MAX_INDEX, MAX_LIMIT
from medivote.node.rpc import Request, RpcError
from medivote.protocol.election import MAX_NAME_CHARS, MAX_RING_SIZE, MAX_TITLE_CHARS
from medivote.tally.report import MAX_NAME_LENGTH

from .test_election_support import World
from .test_node_routes import Serving, run
from .test_node_support import http

ROOT = Path(__file__).resolve().parents[2]
RANKINGS = [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2), (2, 1, 0, 3), (1, 3, 0, 2), (3, 2, 1, 0), (0,), (2, 0), (1, 0, 3, 2)]

#: What follows ``/v1/elections/<id>`` and the handler that answers it.
HANDLERS = {
    "": routes._election,
    "/ceremony": routes._ceremony,
    "/roll": routes._roll,
    "/rings/<index>": routes._ring,
    "/ballots": routes._ballots,
    "/decryption": routes._decryption,
    "/positions": routes._positions,
    "/result": routes._result,
    "/explanation": routes._explanation,
}
#: The three paged routes: the name of the first-entry parameter, of the list, of the total, of an entry's number.
PAGED = {
    "/ballots": ("start", "ballots", "count", "index"),
    "/decryption": ("start", "batches", "batch_count", "sequence"),
    "/positions": ("first", "items", "positions", "position"),
}


def call(world, tail, query=None, *, index="0", state=None, election_id=None):
    """The handler of ``tail`` on ``world``'s state, as the server would call it."""
    eid = world.eid.hex() if election_id is None else election_id
    params = {"id": eid, "index": index} if tail == "/rings/<index>" else {"id": eid}
    path = f"/v1/elections/{eid}{tail.replace('<index>', index)}"
    request = Request("GET", path, params, query or {}, None, world.state if state is None else state, world.app.height, world.now)
    return HANDLERS[tail](request)


def refused(world, tail, query=None, **kwargs):
    """The code of the 400 that ``tail`` answers with."""
    with pytest.raises(RpcError) as caught:
        call(world, tail, query, **kwargs)
    assert caught.value.status == 400, (tail, query, kwargs)
    return caught.value.code


def changed(world, **changes):
    """``world`` with another election definition (before anything is on its chain)."""
    world.config = dataclasses.replace(world.config, **changes)
    world.eid = world.config.election_id
    return world


def add_roll(world):
    """Every voter of ``world`` on the roll (a ``roll_add`` carries at most ``MAX_ROLL_ADD`` keys), sealed, with rings."""
    world.create().run_dkg()
    for at in range(0, len(world.voters), schema.MAX_ROLL_ADD):
        world.block([world.tx_roll_add(voters=world.voters[at : at + schema.MAX_ROLL_ADD])])
    world.block([world.tx_roll_seal()])
    return world.run_seed()


def page_client_limit():
    """The most bytes of one answer the voting page's client reads (``MAX_RESPONSE_BYTES`` of ``api.mjs``)."""
    text = (ROOT / "web" / "js" / "medivote" / "api.mjs").read_text(encoding="utf-8")
    found = re.search(r"^export const MAX_RESPONSE_BYTES = (\d+) \* 1024 \* 1024;$", text, re.MULTILINE)
    assert found is not None
    return int(found.group(1)) * 1024 * 1024


@pytest.fixture(autouse=True)
def nothing_kept():
    """Each test starts and ends without a kept explanation or a remembered failure."""
    routes._explanations.clear()
    routes._unexplained.clear()
    yield
    routes._explanations.clear()
    routes._unexplained.clear()


@pytest.fixture(scope="module")
def finished():
    """A tallied election with nine ballots (ten decryption positions, two batches)."""
    world = World(mode="encrypted_ranking", label="review-paging", n_voters=len(RANKINGS))
    world.setup().open().vote(RANKINGS).close().decrypt((1, 2))
    assert world.status() == "tallied"
    return world


# -- paging --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tail", sorted(PAGED))
def test_pages_put_together_are_the_whole_list_whatever_the_page_size(finished, tail):
    first_name, list_name, total_name, number_name = PAGED[tail]
    whole = call(finished, tail, {first_name: "0", "limit": str(MAX_LIMIT)})
    total = whole["data"][total_name]
    everything = whole["data"][list_name]
    assert len(everything) == total >= 2
    assert [entry[number_name] for entry in everything] == list(range(total))  # numbered without a gap
    for limit in (1, 2, 3, 7, MAX_LIMIT):
        got, at, requests = [], 0, 0
        while at < total:
            data = call(finished, tail, {first_name: str(at), "limit": str(limit)})["data"]
            page = data[list_name]
            assert data[total_name] == total and data[first_name] == at
            assert len(page) == min(limit, total - at)  # a page is short only at the end
            got.extend(page)
            at += len(page)
            requests += 1
        assert requests == -(-total // limit)
        assert canonical_bytes(got) == canonical_bytes(everything), (tail, limit)  # nothing skipped, nothing twice


@pytest.mark.parametrize("tail", sorted(PAGED))
def test_a_page_from_any_start_is_that_slice_and_past_the_end_it_is_empty(finished, tail):
    first_name, list_name, total_name, _ = PAGED[tail]
    everything = call(finished, tail, {first_name: "0", "limit": str(MAX_LIMIT)})["data"][list_name]
    total = len(everything)
    for start in (0, 1, total - 1, total, total + 1, MAX_INDEX):
        for limit in (1, 4, MAX_LIMIT):
            data = call(finished, tail, {first_name: str(start), "limit": str(limit)})["data"]
            assert data[list_name] == everything[start : start + limit], (start, limit)
            assert data[total_name] == total  # the total does not depend on the page asked for
    # Without parameters: the first page of the default size.
    assert call(finished, tail)["data"][list_name] == everything[: max(DEFAULT_LIMIT, routes.DEFAULT_POSITIONS_LIMIT)]


def test_the_default_page_sizes_are_within_the_limit():
    assert 1 <= DEFAULT_LIMIT <= MAX_LIMIT and 1 <= routes.DEFAULT_POSITIONS_LIMIT <= MAX_LIMIT
    assert MAX_LIMIT == queries.MAX_PAGE  # the route asks the view for no more than the view gives


# -- parameters ----------------------------------------------------------------------------------------

#: Texts that a lenient parser (``int()``, ``str.isdigit()``) would take for a number.
NOT_A_NUMBER = [
    "", " ", "+1", "-1", "-0", " 1", "1 ", "\t1", "1\n", "01", "00", "1.0", "1e3", "0x1", "0b1", "1_0", "1,0",
    "\uff11",  # FULLWIDTH DIGIT ONE: int() reads it as 1
    "\u0661",  # ARABIC-INDIC DIGIT ONE: int() reads it as 1
    "\u00b2",  # SUPERSCRIPT TWO: str.isdigit() says yes
    "1\u0000", "١٢", "one", "None", "true", "NaN", "Infinity",
    "100000000",  # one more than MAX_INDEX
    "99999999999999999999999999999999999999",
]  # fmt: skip


@pytest.mark.parametrize("tail", sorted(PAGED))
def test_a_number_is_plain_decimal_digits_or_it_is_refused(finished, tail):
    first_name = PAGED[tail][0]
    for text in NOT_A_NUMBER:
        assert refused(finished, tail, {first_name: text}) == "bad_parameter", repr(text)
        if text != "100000000":  # (as a limit that one is refused for its size, below)
            assert refused(finished, tail, {"limit": text}) == "bad_parameter", repr(text)
    for text in ("0", str(MAX_LIMIT + 1), "100000000"):
        assert refused(finished, tail, {"limit": text}) == "bad_parameter", text
    for text in ("0", "1", str(MAX_INDEX)):
        assert call(finished, tail, {first_name: text})["data"][first_name] == int(text)
    for text in ("1", str(MAX_LIMIT)):
        call(finished, tail, {"limit": text})
    # A name the route does not know is refused, however close it is to one it knows.
    for name in ("limt", "Limit", "limit ", "LIMIT", first_name.upper(), first_name + "[]", "offset", "page", ""):
        assert refused(finished, tail, {name: "1"}) == "bad_parameter", name
    other = "first" if first_name == "start" else "start"
    assert refused(finished, tail, {other: "0"}) == "bad_parameter"


def test_a_ring_index_and_the_keys_switch_are_as_strict(finished):
    assert call(finished, "/rings/<index>", index="0")["data"]["index"] == 0
    for text in NOT_A_NUMBER:
        assert refused(finished, "/rings/<index>", index=text) == "bad_parameter", repr(text)
    with pytest.raises(RpcError) as caught:  # a number, but the election has no such ring
        call(finished, "/rings/<index>", index=str(MAX_INDEX))
    assert (caught.value.status, caught.value.code) == (404, "not_found")
    assert call(finished, "/roll", {"keys": "0"})["data"]["keys"] == []
    assert len(call(finished, "/roll", {"keys": "1"})["data"]["keys"]) == len(RANKINGS)
    for text in ("", "2", "01", "00", "true", "yes", "\uff11", " 1", "1 ", "-1", "+1"):
        assert refused(finished, "/roll", {"keys": text}) == "bad_parameter", repr(text)
    for tail in ("", "/ceremony", "/result", "/explanation", "/rings/<index>"):  # these take no parameter at all
        assert refused(finished, tail, {"limit": "1"}) == "bad_parameter", tail
        assert refused(finished, tail, {"keys": "1"}) == "bad_parameter", tail


@pytest.mark.parametrize("tail", sorted(HANDLERS))
def test_an_election_id_is_64_lower_case_hex_digits_or_it_is_refused(finished, tail):
    good = finished.eid.hex()
    bad = [good.upper(), good[:-1], good + "0", "g" + good[1:], " " + good[1:], good[:-1] + "\n", "0x" + good[2:],
           "\uff10" + good[1:], "", "elections"]  # fmt: skip
    for text in bad:
        assert refused(finished, tail, election_id=text) == "bad_election_id", repr(text)
    call(finished, tail)  # and the real one is answered


def test_strict_parameters_over_http(tmp_path):
    """The same over a real socket: what the server makes of a query string before the handler sees it."""

    async def scenario():
        async with Serving(tmp_path) as s:
            base = f"/v1/elections/{s.eid}/ballots"
            for query in (
                "start=0&start=0",  # given twice
                "limit=1&limit=1",
                "start=%EF%BC%91",  # a percent-encoded FULLWIDTH DIGIT ONE
                "start=%2B1",  # +1
                "start=+1",  # a plus is a space in a form, a plus elsewhere: neither is a number
                "start=1%20",
                "start=1%00",
                "limit=0",
                "limit=513",
                "start",  # a name without a value
                "start=",
                "=1",
                "limit=1&",
                "&limit=1",
                "limit=1;start=0",
            ):
                status, _, body = await http(s.port, "GET", f"{base}?{query}")
                assert status == 400, query
                assert set(json.loads(body)) == {"error"}, query
            status, _, body = await http(s.port, "GET", f"{base}?start=0&limit=1")
            assert status == 200 and json.loads(body)["data"]["ballots"] == []

    run(scenario())


# -- nothing but the chain's election state -------------------------------------------------------------


class Watched:
    """A state that notes every key and every attribute a handler reaches for."""

    def __init__(self, state):
        self._state, self.keys, self.used = state, [], set()

    def get(self, key, *args):
        self.used.add("get")
        self.keys.append(key)
        return self._state.get(key, *args)

    def iter_prefix(self, prefix, *args, **kwargs):
        self.used.add("iter_prefix")
        self.keys.append(prefix)
        return self._state.iter_prefix(prefix, *args, **kwargs)

    def __getattr__(self, name):
        self.used.add(name)
        return getattr(self._state, name)


def test_the_handlers_read_only_election_entries_of_the_state_and_only_read(finished):
    watched = Watched(finished.state)
    for tail in HANDLERS:
        assert set(call(finished, tail, state=watched)) == {"data", "height"}
    listing = routes._elections(Request("GET", "/v1/elections", {}, {}, None, watched, finished.app.height, finished.now))
    assert [entry["election_id"] for entry in listing["data"]] == [finished.eid.hex()]
    assert watched.used <= {"get", "iter_prefix"}, watched.used  # nothing that writes, nothing else at all
    mine = f"election/{finished.eid.hex()}/"
    assert watched.keys and all(isinstance(key, str) for key in watched.keys)
    for key in watched.keys:
        # This election's own entries, or the list of every election: no account, validator or node entry.
        assert key.startswith(mine) or key.startswith("index/election/"), key


def test_the_module_reaches_for_nothing_but_the_views_the_count_and_the_server_types():
    """No file, no socket, no clock, no log, no key store: a handler can only say what the state says."""
    tree = ast.parse((ROOT / "medivote" / "node" / "routes.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Name):
            assert node.id not in ("open", "eval", "exec", "compile", "__import__", "getattr", "globals"), node.id
    assert imported == {
        "__future__", "re", "collections", "typing",
        "..codec", "..election", "..errors", "..protocol.election", "..tally", ".rpc",
    }  # fmt: skip
    # Of a request a handler uses the state, the height, the block time and the parsed parameters: never the body.
    used = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name) and node.value.id == "request"}  # fmt: skip
    assert used == {"state", "height", "time_ms", "query", "params"}


# -- how large an answer can get ------------------------------------------------------------------------


def test_the_longest_names_make_an_explanation_of_under_a_megabyte():
    """64 candidates with the longest names an explanation takes, in characters of four bytes each."""
    names = tuple(chr(0x20000 + i) * MAX_NAME_LENGTH for i in range(64))
    world = changed(World(mode="encrypted_ranking", label="review-long", n_candidates=64, n_voters=4),
                    title="\U00020000" * MAX_TITLE_CHARS, candidates=names)  # fmt: skip
    world.setup().open().vote([tuple(range(64)), (63, 0), (5,), tuple(reversed(range(64)))]).close().decrypt((1, 2))
    assert world.status() == "tallied"
    size = len(canonical_bytes(call(world, "/explanation")))
    assert 256 * 1024 < size < 1024 * 1024 < page_client_limit(), size  # about 0.8 MB


def test_the_largest_definition_makes_answers_of_at_most_half_a_megabyte():
    """Every text at its longest, 64 candidates, 32 trustees who all must take part: each answer measured."""
    trustees = 32
    world = World(mode="encrypted_ranking", label="review-largest", n_candidates=64, n_voters=4, n_trustees=trustees,
                  threshold=trustees)  # fmt: skip
    changed(
        world,
        title="\U00020000" * MAX_TITLE_CHARS,
        candidates=tuple(chr(0x20000 + i) * MAX_NAME_CHARS for i in range(64)),
        trustees=tuple(dataclasses.replace(t, name=chr(0x20100 + i) * MAX_NAME_CHARS) for i, t in enumerate(world.config.trustees)),
    )

    def each(make, at_once=2):  # a block has no room for 32 of these at once
        for first in range(1, trustees + 1, at_once):
            world.block([make(i) for i in range(first, min(trustees, first + at_once - 1) + 1)])

    world.create().make_sessions()
    each(world.tx_precommit)
    each(world.tx_commit)
    each(world.tx_shares, 1)
    world.receive_all()
    each(world.tx_ready)
    world.block([world.tx_roll_add()])
    world.block([world.tx_roll_seal()])
    each(world.tx_seed_share)
    world.open().vote([tuple(range(64)), (63, 0), (5,), tuple(reversed(range(64)))]).close()
    each(world.tx_decrypt, 1)
    assert world.status() == "tallied"
    sizes = {tail: len(canonical_bytes(call(world, tail))) for tail in HANDLERS if tail != "/explanation"}
    listing = routes._elections(Request("GET", "/v1/elections", {}, {}, None, world.state, world.app.height, world.now))
    assert len(listing["data"]) == 1
    entry = len(canonical_bytes(listing))
    assert sizes.pop("/ceremony") < 512 * 1024  # every trustee's commitments and its sealed share for every other
    assert max(sizes.values()) == sizes[""] < 128 * 1024, sizes  # the overview repeats the whole definition
    # The list of all elections is not paged, but an entry is small: the page's client reads thousands of them.
    assert entry < 2048 and page_client_limit() // 2048 >= 4096, entry


@pytest.fixture(scope="module")
def largest_ballots():
    """Bytes of one accepted ballot in the ballots answer, signed over a full ring, for each ballot mode."""
    out = {}
    for mode, n in (("encrypted_ranking", 64), ("pairwise", 10)):  # the most candidates each mode allows
        world = add_roll(World(mode=mode, label=f"review-ring-{mode}", n_voters=MAX_RING_SIZE, ring_size=MAX_RING_SIZE,
                               n_candidates=n)).open()  # fmt: skip
        world.block([world.tx_ballot(0, tuple(range(n)))])
        world.block([world.tx_ballot(1, tuple(reversed(range(n))))])
        data = call(world, "/ballots")["data"]
        assert data["count"] == 2 and len(call(world, "/rings/<index>")["data"]["members"]) == MAX_RING_SIZE
        empty = len(canonical_bytes(dict(data, ballots=[])))
        out[mode] = (len(canonical_bytes(data)) - empty + 1) // 2
    return out


def test_a_page_of_ballots_is_bounded_and_the_default_page_fits_the_pages_client(largest_ballots):
    """Measured, not guessed: a ballot over a ring of 256 is about 18 kB (ranked) or 71 kB (pairwise)."""
    largest = max(largest_ballots.values())
    assert 60_000 < largest_ballots["pairwise"] < 80_000 and 15_000 < largest_ballots["encrypted_ranking"] < 20_000
    assert MAX_LIMIT * largest < 40 * 1024 * 1024  # the largest answer any route can give: under 40 MB
    assert DEFAULT_LIMIT * largest + 4096 < page_client_limit()  # a page asked for without a limit can be read


@pytest.mark.xfail(
    strict=True,
    reason="not repaired, a decision is needed: with limit=512 a page of ballots signed over large rings is up to "
    "about 36 MB (pairwise) or 9 MB (ranked), more than the 8 MB the page's client reads (a page of 512 full "
    "decryption batches, about 18 MB, likewise); making the node answer with fewer entries than asked for would "
    "change what a client may assume about a page",
)
def test_the_largest_page_of_ballots_fits_what_the_pages_client_reads(largest_ballots):
    assert MAX_LIMIT * min(largest_ballots.values()) < page_client_limit()


@pytest.mark.slow
def test_the_largest_roll_is_one_answer_the_pages_client_can_read():
    """20,000 keys on the roll (the most the chain takes), in rings of 256: the roll answer with every key and ring."""
    # (One roll_add a block and a second a block: the election must open later than the hundred blocks that takes.)
    world = add_roll(World(mode="encrypted_ranking", label="review-roll", n_voters=schema.MAX_ROLL_KEYS,
                           ring_size=MAX_RING_SIZE, opens_in=10_000_000))  # fmt: skip
    answer = call(world, "/roll")
    assert len(answer["data"]["keys"]) == schema.MAX_ROLL_KEYS == sum(len(ring) for ring in answer["data"]["rings"])
    size = len(canonical_bytes(answer))
    assert 2_000_000 < size < 3_500_000 < page_client_limit(), size
    assert len(canonical_bytes(call(world, "/roll", {"keys": "0"}))) < 16 * 1024  # and without the keys it is small
    last = str(len(answer["data"]["rings"]) - 1)
    assert len(canonical_bytes(call(world, "/rings/<index>", index=last))) < 64 * 1024  # one ring, however long the roll


@pytest.mark.slow
def test_a_full_decryption_batch_and_a_full_page_of_positions_are_bounded():
    """600 ballots, so that a batch holds the most points it may (512) and a page of positions is full."""
    voters = 600
    world = add_roll(World(mode="encrypted_ranking", label="review-batches", n_voters=voters, opens_in=10_000_000)).open()
    for first in range(0, voters, 10):
        world.block([world.tx_ballot(v, (v % 4, (v + 1) % 4)) for v in range(first, first + 10)])
    world.close()
    largest = schema.CHUNK
    for trustee in (1, 2):
        world.block([world.tx_decrypt(trustee, 0, largest)])
        world.block([world.tx_decrypt(trustee, largest, voters + 1 - largest)])
    assert world.status() == "tallied"
    data = call(world, "/decryption")["data"]
    assert [batch["count"] for batch in data["batches"]] == [largest, voters + 1 - largest] * 2
    batch = max(len(canonical_bytes(entry)) for entry in data["batches"])
    assert 30_000 < batch < 40_000, batch  # about 36 kB
    assert DEFAULT_LIMIT * batch + 4096 < page_client_limit()  # the default page can always be read by the page's client
    assert MAX_LIMIT * batch < 20 * 1024 * 1024  # the largest page: under 20 MB (and more than that client reads)
    page = call(world, "/positions", {"first": "0", "limit": str(MAX_LIMIT)})["data"]
    assert len(page["items"]) == MAX_LIMIT
    # With 32 trustees an entry lists up to 30 more batch numbers of at most 9 characters each.
    assert len(canonical_bytes(page)) + MAX_LIMIT * 30 * 9 < 512 * 1024


# -- a result that cannot be explained --------------------------------------------------------------------


class Altered:
    """A state with another value under one key."""

    def __init__(self, state, key, value):
        self._state, self._key, self._value = state, key, value

    def get(self, name, *args):
        return self._value if name == self._key else self._state.get(name, *args)

    def __getattr__(self, name):
        return getattr(self._state, name)


def wrong_result(world, shift=1):
    """``world``'s state with a stored result that names another winner."""
    key = schema.k_result(world.eid)
    stored = json.loads(json.dumps(world.state.get(key)))
    stored["winner"] = stored["tally"]["winner"] = (stored["winner"] + shift) % world.config.n_candidates
    return Altered(world.state, key, stored)


def test_a_result_that_cannot_be_explained_is_counted_once(finished, monkeypatch):
    lying = wrong_result(finished)
    with pytest.raises(Exception) as first:
        call(finished, "/explanation", state=lying)
    assert not isinstance(first.value, RpcError)  # the server logs it with its cause and answers the 500 that says nothing
    assert isinstance(first.value.__cause__, ValidationError)

    def no_recount(*args, **kwargs):
        raise AssertionError("counted again")

    monkeypatch.setattr(routes, "tally", no_recount)
    monkeypatch.setattr(routes, "explanation_obj", no_recount)
    for _ in range(3):
        with pytest.raises(RpcError) as again:
            call(finished, "/explanation", state=lying)
        # Exactly what the server answers for the first failure: status, code and message.
        assert (again.value.status, again.value.code, str(again.value)) == (500, "internal", "internal error")
        assert again.value.__cause__ is None and getattr(again.value, "retry_after", None) is None
    monkeypatch.undo()
    # The failure is remembered for that stored result only: the real one is explained as before.
    stored = queries.get_result(finished.state, finished.eid)
    assert call(finished, "/explanation")["data"]["facts"]["winner"] == stored["winner"]
    assert len(routes._unexplained) == 1 and len(routes._explanations) == 1


def test_remembered_failures_are_bounded_and_never_hide_a_result_that_can_be_explained(finished, monkeypatch):
    seen = 0

    def failing(view, election_id):
        nonlocal seen
        seen += 1
        raise ValidationError("cannot")

    monkeypatch.setattr(routes, "explanation_obj", failing)
    key = schema.k_result(finished.eid)
    for i in range(EXPLANATION_CACHE + 9):
        with pytest.raises(RuntimeError):
            call(finished, "/explanation", state=Altered(finished.state, key, {"n": i}))
    assert seen == EXPLANATION_CACHE + 9 and len(routes._unexplained) == EXPLANATION_CACHE
    with pytest.raises(RpcError):  # the newest is remembered
        call(finished, "/explanation", state=Altered(finished.state, key, {"n": EXPLANATION_CACHE + 8}))
    with pytest.raises(RuntimeError):  # the oldest was dropped: it is tried (and logged) once more, no worse
        call(finished, "/explanation", state=Altered(finished.state, key, {"n": 0}))
    assert seen == EXPLANATION_CACHE + 10
    # Before there is a result nothing is remembered: an election that is not tallied yet is asked again every time.
    with pytest.raises(RuntimeError):
        call(finished, "/explanation", state=Altered(finished.state, key, None))
    with pytest.raises(RuntimeError):
        call(finished, "/explanation", state=Altered(finished.state, key, None))
    assert seen == EXPLANATION_CACHE + 12
    monkeypatch.undo()
    assert call(finished, "/explanation")["data"]["candidates"] == list(finished.config.candidates)
    # The same stored result under another election's id is another entry.
    other = World(mode="encrypted_ranking", label="review-other")
    assert routes.tagged_hash(routes._TAG_UNEXPLAINED, finished.eid, b"x") != routes.tagged_hash(routes._TAG_UNEXPLAINED, other.eid, b"x")


def test_over_http_the_repeated_failure_is_the_same_answer_and_one_log_entry(tmp_path, monkeypatch, caplog):
    calls = []

    def broken(view, election_id):
        calls.append(election_id)
        raise ValidationError("the count made for the explanation is not the stored one: /secret/path")

    monkeypatch.setattr(routes, "explanation_obj", broken)
    # Only for this module: the election of ``Serving`` has no result, and this test needs one that cannot be explained.
    monkeypatch.setattr(routes, "queries", types.SimpleNamespace(get_result=lambda view, election_id: {"winner": 0}))

    async def scenario():
        async with Serving(tmp_path) as s:
            answers = [await http(s.port, "GET", f"/v1/elections/{s.eid}/explanation") for _ in range(4)]
            for status, headers, body in answers:
                assert status == 500 and json.loads(body) == {"error": {"code": "internal", "message": "internal error"}}
                assert b"secret" not in body and headers["content-type"] == "application/json"
            assert len({body for _, _, body in answers}) == 1
            # The headers of the first failure and of the repeated one are the same too (but for nothing at all).
            assert answers[0][1] == answers[3][1]

    with caplog.at_level("ERROR", logger="medivote.node.rpc"):
        run(scenario())
    assert len(calls) == 1  # asked four times, tried once
    logged = [record for record in caplog.records if record.name == "medivote.node.rpc" and record.exc_info]
    assert len(logged) == 1  # and the cause is in the log once, not once for every request


def long_named(label):
    """A tallied election in which one candidate's name is as long as a definition may make it."""
    names = ("A" * MAX_NAME_CHARS, "Bo", "Cy", "Di")
    world = changed(World(mode="encrypted_ranking", label=label), candidates=names)
    world.setup().open().vote([(0, 1, 2, 3), (1, 0), (0, 2)]).close().decrypt((1, 2))
    assert world.status() == "tallied" and world.config.candidates == names
    return world


def test_an_election_with_the_longest_candidate_name_is_explained():
    """Was a strict xfail: the explanation allowed names of 80 characters and an election's definition 100,
    so the explanation of an election with a longer name was a 500 for ever.  Both are 100 now."""
    assert MAX_NAME_LENGTH == MAX_NAME_CHARS  # the two limits that disagreed
    world = long_named("review-long-name")
    assert call(world, "/explanation")["data"]["candidates"] == list(world.config.candidates)


def test_a_stored_result_that_cannot_be_explained_costs_one_count_and_says_nothing(monkeypatch):
    """What the node does for a stored result that cannot be explained: fail once with a cause, then cheaply."""
    world = long_named("review-long-name-cost")
    assert call(world, "/result")["data"]["result"]["winner"] == 0  # the result itself is served

    def refuse(*args, **kwargs):
        raise ValidationError("a candidate name is longer than 80 characters")

    monkeypatch.setattr(routes, "explain", refuse)
    with pytest.raises(RuntimeError) as first:
        call(world, "/explanation")
    assert "80" in str(first.value.__cause__) and "80" not in str(first.value)
    monkeypatch.setattr(routes, "tally", lambda *args, **kwargs: pytest.fail("counted again"))
    with pytest.raises(RpcError) as again:
        call(world, "/explanation")
    assert (again.value.status, again.value.code, str(again.value)) == (500, "internal", "internal error")
