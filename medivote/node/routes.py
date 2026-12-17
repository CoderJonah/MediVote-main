"""The election routes of a node's HTTP API: read-only views of the committed state.

``install_routes(node)`` adds them (it is what ``run_node(install_routes=...)``
wants).  Every route is a ``GET`` and answers::

    {"height": <the committed height the answer was read at>, "data": <the view's value>}

or ``404 not_found`` when the chain has no such election (or ring).  The
values are exactly what ``medivote.election``'s ``*_json`` functions return
(docs/TRANSACTIONS.md lists their fields); nothing here verifies or changes
anything, and only the last route computes.  ``height`` lets a client pair the
answer with the block it came from (``/v1/blocks/<height>``) and ask
``/v1/state`` for a proof.

==============================================  ================================  ===========================
route                                           query                             ``data``
==============================================  ================================  ===========================
``/v1/elections``                               none                              ``elections_json`` (a list)
``/v1/elections/<id>``                          none                              ``election_json``
``/v1/elections/<id>/ceremony``                 none                              ``ceremony_json``
``/v1/elections/<id>/roll``                     ``keys=0|1`` (default 1)          ``roll_json``
``/v1/elections/<id>/rings/<index>``            none                              ``ring_json``
``/v1/elections/<id>/ballots``                  ``start`` (0), ``limit`` (100)    ``ballots_json``
``/v1/elections/<id>/decryption``               ``start`` (0), ``limit`` (100)    ``decryption_json``
``/v1/elections/<id>/positions``                ``first`` (0), ``limit`` (512)    ``decryption_positions_json``
``/v1/elections/<id>/result``                   none                              ``result_json``
``/v1/elections/<id>/explanation``              none                              ``Explanation.to_obj()``
==============================================  ================================  ===========================

The explanation
---------------
``/v1/elections/<id>/explanation`` answers with the plain-language account of
the count, ``medivote.tally.explain(...).to_obj()``, once the election is
``tallied``; before that, and for a failed election, it is a 404 (code
``no_result`` when the election exists, ``not_found`` when it does not).  The
state stores the result, not the explanation, so this route counts again: from
the rankings the decryption opened (``encrypted_ranking``) or from the stored
pairwise matrix (``pairwise``), with the stored tie-break seed, and it answers
only if that count equals the stored one (otherwise a 500 that says nothing).
An election that was tallied without a single ballot is explained as a count
of no ballots.  The answer is the node's word, like every view: a client
compares its numbers with the result it has a proof for.  A tallied election
never changes, so the last :data:`EXPLANATION_CACHE` explanations are kept.
For the same reason a stored result that could not be explained once is not
counted again: the next requests for it get the same 500 at the cost of one
hash, and only the first failure is logged with its cause.

How large an answer can be (measured in ``tests/unit/test_review_routes.py``):
the roll of 20,000 keys with its rings is under 3.5 MB; an explanation was at
most about 0.8 MB; the ceremony of 32 trustees is under 0.5 MB; the overview of
the largest definition is under 128 kB; a full page of positions is under
0.5 MB.  Two pages can be larger.  One ballot signed over a ring of 256 is
about 18 kB (``encrypted_ranking``, 64 candidates) or 71 kB (``pairwise``, 10
candidates), so a page of the default 100 is at most about 7 MB, and a page of
``limit=512`` can reach 36 MB.  One decryption batch of 512 points is about
36 kB, so the default page is under 4 MB and a page of 512 full batches about
18 MB.  The voting page's client reads at most 8 MB: it can always read a
default page, not always a page of ``limit=512``.  A client of large rings or
of many batches asks for small pages.  ``/v1/elections`` lists every election
ever created without paging: it grows by up to 2 kB with each one.

Parameters are strict.  ``<id>`` is 64 lower-case hex digits.  A number is
plain decimal digits without sign, space or leading zero; ``start``, ``first``
and ``<index>`` are at most :data:`MAX_INDEX`, ``limit`` is 1 to
:data:`MAX_LIMIT`.  A parameter a route does not know, or one given twice, is
a 400: a misspelt ``limt=5`` must not quietly return the default page.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any, Callable, Mapping, Optional, Protocol

from ..codec import canonical_bytes, tagged_hash
from ..election import (
    ballots_json,
    ceremony_json,
    decryption_json,
    decryption_positions_json,
    election_json,
    elections_json,
    parse_election_id,
    result_json,
    ring_json,
    roll_json,
)
from ..election import queries, schema
from ..errors import MediVoteError, ValidationError
from ..protocol.election import MODE_ENCRYPTED_RANKING
from ..tally import explain, tally
from .rpc import Handler, Request, RpcError

MAX_INDEX = 10**8 - 1
MAX_LIMIT = 512
DEFAULT_LIMIT = 100
DEFAULT_POSITIONS_LIMIT = 512
#: How many explanations are kept (a tallied election never changes; each is a few kilobytes).
EXPLANATION_CACHE = 32

#: Every route this module adds, in the order it adds them: ``(method, pattern)``.
ELECTION_ROUTES: tuple[tuple[str, str], ...] = (
    ("GET", "/v1/elections"),
    ("GET", "/v1/elections/<id>"),
    ("GET", "/v1/elections/<id>/ceremony"),
    ("GET", "/v1/elections/<id>/roll"),
    ("GET", "/v1/elections/<id>/rings/<index>"),
    ("GET", "/v1/elections/<id>/ballots"),
    ("GET", "/v1/elections/<id>/decryption"),
    ("GET", "/v1/elections/<id>/positions"),
    ("GET", "/v1/elections/<id>/result"),
    ("GET", "/v1/elections/<id>/explanation"),
)

_NUMBER_RE = re.compile(r"0|[1-9][0-9]{0,8}")


class _TakesRoutes(Protocol):
    def add_route(self, method: str, pattern: str, handler: Handler) -> None: ...


def _number(text: Optional[str], name: str, low: int, high: int, default: int) -> int:
    """A decimal parameter between ``low`` and ``high``; ``default`` if it was not given."""
    if text is None:
        return default
    if not isinstance(text, str) or not _NUMBER_RE.fullmatch(text) or not low <= int(text) <= high:
        raise RpcError(400, "bad_parameter", f"{name} must be a decimal number between {low} and {high}")
    return int(text)


def _only(query: Mapping[str, str], allowed: tuple[str, ...]) -> None:
    """Refuse any query parameter the route does not take."""
    if not set(query) <= set(allowed):
        takes = ", ".join(allowed) if allowed else "no query parameters"
        raise RpcError(400, "bad_parameter", f"this route takes {takes}")


def _election_id(request: Request) -> bytes:
    try:
        return parse_election_id(request.params["id"])
    except ValidationError as exc:
        raise RpcError(400, "bad_election_id", "an election id is 64 lower-case hex digits") from exc


def _answer(request: Request, data: Any) -> dict[str, Any]:
    if data is None:
        raise RpcError(404, "not_found", "the chain has no such election")
    return {"data": data, "height": request.height}


def _elections(request: Request) -> Any:
    _only(request.query, ())
    return {"data": elections_json(request.state, request.time_ms), "height": request.height}


def _election(request: Request) -> Any:
    _only(request.query, ())
    return _answer(request, election_json(request.state, _election_id(request), request.time_ms))


def _ceremony(request: Request) -> Any:
    _only(request.query, ())
    return _answer(request, ceremony_json(request.state, _election_id(request)))


def _roll(request: Request) -> Any:
    _only(request.query, ("keys",))
    keys = request.query.get("keys", "1")
    if keys not in ("0", "1"):
        raise RpcError(400, "bad_parameter", "keys must be 0 or 1")
    return _answer(request, roll_json(request.state, _election_id(request), include_keys=keys == "1"))


def _ring(request: Request) -> Any:
    _only(request.query, ())
    election_id = _election_id(request)
    index = _number(request.params["index"], "a ring index", 0, MAX_INDEX, 0)
    data = ring_json(request.state, election_id, index)
    if data is None:
        raise RpcError(404, "not_found", "the chain has no such ring")
    return _answer(request, data)


def _paged(view: Callable[..., Any], first_name: str, default_limit: int) -> Handler:
    def handler(request: Request) -> Any:
        _only(request.query, (first_name, "limit"))
        election_id = _election_id(request)
        first = _number(request.query.get(first_name), first_name, 0, MAX_INDEX, 0)
        limit = _number(request.query.get("limit"), "limit", 1, MAX_LIMIT, default_limit)
        try:
            data = view(request.state, election_id, first, limit)
        except ValidationError as exc:  # the view's own bounds, should they ever be tighter than ours
            raise RpcError(400, "bad_parameter", f"{first_name} or limit is out of range") from exc
        return _answer(request, data)

    return handler


def _ballots(request: Request) -> Any:
    return _paged(ballots_json, "start", DEFAULT_LIMIT)(request)


def _decryption(request: Request) -> Any:
    return _paged(decryption_json, "start", DEFAULT_LIMIT)(request)


def _positions(request: Request) -> Any:
    return _paged(decryption_positions_json, "first", DEFAULT_POSITIONS_LIMIT)(request)


def _result(request: Request) -> Any:
    _only(request.query, ())
    return _answer(request, result_json(request.state, _election_id(request)))


_TAG_EXPLANATION_CACHE = "medivote/node/explanation-cache"
_explanations: "OrderedDict[bytes, dict[str, Any]]" = OrderedDict()
_TAG_UNEXPLAINED = "medivote/node/explanation-failed"
#: Stored results that could not be explained (at most :data:`EXPLANATION_CACHE`), so that asking again is cheap.
_unexplained: "OrderedDict[bytes, None]" = OrderedDict()


def _opened_rankings(view: Any, election_id: bytes) -> list[tuple[int, ...]]:
    """The rankings the decryption opened, in ballot order, without the spoiled ballots."""
    rankings: list[tuple[int, ...]] = []
    first = 1  # position 0 is the tie-break base
    while True:
        page = decryption_positions_json(view, election_id, first, MAX_LIMIT)
        if page is None:
            raise ValidationError("the election has no decryption record")
        for item in page["items"]:
            opened = item["opened"]
            if isinstance(opened, list):
                rankings.append(tuple(opened))
            elif opened is not False:  # False: a spoiled ballot, which is not counted
                raise ValidationError("a ballot of a tallied election was not opened")
        first += MAX_LIMIT
        if first >= page["positions"]:
            return rankings


def explanation_obj(view: Any, election_id: bytes) -> Optional[dict[str, Any]]:
    """``Explanation.to_obj()`` for a tallied election, or ``None`` (unknown, not tallied yet, failed).

    Counts again from what the state holds and raises :class:`ValidationError`
    if that count is not the stored one.  Pure but for the cache.
    """
    config, result = queries.get_config(view, election_id), queries.get_result(view, election_id)
    meta = queries.get_meta(view, election_id)
    if config is None or meta is None or result is None or meta["status"] != schema.STATUS_TALLIED:
        return None
    cache_key = tagged_hash(_TAG_EXPLANATION_CACHE, election_id, canonical_bytes(result))
    cached = _explanations.get(cache_key)
    if cached is not None:
        _explanations.move_to_end(cache_key)
        return cached
    n, rule, stored = config.n_candidates, config.tally_rule, result["tally"]
    ranked = config.ballot_mode == MODE_ENCRYPTED_RANKING
    if stored is None:  # tallied without a ballot: nothing was decrypted and there is no seed
        if result["ballots"] != 0:
            raise ValidationError("a stored result has ballots but no count")
        outcome = (
            tally(rule, n, rankings=[], allow_unseeded=True)
            if ranked
            else tally(rule, n, pairwise=result["pairwise"], allow_unseeded=True)
        )
    else:
        seed = bytes.fromhex(result["tie_seed"])
        if ranked:
            outcome = tally(rule, n, rankings=_opened_rankings(view, election_id), tie_seed=seed)
        else:
            outcome = tally(rule, n, pairwise=result["pairwise"], tie_seed=seed)
        if outcome.to_obj() != stored:
            raise ValidationError("the count made for the explanation is not the stored one")
    if [list(row) for row in outcome.pairwise] != result["pairwise"] or outcome.winner != result["winner"]:
        raise ValidationError("the count made for the explanation is not the stored one")
    obj = explain(outcome, config.candidates).to_obj()
    _explanations[cache_key] = obj
    while len(_explanations) > EXPLANATION_CACHE:
        _explanations.popitem(last=False)
    return obj


def _explanation(request: Request) -> Any:
    _only(request.query, ())
    election_id = _election_id(request)
    if result_json(request.state, election_id) is None:
        raise RpcError(404, "not_found", "the chain has no such election")
    stored = queries.get_result(request.state, election_id)
    failed = None if stored is None else tagged_hash(_TAG_UNEXPLAINED, election_id, canonical_bytes(stored))
    if failed is not None and failed in _unexplained:
        # Found impossible before, and a tallied election never changes: the same answer as the
        # first time, without counting every ballot again and without another traceback in the log.
        _unexplained.move_to_end(failed)
        raise RpcError(500, "internal", "internal error")
    try:
        data = explanation_obj(request.state, election_id)
    except MediVoteError as exc:  # the stored result cannot be explained: say nothing about why
        if failed is not None:
            _unexplained[failed] = None
            while len(_unexplained) > EXPLANATION_CACHE:
                _unexplained.popitem(last=False)
        raise RuntimeError("the stored result cannot be explained") from exc
    if data is None:
        raise RpcError(404, "no_result", "the election has no result (yet)")
    return {"data": data, "height": request.height}


_HANDLERS: tuple[Handler, ...] = (
    _elections,
    _election,
    _ceremony,
    _roll,
    _ring,
    _ballots,
    _decryption,
    _positions,
    _result,
    _explanation,
)


def install_routes(node: _TakesRoutes) -> None:
    """Add the election routes to ``node`` (a ``Node`` or an ``RpcServer``): all ``GET``, all read-only."""
    for (method, pattern), handler in zip(ELECTION_ROUTES, _HANDLERS, strict=True):
        node.add_route(method, pattern, handler)
