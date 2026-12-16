"""The election routes of a node's HTTP API: read-only views of the committed state.

``install_routes(node)`` adds them (it is what ``run_node(install_routes=...)``
wants).  Every route is a ``GET`` and answers::

    {"height": <the committed height the answer was read at>, "data": <the view's value>}

or ``404 not_found`` when the chain has no such election (or ring).  The
values are exactly what ``medivote.election``'s ``*_json`` functions return
(docs/TRANSACTIONS.md lists their fields); nothing here computes, verifies or
changes anything.  ``height`` lets a client pair the answer with the block it
came from (``/v1/blocks/<height>``) and ask ``/v1/state`` for a proof.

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
==============================================  ================================  ===========================

Parameters are strict.  ``<id>`` is 64 lower-case hex digits.  A number is
plain decimal digits without sign, space or leading zero; ``start``, ``first``
and ``<index>`` are at most :data:`MAX_INDEX`, ``limit`` is 1 to
:data:`MAX_LIMIT`.  A parameter a route does not know, or one given twice, is
a 400: a misspelt ``limt=5`` must not quietly return the default page.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Mapping, Optional, Protocol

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
from ..errors import ValidationError
from .rpc import Handler, Request, RpcError

MAX_INDEX = 10**8 - 1
MAX_LIMIT = 512
DEFAULT_LIMIT = 100
DEFAULT_POSITIONS_LIMIT = 512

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
)


def install_routes(node: _TakesRoutes) -> None:
    """Add the election routes to ``node`` (a ``Node`` or an ``RpcServer``): all ``GET``, all read-only."""
    for (method, pattern), handler in zip(ELECTION_ROUTES, _HANDLERS, strict=True):
        node.add_route(method, pattern, handler)
