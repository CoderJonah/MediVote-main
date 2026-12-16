"""``rpc.allowed_hosts`` in a node's configuration: what is accepted, and that older files stay as they were."""
import json

import pytest

from medivote.errors import ValidationError
from medivote.node.config import MAX_ALLOWED_HOSTS, NodeConfig, check_allowed_hosts


def test_the_key_is_optional_and_is_written_only_when_it_is_set():
    plain = NodeConfig()
    assert plain.rpc_allowed_hosts is None
    assert set(plain.to_obj()["rpc"]) == {"cors_origin", "host", "port", "static_dir"}  # as before this key existed
    assert b"allowed_hosts" not in plain.encode()
    assert NodeConfig.decode(plain.encode()) == plain and NodeConfig.decode(b"{}") == plain
    named = NodeConfig(rpc_allowed_hosts=["vote.example.org", "[::1]", "10.0.0.7"])
    assert named.rpc_allowed_hosts == ("vote.example.org", "[::1]", "10.0.0.7")  # a tuple, whatever was given
    assert named.to_obj()["rpc"]["allowed_hosts"] == ["vote.example.org", "[::1]", "10.0.0.7"]
    assert NodeConfig.decode(named.encode()) == named and NodeConfig.from_obj(named.to_obj()) == named
    assert NodeConfig.decode(b'{"rpc": {"allowed_hosts": ["*"]}}').rpc_allowed_hosts == ("*",)
    assert NodeConfig.decode(b'{"rpc": {"allowed_hosts": null}}') == plain
    assert json.loads(named.encode())["rpc"]["host"] == "127.0.0.1"


@pytest.mark.parametrize(
    "bad",
    [
        [],
        "vote.example.org",
        b"vote.example.org",
        ["Vote.Example.org"],  # compared in lower case: an upper-case entry could never match
        ["vote.example.org:443"],
        ["vote example.org"],
        ["vote.example.org", "vote.example.org"],
        ["*", "vote.example.org"],
        ["*.example.org"],
        [""],
        ["-leading.example"],
        ["trailing.example."],
        ["http://vote.example.org"],
        ["vote.example.org/path"],
        ["a\r\nSet-Cookie: x"],
        ["[::1"],
        [7],
        [None],
        [["nested"]],
        [True],
        7,
        True,
        {"vote.example.org": 1},
        [f"h{i}.example" for i in range(MAX_ALLOWED_HOSTS + 1)],
        ["a" * 254],
    ],
)
def test_anything_but_a_short_list_of_plain_lower_case_host_names_is_refused(bad):
    with pytest.raises(ValidationError):
        check_allowed_hosts(bad)
    with pytest.raises(ValidationError):
        NodeConfig(rpc_allowed_hosts=bad)
    if not isinstance(bad, bytes):
        with pytest.raises(ValidationError):
            NodeConfig.decode(json.dumps({"rpc": {"allowed_hosts": bad}}).encode())


def test_the_most_that_is_allowed_is_allowed():
    names = [f"h{i}.example" for i in range(MAX_ALLOWED_HOSTS)]
    assert check_allowed_hosts(names) == tuple(names)
    assert check_allowed_hosts(None) is None and check_allowed_hosts(("*",)) == ("*",)
    assert check_allowed_hosts(["a", "a-b.c0", "[fe80::1]", "127.0.0.1"]) == ("a", "a-b.c0", "[fe80::1]", "127.0.0.1")
