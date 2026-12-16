"""The browser's node client (``web/js/medivote/api.mjs``) against a real Python node.

One validator is started in this process on 127.0.0.1, port 0 (the system picks
the ports), with the toy handlers of ``tests/unit/test_node_support.py``.  After
a few blocks, ``web/tests/node_live.test.mjs`` runs under Node against it: the
status, blocks with their commits verified under the genesis validators, a
transaction submitted, found and proven, a state value proven under a verified
header's state root, and the node's 404 and error shapes.  What JavaScript saw
is written to a file, and this test compares it with the node's own store.

The node's answers are the reference: where the two disagree, the client is
what gets fixed.

Skipped when ``node`` is not on the PATH.  The only process started is ``node``,
with a fixed argument list and no shell; nothing leaves the loopback interface.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from medivote.chain.tx import unsigned_tx
from tests.unit.test_ballot_vectors import ROOT
from tests.unit.test_node_support import Chain, Cluster, wait_for

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not on PATH")

LIVE_TEST = "web/tests/node_live.test.mjs"
TIMEOUT_SECONDS = 120
COUNTER = "from-javascript"


async def run_client(port: int, genesis: Path, out: Path, other_genesis: Path) -> tuple[int, str]:
    """Run the JavaScript test against the node on ``port``; ``(exit status, output)``."""
    assert NODE is not None
    env = {
        "PATH": os.environ.get("PATH", ""),
        "MEDIVOTE_NODE_URL": f"http://127.0.0.1:{port}",
        "MEDIVOTE_NODE_GENESIS": str(genesis),
        "MEDIVOTE_NODE_OTHER_GENESIS": str(other_genesis),
        "MEDIVOTE_NODE_OUT": str(out),
        "MEDIVOTE_NODE_COUNTER": COUNTER,
        "NO_PROXY": "127.0.0.1",
        "no_proxy": "127.0.0.1",
    }
    process = await asyncio.create_subprocess_exec(
        NODE,
        "--test",
        LIVE_TEST,
        cwd=str(ROOT),
        env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        output, _ = await asyncio.wait_for(process.communicate(), TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise
    assert process.returncode is not None
    return process.returncode, output.decode("utf-8", "replace")


async def scenario(tmp_path: Path) -> dict[str, Any]:
    chain = Chain(n=1, label="js-")
    cluster = Cluster(tmp_path, chain)
    try:
        node = await cluster.start(0)
        await wait_for(lambda: node.height >= 3, timeout=20.0, what="three committed blocks")
        genesis = tmp_path / "genesis.json"
        genesis.write_bytes(chain.genesis.encode())
        # Another chain's genesis: same chain id, other validators.
        other = tmp_path / "other-genesis.json"
        other.write_bytes(Chain(n=1, label="stranger-").genesis.encode())
        out = tmp_path / "seen.json"
        status, output = await run_client(node.rpc_port, genesis, out, other)
        assert status == 0, output
        assert "# pass 1" in output and "# fail 0" in output and "# skipped 0" in output, output
        seen: dict[str, Any] = json.loads(out.read_text())

        # What JavaScript saw is what the node holds.
        store = node._store
        assert node.failure is None
        assert seen["status"]["chain_id"] == chain.chain_id
        assert seen["status"]["genesis_hash"] == chain.genesis.hash().hex()
        assert 3 <= seen["status"]["height"] <= node.height
        for item in seen["blocks"]:
            block = store.get_block(item["height"])
            assert item["hash"] == block.hash().hex()
            assert item["state_root"] == block.header.state_root.hex()
            assert item["tx_root"] == block.header.tx_root.hex()
            assert item["tx_count"] == len(block.txs)
        tx = unsigned_tx(chain.chain_id, "counter_bump", {"counter": COUNTER, "n": 1})
        assert seen["tx"]["tx_id"] == tx.tx_id.hex()
        assert seen["tx"]["content_id"] == tx.content_id.hex()
        assert store.find_tx(tx.tx_id) == (seen["tx"]["height"], seen["tx"]["index"])
        holder = store.get_block(seen["tx"]["height"])
        assert holder.txs[seen["tx"]["index"]].encode() == tx.encode()
        assert seen["tx"]["time_ms"] == holder.header.time_ms
        assert seen["state"] == {"key": f"counter/{COUNTER}", "value": 1, "height": seen["state"]["height"]}
        assert seen["tx"]["height"] <= seen["state"]["height"] <= node.height
        meta_block = store.get_block(seen["meta"]["height"])
        assert seen["meta"]["value"] == {
            "height": meta_block.header.height,
            "proposer": meta_block.header.proposer.hex(),
            "time_ms": meta_block.header.time_ms,
        }
        return seen
    finally:
        await cluster.stop_all()


def test_the_javascript_node_client_agrees_with_a_real_node(tmp_path: Path) -> None:
    seen = asyncio.run(scenario(tmp_path))
    # The toy chain has no election handlers, so the election routes are not there (404).
    assert seen["elections_route"]["ok"] or seen["elections_route"] == {"ok": False, "status": 404, "code": "not_found"}


def test_the_live_test_is_skipped_without_a_node() -> None:
    """Run plainly (as ``node --test web/tests/`` does), the live test asks nobody anything."""
    import subprocess

    assert NODE is not None
    done = subprocess.run(
        [NODE, "--test", LIVE_TEST],
        cwd=ROOT,
        env={"PATH": os.environ.get("PATH", "")},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "# skipped 1" in done.stdout and "# pass 0" in done.stdout, done.stdout
