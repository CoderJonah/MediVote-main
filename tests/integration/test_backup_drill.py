"""Backups and recovery, proven by losing things on purpose.

Everything here is done with the real command line in real processes:
``python3 -m medivote ...`` started with ``subprocess``, nodes on 127.0.0.1.
Nothing calls into the backup code or into a node directly.  The only things
the test does by hand are the disasters themselves (SIGKILL, ``rm -r``,
flipping a bit in a stored copy, a limit on file sizes that makes a write
fail half way) and reading what is on disk afterwards.

The drills with a four-validator network are marked ``slow`` (they start
about thirty processes); the others run in the default suite.

What the validator drill can and cannot see from outside the processes is
said where it is checked (``signed_by``, ``guard_height``): commits carry
the precommits that decided each block, and the sign guard file holds the
last position the validator signed at.  A validator's prevotes are not on
disk or in any answer of the HTTP API, and the other nodes' in-memory
double-signing evidence is not exposed either.
"""
import http.client
import json
import os
import pathlib
import resource
import shutil
import signal
import socket
import subprocess
import sys
import time

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
ENV = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONUNBUFFERED": "1"}
PASSWORD = "correct horse battery staple, for tests"
INTERVAL_MS = 250


# -- the command line, as an operator has it ---------------------------------------------------------------


def medivote(*argv, code=0, file_limit=None, timeout=180, temp_dir=None):
    """Run ``python3 -m medivote ARGV`` as its own process.  Returns ``(stdout, stderr)``.

    ``temp_dir``: the process's system temporary directory (``TMPDIR``), for
    the drill that looks at everything a command left on disk.

    ``file_limit``: no file this process writes may grow beyond that many
    bytes (``RLIMIT_FSIZE``); the write that would pass it fails with "File
    too large".  That is a real write error half way through a file, like a
    full disk.
    """

    def limit():  # runs in the child, before the command
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))

    done = subprocess.run(
        [sys.executable, "-m", "medivote", *(str(arg) for arg in argv)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=ENV if temp_dir is None else {**ENV, "TMPDIR": str(temp_dir)},
        cwd=str(REPO),
        timeout=timeout,
        preexec_fn=None if file_limit is None else limit,
    )
    assert done.returncode == code, f"medivote {' '.join(map(str, argv))}\nexit {done.returncode}\n{done.stdout}\n{done.stderr}"
    assert "Traceback" not in done.stderr, done.stderr
    return done.stdout, done.stderr


def medivote_json(*argv, **more):
    return json.loads(medivote(*argv, "--json", **more)[0])


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def get(port, path, timeout=5.0):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def until(condition, timeout=90.0, what="the condition"):
    deadline = time.monotonic() + timeout
    while True:
        try:
            value = condition()
        except (OSError, http.client.HTTPException, ValueError):
            value = None
        if value:
            return value
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.05)


def files_under(root):
    """Every file under ``root`` (relative path -> bytes)."""
    found = {}
    for directory, _, names in os.walk(root):
        for name in names:
            path = os.path.join(directory, name)
            with open(path, "rb") as handle:
                found[os.path.relpath(path, root)] = handle.read()
    return found


def write_password(directory):
    path = directory / "password.txt"
    path.write_text(PASSWORD + "\n")
    path.chmod(0o600)
    return path


class Network:
    """Four validators of one chain, each ``medivote node run`` in its own process."""

    def __init__(self, root, n=4, chain_id="backup-drill"):
        self.root = root
        self.n = n
        self.pw = write_password(root)
        self.key_files = [root / f"validator-{i}.json" for i in range(n)]
        self.keys = [
            medivote_json("keys", "new", "--kind", "validator", "--out", path, "--password-file", self.pw)["public_key"]
            for path in self.key_files
        ]
        admin = medivote_json("keys", "new", "--kind", "admin", "--out", root / "admin.json", "--password-file", self.pw)
        self.genesis = root / "genesis.json"
        validators = [arg for key in self.keys for arg in ("--validator", key)]
        medivote(
            "genesis", "init", "--chain-id", chain_id, *validators, "--admin", admin["public_key"],
            "--block-interval-ms", INTERVAL_MS, "--out", self.genesis,
        )
        self.p2p = [free_port() for _ in range(n)]
        self.rpc = [free_port() for _ in range(n)]
        self.data = [root / f"node-{i}" for i in range(n)]
        self.procs = {}
        self.logs = {}
        for i in range(n):
            self.init(i, self.data[i])

    def init(self, i, directory):
        peers = [arg for j in range(self.n) if j != i for arg in ("--peer", f"127.0.0.1:{self.p2p[j]}:{self.keys[j]}")]
        return medivote_json(
            "node", "init", directory, "--genesis", self.genesis, "--key-file", self.key_files[i],
            "--password-file", self.pw, "--p2p-port", self.p2p[i], "--rpc-port", self.rpc[i], *peers,
        )

    def url(self, i):
        return f"http://127.0.0.1:{self.rpc[i]}"

    def start(self, i):
        assert i not in self.procs
        log = open(self.root / f"node-{i}.log", "a")
        self.logs[i] = log
        self.procs[i] = subprocess.Popen(
            [sys.executable, "-m", "medivote", "node", "run", str(self.data[i]), "--password-file", str(self.pw)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=ENV, cwd=str(REPO),
        )
        until(lambda: get(self.rpc[i], "/v1/status")[0] == 200, what=f"node {i} to answer")

    def stop(self, i, number=signal.SIGTERM):
        proc = self.procs.pop(i)
        proc.send_signal(number)
        code = proc.wait(60)
        self.logs.pop(i).close()
        return code

    def close(self):
        for i in list(self.procs):
            proc = self.procs.pop(i)
            proc.kill()  # only processes this object started, by their own handles
            proc.wait(30)
            self.logs.pop(i).close()

    def log(self, i):
        return (self.root / f"node-{i}.log").read_text()

    def height(self, i):
        return get(self.rpc[i], "/v1/status")[1]["height"]

    def wait_height(self, i, height, timeout=120.0):
        return until(lambda: self.height(i) >= height, timeout=timeout, what=f"node {i} at height {height}")

    def status(self, i, code=0):
        """What an operator sees: ``medivote node status`` (JSON, and the warnings on standard error)."""
        out, err = medivote("node", "status", "--url", self.url(i), "--json", code=code)
        return json.loads(out), err

    def signed_by(self, asked, height):
        """The validators whose precommits are in the commit of block ``height``, as node ``asked`` stores it."""
        status, answer = get(self.rpc[asked], f"/v1/blocks/{height}")
        assert status == 200, answer
        commit = json.loads(bytes.fromhex(answer["commit"]))
        assert commit["height"] == height
        return {signature["validator"] for signature in commit["signatures"]}

    def guard_height(self, directory, i):
        """The height of the last position validator ``i`` signed at, from the sign guard file in ``directory``."""
        path = pathlib.Path(directory) / "guard" / f"signguard-{self.keys[i]}.json"
        return json.loads(path.read_text())["height"] if path.exists() else None


class Backups:
    """A backup key in an encrypted key file, two destinations, and the options every backup command takes."""

    def __init__(self, root, pw, signer_file, signer_public):
        self.root = root
        self.pw = pw
        self.key_file = root / "backup-key.json"
        self.key_id = medivote_json("backup", "key-new", "--out", self.key_file, "--password-file", pw)["key_id"]
        self.dests = [root / "disk-a", root / "disk-b"]
        for dest in self.dests:
            dest.mkdir()
        self.work = root / "work"
        self.work.mkdir(mode=0o700)
        self.signer_file = signer_file
        self.signer_public = signer_public

    def key_options(self, key_file=None):
        return ["--key-file", key_file or self.key_file, "--key-password-file", self.pw, "--work-dir", self.work]

    def create(self, data_dir, *more, code=0, **kwargs):
        argv = [
            "backup", "create", data_dir, "--to", *self.dests, "--signer", self.signer_file,
            "--signer-password-file", self.pw, *self.key_options(), *more,
        ]
        if code:
            return medivote(*argv, code=code, **kwargs)
        return medivote_json(*argv, **kwargs)

    def read_options(self, sources=None, key_file=None):
        return ["--from", *(sources or self.dests), "--trusted-signer", self.signer_public, *self.key_options(key_file)]

    def verify(self, code=0, sources=None, key_file=None):
        out, err = medivote("backup", "verify", *self.read_options(sources, key_file), "--json", code=code)
        return json.loads(out) if out.strip() else None, err

    def restore(self, into, genesis, *more, code=0, sources=None, key_file=None, **kwargs):
        argv = ["backup", "restore", *self.read_options(sources, key_file), "--into", into, "--genesis", genesis, *more]
        if code:
            return medivote(*argv, code=code, **kwargs)
        return medivote_json(*argv, **kwargs)

    def archives(self, dest):
        return sorted(name for name in os.listdir(dest) if name.endswith(".mvbak"))


# -- drills 1 and 2: a validator is lost and comes back from a backup --------------------------------------------


@pytest.fixture
def network(tmp_path):
    net = Network(tmp_path)
    try:
        yield net
    finally:
        net.close()


def lose_and_restore(net, backups, victim, others, *, archive=None):
    """Kill validator ``victim`` without warning, delete its data directory, restore it and start it.

    Returns ``(restore report, K)`` where ``K`` is a height the network had
    reached after the kill: the victim can have signed at ``K + 1`` at most.
    """
    data = net.data[victim]
    assert net.stop(victim, signal.SIGKILL) == -signal.SIGKILL
    killed_at = max(net.height(i) for i in others)
    guard_before = net.guard_height(data, victim)  # what it had signed when it died (read before the deletion)
    assert guard_before is not None and guard_before <= killed_at + 1
    shutil.rmtree(data)
    assert not data.exists()

    # The others go on without it.
    net.wait_height(others[0], killed_at + 3)

    more = [] if archive is None else ["--archive", archive]
    report = backups.restore(data, net.genesis, "--min-height", 1, *more)
    assert report["into"] == str(data) and report["passed_over"] == []
    assert json.loads((data / "restore-marker.json").read_text())["signed_through"] is None
    # The sign guard that came out of the backup: as old as the backup, older than what the validator signed last.
    net.restored_guard = net.guard_height(data, victim)
    assert net.restored_guard is not None and net.restored_guard <= guard_before
    net.start(victim)
    return report, guard_before, killed_at


def assert_follows_without_signing(net, victim, others, since):
    """The restored validator follows the chain, signs nothing, and the operator can see that and why."""
    target = max(net.height(i) for i in others) + 4
    net.wait_height(victim, target)  # it follows ...
    status, warning = net.status(victim)
    assert status["height"] >= target
    blocked = status["signing_blocked"]
    assert blocked and "restored from a backup" in blocked  # ... and says why it does not sign
    assert "does not sign" in warning and "restored from a backup" in warning
    text, _ = medivote("node", "status", "--url", net.url(victim))
    assert "signing: BLOCKED: this validator was restored from a backup" in text
    healthy, quiet = net.status(others[0])
    assert healthy["signing_blocked"] is None and "does not sign" not in quiet
    for height in range(since, target + 1):  # ... while the other three decide every block without it
        signers = net.signed_by(others[0], height)
        assert net.keys[victim] not in signers, f"the restored validator signed block {height}"
        assert signers == {net.keys[i] for i in others}
    # Every signature (prevotes too) is recorded in the sign guard before it leaves the node: the record has not moved.
    assert net.guard_height(net.data[victim], victim) == net.restored_guard
    return target


def assert_nothing_unblocks_by_accident(net, victim, others, report):
    """Every way of getting it wrong is refused and changes nothing; so is doing nothing."""
    data = net.data[victim]
    marker = data / "restore-marker.json"
    before = marker.read_bytes()
    restored = report["height"]
    network_height = max(net.height(i) for i in others)
    assert network_height > restored
    allow = ["backup", "allow-signing", data]
    for argv, code, why in [
        ([], 2, "--network-height"),  # no height: there is no default
        (["--network-height", network_height], 2, "--restored-height"),  # the confirmation is not optional
        (["--restored-height", restored], 2, "--network-height"),
        (["--network-height", network_height, "--restored-height", restored + 1], 1, "not the height this directory was restored at"),
        (["--network-height", restored - 1, "--restored-height", restored], 1, "cannot be behind its own backup"),
        (["--network-height", restored, "--restored-height", restored], 1, "the height of the restored copy itself"),
        (["--network-height", -1, "--restored-height", restored], 2, "must not be negative"),
    ]:
        _, err = medivote(*allow, *argv, code=code)
        assert why in err, err
        assert marker.read_bytes() == before
    # A directory that was never restored (a healthy validator's): nothing to allow.
    healthy = net.data[others[0]]
    _, err = medivote("backup", "allow-signing", healthy, "--network-height", network_height, "--restored-height", restored, code=1)
    assert "holds no restore marker" in err and not (healthy / "restore-marker.json").exists()
    # Restarting does not unblock it either, however often.
    assert net.stop(victim) == 0
    net.start(victim)
    status, _ = net.status(victim)
    assert status["signing_blocked"] and "restored from a backup" in status["signing_blocked"]
    assert marker.read_bytes() == before
    net.wait_height(victim, status["height"] + 3)
    assert net.guard_height(data, victim) == net.restored_guard  # still not one signature


def allow_and_check_it_signs_again(net, victim, others, report, guard_before, killed_at, margin=0):
    """The documented step, then: it signs again above the height given and never at or below it.

    ``margin``: the operator gives a height that many blocks above what the
    others said (too high is safe and only delays signing); the drill uses it
    to watch the validator wait.
    """
    data = net.data[victim]
    network_height = max(net.height(i) for i in others) + margin  # asked from the OTHER validators
    for i in others:
        answer, _ = net.status(i)
        assert answer["signing_blocked"] is None
    allowed = medivote_json(
        "backup", "allow-signing", data, "--network-height", network_height, "--restored-height", report["height"],
    )
    floor = network_height + 1
    assert allowed == {
        "data_dir": str(data), "network_height": network_height, "restored_height": report["height"],
        "signed_through": floor, "signs_again_from": floor + 1,
    }
    assert guard_before <= killed_at + 1 <= floor  # the bound covers everything it signed before it died
    # It can be raised, never lowered.
    _, err = medivote(
        "backup", "allow-signing", data, "--network-height", network_height - 1, "--restored-height", report["height"], code=1,
    )
    assert "never lowered" in err
    assert json.loads((data / "restore-marker.json").read_text())["signed_through"] == floor

    assert net.stop(victim) == 0  # it reads the marker when it starts
    net.start(victim)
    status, warning = net.status(victim)
    if margin:
        assert status["height"] + 1 <= floor, "the node took longer to restart than the margin allows for"
    if status["height"] + 1 <= floor:  # it works on the height after the one it holds
        assert status["signing_blocked"] == (
            f"this validator was restored from a backup and may have signed through height {floor}: "
            f"it follows the chain without signing and signs again from height {floor + 1}"
        )
        assert "does not sign" in warning

    def signs():
        top = net.height(others[0])
        return next((h for h in range(floor + 1, top + 1) if net.keys[victim] in net.signed_by(others[0], h)), None)

    first = until(signs, timeout=300, what="the restored validator's signature in a commit")
    assert first > floor
    for height in range(killed_at + 2, floor + 1):  # dead or blocked: not one signature at or below the floor
        assert net.keys[victim] not in net.signed_by(others[0], height), height
    net.wait_height(victim, first + 2)
    status, warning = net.status(victim)
    assert status["signing_blocked"] is None and "does not sign" not in warning
    after = net.guard_height(data, victim)
    assert after is not None and after > floor >= guard_before  # its own record: nothing at or below the floor
    return first


@pytest.mark.slow
def test_a_validator_is_backed_up_while_running_killed_deleted_restored_and_signs_again_only_when_told(network, tmp_path):
    net = network
    victim, others = 3, [0, 1, 2]
    for i in range(net.n):
        net.start(i)
    for i in range(net.n):
        net.wait_height(i, 3)

    def all_four_sign():  # a commit holds the first quorum its node saw (three of four), so look at several
        seen = set().union(*(net.signed_by(0, h) for h in range(1, net.height(0) + 1)))
        return seen == set(net.keys)

    until(all_four_sign, what="a signature of each of the four validators in some commit")

    backups = Backups(tmp_path, net.pw, net.key_files[victim], net.keys[victim])

    # -- drill 2a: an old backup (taken now, used much later) ------------------------------------------------
    old = backups.create(net.data[victim], "--label", "old")
    assert old["verified_copies"] == 2 and old["height"] >= 3

    # -- drill 1: back up while it runs, kill it, delete everything, restore, start ----------------------------
    net.wait_height(victim, old["height"] + 5)
    made = backups.create(net.data[victim], "--label", "drill 1")
    assert made["verified_copies"] == made["required_copies"] == 2 and made["signer"] == net.keys[victim]
    assert made["height"] > old["height"] and made["key_files"] == ["keys/validator.json"]
    assert net.procs[victim].poll() is None  # the node ran throughout
    verified, _ = backups.verify()
    assert verified["failed"] == 0 and verified["verified"] == 4

    report, guard_before, killed_at = lose_and_restore(net, backups, victim, others)
    assert report["backup"] == made["backup"] and report["height"] == made["height"]
    assert_follows_without_signing(net, victim, others, since=killed_at + 2)
    assert_nothing_unblocks_by_accident(net, victim, others, report)
    first = allow_and_check_it_signs_again(net, victim, others, report, guard_before, killed_at)

    # -- drill 2a, the second half: lose it again and bring it back from the OLD backup -------------------------
    # (dozens of blocks old here; an hour of blocks at this chain's pace would be 14,400)
    net.wait_height(victim, max(first + 3, old["height"] + 25))
    report, guard_before, killed_at = lose_and_restore(net, backups, victim, others, archive=old["backup"])
    assert report["backup"] == old["backup"] and report["height"] == old["height"]
    assert killed_at - report["height"] >= 25, "the old backup should be many blocks behind"
    assert_follows_without_signing(net, victim, others, since=killed_at + 2)  # it caught up over all those blocks
    allow_and_check_it_signs_again(net, victim, others, report, guard_before, killed_at, margin=25)

    # -- the other three decided blocks throughout, and all four hold one chain -----------------------------------
    top = min(net.height(i) for i in range(net.n))
    blocks = {get(net.rpc[i], f"/v1/blocks/{top}")[1]["block"] for i in range(net.n)}
    assert len(blocks) == 1  # (each node keeps the first quorum of signatures it saw, so only the block is compared)
    for height in range(1, top + 1):  # no gap: every height was decided, by a quorum of the four
        assert len(net.signed_by(0, height)) >= 3 and net.signed_by(0, height) <= set(net.keys)
    for i in range(net.n):
        assert net.stop(i) == 0
    for i in range(net.n):
        log = net.log(i)
        assert "Traceback" not in log, log
        shown = medivote_json("store", "verify", net.data[i] / "blocks", "--genesis", net.genesis)
        assert shown["height"] >= top


# -- a stopped one-validator chain with two backups, for the drills that need no network ------------------------


class Site:
    """A chain on disk and two backups of it at two destinations: an older one and the newest.

    ``early`` is a copy of the data directory at a lower height than the
    node finally reached, for the drill that needs a copy made in the middle
    of a block.  ``reset`` puts the destinations back as they were.
    """

    def __init__(self, root, chain_id="backup-drill"):
        self.root = root
        net = self.net = Network(root, n=1, chain_id=chain_id)
        try:
            net.start(0)
            net.wait_height(0, 6)
            self.backups = Backups(root, net.pw, net.key_files[0], net.keys[0])
            self.old = self.backups.create(net.data[0], "--label", "older")  # while the node runs
            net.wait_height(0, self.old["height"] + 5)
            assert net.stop(0) == 0
            self.early = root / "early"
            shutil.copytree(net.data[0], self.early)
            net.start(0)
            net.wait_height(0, self.old["height"] + 9)
            assert net.stop(0) == 0
        finally:
            net.close()
        self.data = net.data[0]
        self.genesis = net.genesis
        time.sleep(1.1)  # archive names carry the second they were made in: the newest must sort last
        self.new = self.backups.create(self.data, "--label", "newest")
        assert self.new["height"] >= self.old["height"] + 9 and self.new["backup"] > self.old["backup"]
        self.golden = root / "golden"
        for dest in self.backups.dests:
            shutil.copytree(dest, self.golden / dest.name)
        self.count = 0

    def reset(self):
        for dest in self.backups.dests:
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(self.golden / dest.name, dest)

    def into(self):
        self.count += 1
        return self.root / f"restored-{self.count}"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    return Site(tmp_path_factory.mktemp("site"))


def refused(site, *more, reason, **kwargs):
    """A restore that must fail with ``reason``, restore nothing, and leave no directory behind."""
    into = site.into()
    before = sorted(os.listdir(site.root))
    _, err = site.backups.restore(into, site.genesis, *more, code=1, **kwargs)
    assert reason in err, err
    assert "Nothing was restored" in err
    assert not into.exists() and sorted(os.listdir(site.root)) == before  # no part of a backup, no staging left
    return err


def restored(site, *more, **kwargs):
    into = site.into()
    report = site.backups.restore(into, site.genesis, *more, **kwargs)
    shown = medivote_json("store", "verify", into / "blocks", "--genesis", site.genesis)
    assert shown["height"] == report["height"]
    return report, into


def flip_bit(path):
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0x01
    path.write_bytes(bytes(data))


def truncate(path):
    path.write_bytes(path.read_bytes()[: path.stat().st_size // 2])


def put_older_in_its_place(site, path):
    shutil.copyfile(path.parent / site.old["backup"], path)  # a genuine, signed, older backup under the newest name


DAMAGE = {
    "one flipped bit": (flip_bit, "the archive signature is not valid"),
    "truncated": (truncate, "the archive is truncated"),
    "rolled back in place": (None, "the object name does not match the signed archive stored under it"),
}


@pytest.mark.slow
@pytest.mark.parametrize("kind", sorted(DAMAGE))
def test_a_damaged_copy_is_refused_with_a_reason_and_the_other_destination_is_used(site, kind):
    damage, reason = DAMAGE[kind]
    damage = damage or (lambda path: put_older_in_its_place(site, path))
    newest, backups = site.new["backup"], site.backups
    a, b = backups.dests

    # One destination damaged: the check says which copy and why; the restore takes the other copy.
    site.reset()
    damage(a / newest)
    checked, err = backups.verify(code=1)
    bad = [copy for copy in checked["copies"] if not copy["ok"]]
    assert len(bad) == 1 and bad[0]["destination"] == "dest1" and bad[0]["object_name"] == newest
    assert reason in bad[0]["error"] and "1 of 4 backup copies did not verify" in err
    report, _ = restored(site, "--min-height", site.new["height"])
    assert report["backup"] == newest and report["destination"] == "dest2" and report["height"] == site.new["height"]
    assert [(c["destination"], c["object_name"]) for c in report["passed_over"]] == [("dest1", newest)]
    assert reason in report["passed_over"][0]["error"]

    # Every copy of the newest backup damaged: with the height the chain had reached, nothing is restored ...
    damage(b / newest)
    err = refused(site, "--min-height", site.new["height"], reason="rollback refused")
    assert reason in err and f"below the required minimum of {site.new['height']}" in err
    # ... and without it the older backup is restored whole, and the output says what was passed over.
    report, _ = restored(site)
    assert report["backup"] == site.old["backup"] and report["height"] == site.old["height"]
    assert sorted(c["destination"] for c in report["passed_over"]) == ["dest1", "dest2"]
    site.reset()


@pytest.mark.slow
def test_a_missing_copy_a_missing_destination_and_a_lying_destination_do_not_block_or_poison_a_restore(site):
    newest, backups = site.new["backup"], site.backups
    a, b = backups.dests

    # What is there, newest first, without restoring anything.
    site.reset()
    listed = json.loads(medivote("backup", "list", *backups.read_options(), "--json")[0])
    assert [entry["backup"] for entry in listed["backups"]] == [newest, site.old["backup"]] and listed["unlisted"] == []
    assert all(entry["verified"] and len(entry["copies"]) == 2 for entry in listed["backups"])

    # A copy is gone from one destination: the check fails loudly, the restore uses the other.
    (a / newest).unlink()
    checked, err = backups.verify(code=1)
    bad = [copy for copy in checked["copies"] if not copy["ok"]]
    assert [(c["destination"], c["object_name"]) for c in bad] == [("dest1", newest)]
    assert "there is no copy of this backup here" in bad[0]["error"]
    report, _ = restored(site, "--min-height", site.new["height"])
    assert (report["backup"], report["destination"], report["passed_over"]) == (newest, "dest2", [])

    # A destination that was emptied (the wrong drive mounted): the same.
    for name in os.listdir(a):
        (a / name).unlink()
    checked, _ = backups.verify(code=1)
    assert sorted(c["object_name"] for c in checked["copies"] if not c["ok"]) == sorted([newest, site.old["backup"]])
    report, _ = restored(site, "--min-height", site.new["height"])
    assert (report["backup"], report["destination"]) == (newest, "dest2")

    # A destination that is not there at all: the check stops and names it; the restore leaves it out, says so, and goes on.
    a.rmdir()
    _, err = backups.verify(code=1)
    assert "is not an existing directory" in err and str(a) in err
    into = site.into()
    out, err = medivote("backup", "restore", *backups.read_options(), "--into", into, "--genesis", site.genesis, "--min-height", site.new["height"], "--json")
    report = json.loads(out)
    assert (report["backup"], report["destination"]) == (newest, "dest2")
    assert [(c["destination"], c["error"]) for c in report["passed_over"]] == [("dest1", "not an existing directory: left out")]
    assert "is not an existing directory and is left out" in err
    # ... and when no destination is there, nothing is restored.
    _, err = medivote("backup", "restore", *backups.read_options(sources=[a]), "--into", site.into(), "--genesis", site.genesis, code=1)
    assert "none of the directories given exists" in err

    # A lying destination: it withholds the newest backup, offers an older one under the newest name,
    # and adds rubbish under a name that sorts after everything.  The other destination is honest.
    site.reset()
    put_older_in_its_place(site, a / newest)
    rubbish = "medivote-20991231T235959Z-ffffffff.mvbak"
    (a / rubbish).write_bytes(os.urandom(4096))
    report, _ = restored(site, "--min-height", site.new["height"])
    assert (report["backup"], report["destination"], report["height"]) == (newest, "dest2", site.new["height"])
    assert sorted(c["object_name"] for c in report["passed_over"]) == sorted([rubbish, newest])
    # Both destinations withhold the newest: only the height the operator wrote down tells.
    (a / newest).unlink()
    (a / rubbish).unlink()
    (b / newest).unlink()
    refused(site, "--min-height", site.new["height"], reason="rollback refused")
    into = site.into()
    out, err = medivote("backup", "restore", *backups.read_options(), "--into", into, "--genesis", site.genesis, "--json")
    assert json.loads(out)["height"] == site.old["height"]  # an older state, complete and verified ...
    assert "no --min-height given" in err  # ... and the warning that this cannot be told without it
    site.reset()


@pytest.mark.slow
def test_a_copy_from_another_chain_a_wrong_backup_key_and_an_unknown_signer_are_refused(site, tmp_path):
    backups = site.backups
    a, b = backups.dests
    site.reset()

    # Another chain, backed up with the SAME backup key and the SAME signer (one operator, two chains),
    # and its copies put where this chain's backups belong.
    other = Network(tmp_path, n=1, chain_id="another-chain")
    try:
        other.start(0)
        other.wait_height(0, 4)
        assert other.stop(0) == 0
    finally:
        other.close()
    foreign = backups.create(other.data[0], "--label", "from another chain")
    assert foreign["backup"] > site.new["backup"]  # it is the newest thing at both destinations now
    report, _ = restored(site, "--min-height", site.new["height"])
    assert report["backup"] == site.new["backup"]  # passed over for this chain's newest
    assert [c["object_name"] for c in report["passed_over"]] == [foreign["backup"]]
    assert "genesis" in report["passed_over"][0]["error"]
    for dest in (a, b):  # nothing but the other chain's backup: nothing is restored
        for name in (site.new["backup"], site.old["backup"]):
            (dest / name).unlink()
    refused(site, reason="genesis")
    site.reset()

    # The wrong backup key: no copy decrypts, the check fails, nothing is restored.
    wrong = tmp_path / "wrong-key.json"
    medivote("backup", "key-new", "--out", wrong, "--password-file", backups.pw)
    checked, err = backups.verify(code=1, key_file=wrong)
    assert checked["verified"] == 0 and checked["failed"] == 4 and "4 of 4 backup copies did not verify" in err
    assert all("backup key" in copy["error"] for copy in checked["copies"])
    refused(site, key_file=wrong, reason="backup key")

    # A signer nobody named: the same.
    stranger = medivote_json("keys", "new", "--kind", "admin", "--out", tmp_path / "stranger.json", "--password-file", backups.pw)
    argv = ["--from", *backups.dests, "--trusted-signer", stranger["public_key"], *backups.key_options()]
    _, err = medivote("backup", "verify", *argv, code=1)
    assert "4 of 4 backup copies did not verify" in err
    into = site.into()
    _, err = medivote("backup", "restore", *argv, "--into", into, "--genesis", site.genesis, code=1)
    assert "Nothing was restored" in err and not into.exists()


# -- drill 2b: a backup made in the middle of a block ----------------------------------------------------------


@pytest.mark.slow
def test_a_backup_made_in_the_middle_of_a_block_restores_to_the_block_before_and_a_node_starts_from_it(site, tmp_path):
    """The copy is built by hand to be exactly what a copy made half way through a block append is:
    the data directory as it was at an earlier height, with the first bytes of the next block's
    record (taken from the same node's later store) already at the end of the last segment."""
    site.reset()
    segment = "blocks/blocks-000001.seg"
    mid = tmp_path / "mid"
    shutil.copytree(site.early, mid)
    early, late = (mid / segment).read_bytes(), (site.data / segment).read_bytes()
    assert late.startswith(early) and len(late) > len(early) + 400  # the store only ever appends
    torn = late[: len(early) + 150]
    (mid / segment).write_bytes(torn)
    early_height = medivote_json("store", "verify", site.early / "blocks", "--genesis", site.genesis)["height"]

    made = site.backups.create(mid, "--label", "mid-block")
    assert made["height"] == early_height and made["verified_copies"] == 2
    assert (mid / segment).read_bytes() == torn  # the directory that was backed up was only read: nothing repaired

    report, into = restored(site, "--archive", made["backup"])
    assert report["height"] == early_height and report["recovered_bytes"] == 150  # the half block is dropped, and said
    net = site.net
    original, net.data[0] = net.data[0], into
    try:
        net.start(0)
        status, warning = net.status(0)
        assert status["height"] == early_height
        assert "restored from a backup" in status["signing_blocked"] and "does not sign" in warning
        assert net.stop(0) == 0
        assert "Traceback" not in net.log(0)
    finally:
        net.close()
        net.data[0] = original
    site.reset()


# -- drill 4: the backup key among its custodians ---------------------------------------------------------------


def raw_backup_key(path):
    from medivote.cli import common

    _, key, _ = common.open_key_file(str(path), PASSWORD, (common.BACKUP_KIND,))
    return key


def forged(share_text):
    """A share that is well formed (right split, right checksum) and wrong: what a custodian who lies would bring."""
    from medivote.backup import secretshare

    share = secretshare._decode(secretshare.share_from_text(share_text))
    payload = bytes([share.payload[0] ^ 0x55]) + share.payload[1:]
    return secretshare.share_to_text(secretshare._encode(secretshare._Share(share.set_id, share.threshold, share.index, payload)))


def secret_file(path, text):
    path.write_text(text + "\n")
    path.chmod(0o600)
    return path


@pytest.mark.slow
def test_the_backup_key_comes_back_from_exactly_the_threshold_of_custodians_and_is_never_on_disk_unencrypted(site, tmp_path):
    backups = site.backups
    site.reset()
    split = medivote_json(
        "backup", "key-split", "--threshold", 3, "--shares", 5, "--out-dir", tmp_path / "shares",
        "--key-file", backups.key_file, "--key-password-file", backups.pw,
    )
    assert split["key_id"] == backups.key_id and split["threshold"] == 3 and len(split["files"]) == 5
    files = [pathlib.Path(name) for name in split["files"]]
    shares = [path.read_text().strip() for path in files]
    attempts = 0
    system_temp = tmp_path / "system-temp"  # what the commands below use as the system's temporary directory
    system_temp.mkdir()

    def recover(*share_files, code=0):
        nonlocal attempts
        attempts += 1
        out_file = tmp_path / f"recovered-{attempts}.json"
        out, err = medivote(
            "backup", "key-recover", *share_files, "--out", out_file, "--password-file", backups.pw, "--json",
            code=code, temp_dir=system_temp,
        )
        assert all(share not in out + err for share in shares)  # an error names a share by position, never by content
        if code:
            assert not out_file.exists()  # nothing is written when the key was not rebuilt
            return err
        return json.loads(out), out_file

    # Exactly the threshold, any three, in any order: the same key (the same public id), and it reads the backups.
    got, recovered = recover(files[4], files[1], files[3])
    assert got["key_id"] == backups.key_id
    checked, _ = backups.verify(key_file=recovered)
    assert checked["failed"] == 0 and checked["verified"] == 4
    report, _ = restored(site, "--min-height", site.new["height"], key_file=recovered)
    assert report["backup"] == site.new["backup"]

    # One fewer: refused.
    assert "too few shares: need 3, got 2" in recover(files[0], files[1], code=1)
    # A mistyped share: which one.
    text = shares[2]
    # (one in the middle: the last character has spare bits, so changing it can be refused for its form instead)
    assert text[20] != "-"
    typo = secret_file(tmp_path / "typo.txt", text[:20] + ("a" if text[20] != "a" else "b") + text[21:])
    assert "share 2 of 3: share checksum mismatch" in recover(files[0], typo, files[1], code=1)
    # A share swapped for one of another split (the key was split again later; a custodian brings the old paper).
    again = medivote_json(
        "backup", "key-split", "--threshold", 3, "--shares", 5, "--out-dir", tmp_path / "second-split",
        "--key-file", backups.key_file, "--key-password-file", backups.pw,
    )
    assert "share 2 of 3 is from a different split" in recover(files[0], again["files"][1], files[2], code=1)
    got, _ = recover(*again["files"][2:])  # the new split alone rebuilds the same key (and so does the old one, still)
    assert got["key_id"] == backups.key_id
    assert "share 1 and share 5 of 5 are from a different split" in recover(
        again["files"][0], files[1], files[2], files[3], again["files"][4], code=1
    )
    # A share that is well formed and wrong (a custodian who lies): with one share more than the
    # threshold the command says which; with exactly the threshold it can only say that one is wrong.
    liar = secret_file(tmp_path / "liar.txt", forged(shares[1]))
    assert "share 2 of 4 is wrong" in recover(files[0], liar, files[2], files[3], code=1)
    err = recover(files[0], liar, files[2], code=1)
    assert "at least one of them is wrong" in err and "share 2" not in err

    # The key is on disk only inside encrypted key files: not as bytes, hex or base64, anywhere this test wrote.
    import base64

    key = raw_backup_key(backups.key_file)
    assert raw_backup_key(recovered) == key
    needles = [key, key.hex().encode(), key.hex().upper().encode(), base64.b64encode(key), base64.urlsafe_b64encode(key)]
    for root in (tmp_path, site.root):
        for name, content in files_under(root).items():
            assert not any(needle in content for needle in needles), name
    assert os.listdir(backups.work) == [] and os.listdir(system_temp) == []  # and no working file was left behind
    for path in (backups.key_file, recovered):
        stored = json.loads(path.read_text())
        assert stored["kind"] == "backup" and stored["cipher"] and stored["kdf"] and (path.stat().st_mode & 0o777) == 0o600


# -- drill 5: what a backup holds ---------------------------------------------------------------------------------


@pytest.mark.slow
def test_what_a_backup_holds_exactly_and_what_it_does_not(site, tmp_path):
    import re

    from medivote.cli import common

    site.reset()
    assert site.new["key_files"] == ["keys/validator.json"] and site.new["excluded"] == []
    report, into = restored(site, "--min-height", site.new["height"])
    data, back = files_under(site.data), files_under(into)
    marker = json.loads(back.pop("restore-marker.json"))
    assert back == data  # every file of the data directory, byte for byte, and nothing else but the marker
    key = site.net.keys[0]
    expected = [
        r"genesis\.json",  # the chain's genesis document
        r"config\.json",  # the node's configuration: addresses, ports, peers
        r"blocks/store\.json",  # the block store ...
        r"blocks/blocks-\d{6}\.seg",
        r"blocks/HIGHWATER",
        r"blocks/LOCK",  # ... with its (empty) lock file
        r"snapshots/state-\d{12}\.snap",  # state snapshots
        r"keys/validator\.json",  # the node key, ENCRYPTED under the node's password
        rf"guard/signguard-{key}\.json",  # the sign guard: AS OLD AS THE BACKUP
        rf"guard/signguard-{key}\.json\.lock",
        rf"guard/wal-{key}-\d{{12}}\.log",  # the consensus log of the height the node was working on
    ]
    for name in back:
        assert sum(bool(re.fullmatch(pattern, name)) for pattern in expected) == 1, name
    for pattern in expected:
        assert any(re.fullmatch(pattern, name) for name in back), pattern

    # The signing key: only as the encrypted key file, the same bytes as on the node.  Not the key itself.
    _, seed, _ = common.open_key_file(str(site.net.key_files[0]), PASSWORD, ("validator",))
    backup_key = raw_backup_key(site.backups.key_file)
    for name, content in back.items():
        for secret in (seed, seed.hex().encode(), PASSWORD.encode(), backup_key, backup_key.hex().encode()):
            assert secret not in content, name  # not the raw key, not a password, not the backup key
    assert json.loads(back["keys/validator.json"])["cipher"]

    # The sign guard in the backup is old, and the marker written by the restore is what makes that harmless:
    # the restored directory says "restored at this height, nobody has said how far the validator signed".
    assert marker == {"kind": marker["kind"], "restored_height": site.new["height"], "signed_through": None, "version": marker["version"]}
    assert json.loads(back[f"guard/signguard-{key}.json"])["height"] <= site.new["height"] + 1

    # A private key that is NOT encrypted stops the backup, and nothing is stored.
    before = {dest: files_under(dest) for dest in site.backups.dests}
    leaky = tmp_path / "leaky"
    shutil.copytree(site.data, leaky)
    (leaky / "keys" / "validator.key").write_bytes(seed)
    _, err = site.backups.create(leaky, code=1)
    assert "keys/validator.key" in err and "No new backup was stored" in err and seed.hex() not in err
    assert {dest: files_under(dest) for dest in site.backups.dests} == before

    # What the operator leaves out on purpose is left out, and the report says so.
    made = site.backups.create(site.data, "--exclude", "keys", "--label", "without the key file")
    assert made["excluded"] == ["keys"] and made["key_files"] == []
    without, _ = restored(site, "--archive", made["backup"])
    assert without["backup"] == made["backup"]
    assert not any(name.startswith("keys/") for name in files_under(without["into"]))
    site.reset()


# -- drill 6: a write fails half way -------------------------------------------------------------------------------


@pytest.mark.slow
def test_a_write_error_half_way_leaves_the_old_state_or_the_new_one_and_says_which(site, tmp_path):
    """``RLIMIT_FSIZE`` makes the write that takes any file past the limit fail, in the real command."""
    backups = site.backups
    site.reset()
    before = {dest: files_under(dest) for dest in backups.dests}
    segment = max(len(content) for content in files_under(site.data).values())
    newest = len(before[backups.dests[0]][site.new["backup"]])
    older = len(before[backups.dests[0]][site.old["backup"]])
    assert older + 4096 < newest and segment + 4096 < newest

    def unchanged():
        assert {dest: files_under(dest) for dest in backups.dests} == before  # the old state: whole, and nothing new
        assert os.listdir(backups.work) == []
        checked, _ = backups.verify()
        assert checked["failed"] == 0 and checked["verified"] == 4

    # A backup: the write fails while the data directory is being copied ...
    _, err = backups.create(site.data, code=1, file_limit=segment - 1024)
    assert "File too large" in err and "No new backup was stored: every destination holds exactly what it held before" in err
    unchanged()
    # ... and while the archive is being written.
    _, err = backups.create(site.data, code=1, file_limit=segment + 2048)
    assert "could not create the archive" in err and "File too large" in err and "No new backup was stored" in err
    unchanged()

    # A restore: the write fails with the newest backup half fetched.  The older backup would fit, and
    # is NOT restored in its place: a full disk must not hand back an older state of the chain.
    err = refused(site, reason="could not write while restoring", file_limit=(older + newest) // 2)
    assert site.new["backup"] in err and "No older backup was tried" in err and "File too large" in err
    refused(site, reason="could not write while restoring", file_limit=2048)
    unchanged()
    # With room, the same command gives the new state, whole.
    report, into = restored(site, "--min-height", site.new["height"])
    assert report["backup"] == site.new["backup"]
    # And a directory that holds anything is never restored over, with no option to force it.
    held = files_under(into)
    _, err = backups.restore(into, site.genesis, code=1)
    assert "Nothing was restored" in err and files_under(into) == held
