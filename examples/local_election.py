#!/usr/bin/env python3
"""Run the walkthrough of ``docs/QUICKSTART.md`` on this machine and show every command.

    python3 examples/local_election.py

It reads the document, takes the commands out of its ``sh run`` blocks and
runs them in order in a new, empty directory: keys, a genesis document, four
nodes (four processes on 127.0.0.1), two complete elections (one in each
ballot mode), the audit of each in a directory that has nothing but the
genesis document and the exported record, and it stops the nodes.  Every
command is printed before it runs, with its output after it.

Nothing here knows the commands: they are the document's.  What this script
changes is said in the document's last section and printed when it starts:

* ``medivote`` is run as ``<this python> -m medivote`` from this repository;
* the passwords, which the document types at prompts, come from one
  environment variable (``--password-env``), because a script cannot answer a
  prompt.  Every key of the demonstration gets the same throwaway password;
* the port numbers of the document are replaced by free ports the system
  chooses;
* the two waiting times ``SETUP_SECONDS`` and ``VOTING_SECONDS`` are shorter
  (``--setup-seconds``, ``--voting-seconds``), because a script types faster.

The script understands only the few shell forms the document uses (see
:func:`parse_statements`) and refuses anything else, so the document cannot
quietly grow a step that is not run.  ``tests/integration/test_walkthrough.py``
imports this file and runs the same thing.
"""

from __future__ import annotations

import argparse
import ast
import atexit
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Callable, Iterator, Sequence

REPO = pathlib.Path(__file__).resolve().parent.parent
DOCUMENT = REPO / "docs" / "QUICKSTART.md"

#: The environment variable the passwords come from when a script runs the document.
PASSWORD_ENV = "MEDIVOTE_QUICKSTART_PASSWORD"
#: The warning every command prints once when it takes a password from the environment.
ENV_WARNING = "medivote: warning: taking a password from an environment variable"

#: Which password options each command of the document needs: (group, command) -> option stems.
#: ``--<stem>password-env`` is added for every stem the document's command does not give itself.
PASSWORD_OPTIONS: dict[tuple[str, str], tuple[str, ...]] = {
    ("keys", "new"): ("",),
    ("node", "init"): ("",),
    ("node", "run"): ("",),
    ("election", "create"): ("",),
    ("election", "registration"): ("",),
    ("election", "roll-add"): ("",),
    ("election", "roll-seal"): ("",),
    ("election", "vote"): ("",),
    ("election", "verify-vote"): ("",),
    ("election", "trustee-step"): ("", "transport-", "state-"),
    ("election", "decrypt"): ("", "transport-", "state-"),
}

#: The ports the document uses (it says so in its section 3); a runner maps them to free ones.
DOCUMENT_PORTS: tuple[int, ...] = (26611, 26612, 26613, 26614, 26621, 26622, 26623, 26624)
#: The two waiting times of the document that a runner may shorten.
KNOBS: tuple[str, ...] = ("SETUP_SECONDS", "VOTING_SECONDS")

RUN_INFO = ("sh", "run")
STOP_INFO = ("text", "stop-nodes")

_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_FOR = re.compile(rf"^for ({_NAME}) in (.+); do$")
_UNTIL = re.compile(r"^until (medivote .+) \| grep -q '([^']+)'; do sleep ([0-9]+); done$")
_CAPTURE = re.compile(rf"^({_NAME})=\$\((medivote .+) \| sed -n 's/([^/']+)/([^/']*)/p'\)$")
_ARITH = re.compile(rf"^({_NAME})=\$\(\((.+)\)\)$")
_NOW = re.compile(rf"^({_NAME})=\$\(date \+%s\)$")
_ASSIGN = re.compile(rf"^({_NAME})=(\S*)$")
_HEREDOC = re.compile(r"^cat > (\S+) <<EOF$")
_VARIABLE = re.compile(rf"\$(?:\{{({_NAME})\}}|({_NAME}))")
_INVOCATION = re.compile(r"(?:^|\$\(|^until )medivote ")


class WalkthroughError(Exception):
    """The document could not be run: a line this runner does not understand, or a command that failed."""


# -- the document ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Block:
    """One fenced block of the document."""

    info: tuple[str, ...]  # the words after the opening fence, e.g. ("sh", "run")
    first_line: int  # the document line of the first line inside the fence (1-based)
    lines: tuple[str, ...]
    section: str  # the heading the block stands under


def fenced_blocks(text: str) -> list[Block]:
    """Every fenced block of a Markdown text, in order."""
    blocks: list[Block] = []
    section = ""
    inside: tuple[tuple[str, ...], int, list[str]] | None = None
    for number, line in enumerate(text.split("\n"), start=1):
        if inside is None:
            if line.startswith("```"):
                inside = (tuple(line[3:].split()), number + 1, [])
            elif line.startswith("#"):
                section = line.lstrip("#").strip()
        elif line.startswith("```"):
            blocks.append(Block(inside[0], inside[1], tuple(inside[2]), section))
            inside = None
        else:
            inside[2].append(line)
    if inside is not None:
        raise WalkthroughError(f"the fenced block that starts at line {inside[1] - 1} is never closed")
    return blocks


@dataclass(frozen=True)
class Statement:
    """One thing to do, with the document line it starts at."""

    line: int
    kind: str  # run, capture, until, for, assign, arith, now, heredoc, mkdir, cp, cd, stop
    text: str  # as the document has it (continuation lines joined)
    name: str = ""
    command: str = ""  # the medivote command, as text
    pattern: str = ""
    replacement: str = ""
    seconds: int = 0
    words: tuple[str, ...] = ()
    body: tuple["Statement", ...] = ()


def _logical_lines(block: Block) -> list[tuple[int, str]]:
    """The block's lines with backslash continuations joined; a here-document's lines stay as they are."""
    out: list[tuple[int, str]] = []
    pending: tuple[int, str] | None = None
    in_heredoc = False
    for offset, raw in enumerate(block.lines):
        number = block.first_line + offset
        if in_heredoc:
            out.append((number, raw))
            in_heredoc = raw != "EOF"
            continue
        line = raw.strip()
        if pending is not None:
            line = pending[1] + " " + line
            number = pending[0]
            pending = None
        if line.endswith("\\"):
            pending = (number, line[:-1].rstrip())
            continue
        if not line or line.startswith("#"):
            continue
        out.append((number, line))
        in_heredoc = _HEREDOC.match(line) is not None
    if pending is not None or in_heredoc:
        raise WalkthroughError(f"the block at line {block.first_line} ends inside a continued line or a here-document")
    return out


def parse_statements(block: Block) -> list[Statement]:
    """The statements of one ``sh run`` block.

    The forms understood, and nothing else (each is plain POSIX shell, so
    the block can be pasted into a terminal as it is)::

        medivote ARGS...                                  a command
        NAME=$(medivote ARGS... | sed -n 's/RE/TEXT/p')   keep part of its output
        until medivote ARGS... | grep -q 'RE'; do sleep N; done
        for NAME in WORD...; do  ...  done                (may be nested)
        NAME=WORD      NAME=$(date +%s)      NAME=$(( ARITHMETIC ))
        cat > FILE <<EOF  ...  EOF                        ($NAME is replaced)
        mkdir -p DIR...      cp FILE... DIR      cd DIR
    """
    lines = _logical_lines(block)
    position = 0

    def parse_until(stop: str | None) -> list[Statement]:
        nonlocal position
        out: list[Statement] = []
        while position < len(lines):
            number, line = lines[position]
            position += 1
            if line == "done":
                if stop != "done":
                    raise WalkthroughError(f"line {number}: 'done' without 'for'")
                return out
            match = _FOR.match(line)
            if match:
                body = parse_until("done")
                out.append(Statement(number, "for", line, name=match[1], words=tuple(match[2].split()), body=tuple(body)))
                continue
            match = _HEREDOC.match(line)
            if match:
                content: list[str] = []
                while lines[position][1] != "EOF":
                    content.append(lines[position][1])
                    position += 1
                position += 1
                out.append(Statement(number, "heredoc", line, name=match[1], words=tuple(content)))
                continue
            out.append(_simple(number, line))
        if stop is not None:
            raise WalkthroughError(f"the block at line {block.first_line}: 'for' without 'done'")
        return out

    return parse_until(None)


def _simple(number: int, line: str) -> Statement:
    match = _UNTIL.match(line)
    if match:
        return Statement(number, "until", line, command=match[1], pattern=match[2], seconds=int(match[3]))
    match = _CAPTURE.match(line)
    if match:
        return Statement(number, "capture", line, name=match[1], command=match[2], pattern=match[3], replacement=match[4])
    match = _NOW.match(line)
    if match:
        return Statement(number, "now", line, name=match[1])
    match = _ARITH.match(line)
    if match:
        return Statement(number, "arith", line, name=match[1], command=match[2].strip())
    if line.startswith("medivote "):
        if any(mark in line for mark in ("|", ">", "<", ";", "&", "$(", "`")):
            raise WalkthroughError(f"line {number}: this runner does not understand: {line}")
        return Statement(number, "run", line, command=line)
    match = _ASSIGN.match(line)
    if match and "$(" not in line and "`" not in line:
        return Statement(number, "assign", line, name=match[1], command=match[2])
    words = line.split()
    if words[:2] == ["mkdir", "-p"] and len(words) > 2:
        return Statement(number, "mkdir", line, words=tuple(words[2:]))
    if words[0] == "cp" and len(words) > 2:
        return Statement(number, "cp", line, words=tuple(words[1:]))
    if words[0] == "cd" and len(words) == 2:
        return Statement(number, "cd", line, words=(words[1],))
    raise WalkthroughError(f"line {number}: this runner does not understand: {line}")


def document_statements(text: str) -> list[tuple[Block, list[Statement]]]:
    """The runnable blocks of the document in order, each with its statements.

    A ``text stop-nodes`` block (the place where the reader presses Ctrl-C in
    the nodes' terminals) is one statement of kind ``stop``.
    """
    out: list[tuple[Block, list[Statement]]] = []
    for block in fenced_blocks(text):
        if block.info[:2] == RUN_INFO:
            out.append((block, parse_statements(block)))
        elif block.info[:2] == STOP_INFO:
            out.append((block, [Statement(block.first_line, "stop", "stop the nodes")]))
    return out


def commands_in_document(text: str) -> list[tuple[int, str]]:
    """Every ``medivote`` command written in any fenced block, runnable or not: (document line, text).

    This is deliberately a different, cruder reading of the document than
    :func:`document_statements`: a line counts if it calls ``medivote`` at the
    start, inside ``$(`` or after ``until``, in whatever kind of block it
    stands.  A test compares the two.
    """
    found: list[tuple[int, str]] = []
    for block in fenced_blocks(text):
        for offset, raw in enumerate(block.lines):
            line = raw.strip()
            if _INVOCATION.search(line) or re.match(rf"^{_NAME}=\$\(medivote ", line):
                found.append((block.first_line + offset, line))
    return found


# -- running it --------------------------------------------------------------------------------------


@dataclass
class Record:
    """One ``medivote`` process that was run."""

    line: int  # the document line of its statement
    section: str
    args: tuple[str, ...]  # what follows ``medivote``, as run (ports replaced, password options added)
    cwd: str
    returncode: int | None  # None while a node runs
    stdout: str
    stderr: str
    seconds: float


_LIVE: set["subprocess.Popen[str]"] = set()


def kill_everything() -> int:
    """Kill every process a runner of this interpreter started and has not seen exit.  Returns how many."""
    killed = 0
    for process in list(_LIVE):
        if process.poll() is None:
            process.kill()
            killed += 1
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:  # pragma: no cover - a process that survives SIGKILL
            pass
        _LIVE.discard(process)
    return killed


atexit.register(kill_everything)


def reserve_ports(count: int) -> tuple[list[int], list[socket.socket]]:
    """``count`` different ports of 127.0.0.1 that the system chose (each from a socket bound to port 0).

    The nodes need their ports written down before they start (each one's
    list of peers names the others' ports), so the ports are chosen first
    and used some seconds later, and on a busy machine another program can
    be given one of them in between.  On Linux the sockets that found the
    ports are therefore kept, bound and not listening, until the walkthrough
    is over: a node can still listen on such a port (both sockets allow
    address reuse), while the system gives it to nobody else.  Elsewhere
    that is not so, and the sockets are closed at once.  The caller closes
    the sockets that are returned.
    """
    sockets = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(count)]
    try:
        for sock in sockets:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in sockets]
    except BaseException:
        for sock in sockets:
            sock.close()
        raise
    if sys.platform.startswith("linux"):
        return ports, sockets
    for sock in sockets:
        sock.close()
    return ports, []


def _arithmetic(expression: str, variables: dict[str, str]) -> int:
    """Whole-number arithmetic with + - * and parentheses over numbers and variable names; no ``eval``."""

    def value(node: ast.expr) -> int:
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.Name):
            return int(variables[node.id])
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
            left, right = value(node.left), value(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            return left - right if isinstance(node.op, ast.Sub) else left * right
        raise WalkthroughError(f"arithmetic this runner does not understand: {expression}")

    return value(ast.parse(expression.strip(), mode="eval").body)


def _say(line: str) -> None:
    print(line, flush=True)


@dataclass
class Runner:
    """Runs the document's statements in ``workdir``.

    ``ports`` maps the document's port numbers to the ones to use; ``knobs``
    replaces the values the document assigns to ``SETUP_SECONDS`` and
    ``VOTING_SECONDS``; ``say`` receives every line that is shown.
    """

    workdir: pathlib.Path
    password: str
    ports: dict[int, int]
    knobs: dict[str, str] = field(default_factory=dict)
    say: Callable[[str], None] = _say
    command_timeout: float = 120.0
    wait_timeout: float = 900.0
    stop_timeout: float = 30.0
    python: str = sys.executable

    def __post_init__(self) -> None:
        self.cwd = self.workdir
        self.variables: dict[str, str] = {}
        self.records: list[Record] = []
        self.lines_run: set[int] = set()
        self.nodes: list[tuple[Record, "subprocess.Popen[str]", pathlib.Path]] = []
        self.node_exits: list[tuple[tuple[str, ...], int | None, float]] = []
        self.section_seconds: dict[str, float] = {}
        self.section = ""
        self.env = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join([str(REPO), *filter(None, [os.environ.get("PYTHONPATH")])]),
            "PYTHONUNBUFFERED": "1",
            PASSWORD_ENV: self.password,
        }
        unknown = set(self.knobs) - set(KNOBS)
        if unknown:
            raise WalkthroughError(f"only {', '.join(KNOBS)} may be replaced, not {sorted(unknown)}")
        self._port_pattern = re.compile(
            "(?<![0-9a-f])(" + "|".join(str(port) for port in self.ports) + ")(?![0-9a-f])"
        ) if self.ports else None

    # -- words ---------------------------------------------------------------------------------------

    def expand(self, word: str) -> str:
        """``$NAME`` and ``${NAME}`` replaced; then the document's ports replaced by the ones in use."""

        def lookup(match: "re.Match[str]") -> str:
            name = match[1] or match[2]
            if name not in self.variables:
                raise WalkthroughError(f"the document uses ${name} before it sets it")
            return self.variables[name]

        text = _VARIABLE.sub(lookup, word)
        if self._port_pattern is not None:
            text = self._port_pattern.sub(lambda match: str(self.ports[int(match[1])]), text)
        return text

    def arguments(self, command: str) -> list[str]:
        """The arguments of a ``medivote`` command of the document, as they are run."""
        words = [self.expand(word) for word in shlex.split(command)]
        if words[0] != "medivote":
            raise WalkthroughError(f"not a medivote command: {command}")
        args = words[1:]
        for stem in PASSWORD_OPTIONS.get((args[0], args[1]) if len(args) > 1 else ("", ""), ()):
            if f"--{stem}password-file" not in args and f"--{stem}password-env" not in args:
                args += [f"--{stem}password-env", PASSWORD_ENV]
        return args

    # -- processes -----------------------------------------------------------------------------------

    def _show(self, text: str) -> None:
        self.say(f"$ {text}")

    def run_command(self, statement: Statement, *, quiet: bool = False, check: bool = True) -> Record:
        """Run one ``medivote`` command to its end and record it."""
        args = self.arguments(statement.command)
        if not quiet:
            self._show(shlex.join(["medivote", *args]))
        started = time.monotonic()
        try:
            done = subprocess.run(
                [self.python, "-m", "medivote", *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                cwd=str(self.cwd),
                env=self.env,
                timeout=self.command_timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise WalkthroughError(f"line {statement.line}: no answer after {self.command_timeout:.0f} s: {statement.text}") from error
        record = Record(
            statement.line, self.section, tuple(args), str(self.cwd), done.returncode, done.stdout, done.stderr, time.monotonic() - started
        )
        self.records.append(record)
        self.lines_run.add(statement.line)
        if not quiet:
            for line in (done.stdout + done.stderr).splitlines():
                if not line.startswith(ENV_WARNING):
                    self.say(f"  {line}")
        if check and done.returncode != 0:
            raise WalkthroughError(
                f"line {statement.line}: exit status {done.returncode} from: medivote {shlex.join(args)}\n{done.stdout}{done.stderr}"
            )
        return record

    def start_node(self, statement: Statement) -> None:
        """Start ``medivote node run`` and go on once it has printed where it listens."""
        args = self.arguments(statement.command)
        self._show(shlex.join(["medivote", *args]) + "        (keeps running; its output goes to a log file)")
        log_path = self.workdir / f"node-run-{len(self.records):03d}.log"
        started = time.monotonic()
        with open(log_path, "w", encoding="utf-8") as log:
            process = subprocess.Popen(
                [self.python, "-m", "medivote", *args],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                cwd=str(self.cwd),
                env=self.env,
                text=True,
            )
        _LIVE.add(process)
        record = Record(statement.line, self.section, tuple(args), str(self.cwd), None, "", "", 0.0)
        self.records.append(record)
        self.lines_run.add(statement.line)
        self.nodes.append((record, process, log_path))
        deadline = started + self.command_timeout
        while True:
            output = log_path.read_text(encoding="utf-8")
            if any(line.startswith("rpc: ") for line in output.splitlines()):
                break
            if process.poll() is not None:
                raise WalkthroughError(f"line {statement.line}: the node stopped at once (exit status {process.returncode}):\n{output}")
            if time.monotonic() > deadline:
                raise WalkthroughError(f"line {statement.line}: the node did not say where it listens:\n{output}")
            time.sleep(0.05)
        record.seconds = time.monotonic() - started
        for line in output.splitlines():
            if not line.startswith(ENV_WARNING):
                self.say(f"  {line}")

    def stop_nodes(self) -> None:
        """SIGTERM to every running node; each must exit by itself within ``stop_timeout``."""
        running = [entry for entry in self.nodes if entry[1].poll() is None]
        self.say(f"$ kill -TERM <the {len(running)} node processes>        (Ctrl-C in each node's terminal does the same)")
        started = time.monotonic()
        for _, process, _ in running:
            process.send_signal(signal.SIGTERM)
        for record, process, log_path in running:
            try:
                code: int | None = process.wait(max(0.1, started + self.stop_timeout - time.monotonic()))
            except subprocess.TimeoutExpired:
                code = None  # the caller sees None; close() kills it
            took = time.monotonic() - started
            record.returncode = code
            record.stdout = log_path.read_text(encoding="utf-8")
            if code is not None:
                _LIVE.discard(process)
            self.node_exits.append((record.args, code, took))
            last = (record.stdout.strip().splitlines() or [""])[-1]
            self.say(f"  {record.args[2]}: exit status {code} after {took:.1f} s; last line: {last}")
        self.nodes = [entry for entry in self.nodes if entry[1].poll() is None]
        if not running:
            raise WalkthroughError("the document stops the nodes where none is running")
        if any(entry[0].returncode != 0 for entry in running):
            raise WalkthroughError("a node did not stop with exit status 0")

    def close(self) -> None:
        """Kill whatever is still running.  Always call it (``finally``)."""
        for record, process, log_path in self.nodes:
            if process.poll() is None:
                process.kill()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                continue
            _LIVE.discard(process)
            if record.returncode is None:
                record.returncode = process.returncode
                record.stdout = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
        self.nodes = []

    # -- statements ----------------------------------------------------------------------------------

    def path(self, word: str) -> pathlib.Path:
        return (self.cwd / self.expand(word)).resolve()

    def execute(self, statement: Statement) -> None:
        kind = statement.kind
        if kind == "run":
            if statement.command.startswith("medivote node run "):
                self.start_node(statement)
            else:
                self.run_command(statement)
        elif kind == "capture":
            record = self.run_command(statement)
            pattern = re.compile(statement.pattern.replace("\\(", "(").replace("\\)", ")"))
            kept = [pattern.sub(statement.replacement, line, count=1) for line in record.stdout.splitlines() if pattern.search(line)]
            if len(kept) != 1:
                raise WalkthroughError(f"line {statement.line}: {len(kept)} lines of the output match {statement.pattern!r}, not one")
            self.variables[statement.name] = kept[0]
            self.say(f"  ({statement.name} is now {kept[0]})")
        elif kind == "until":
            self._show(statement.text)
            pattern = re.compile(statement.pattern)
            deadline = time.monotonic() + self.wait_timeout
            shown = ""
            while True:
                record = self.run_command(statement, quiet=True, check=False)
                state = next((line for line in record.stdout.splitlines() if line.startswith("status:")), "")
                word = state.split()[1] if len(state.split()) > 1 else ""
                if word and word != shown:
                    self.say(f"  {state}")
                    shown = word
                if any(pattern.search(line) for line in record.stdout.splitlines()):
                    break
                if "failed" in state:
                    raise WalkthroughError(f"line {statement.line}: the election failed while waiting:\n{record.stdout}{record.stderr}")
                if time.monotonic() > deadline:
                    raise WalkthroughError(f"line {statement.line}: still waiting after {self.wait_timeout:.0f} s:\n{record.stdout}{record.stderr}")
                time.sleep(statement.seconds)
        elif kind == "for":
            for word in statement.words:
                self.variables[statement.name] = self.expand(word)
                for inner in statement.body:
                    self.execute(inner)
        elif kind == "assign":
            value = self.knobs.get(statement.name, self.expand(statement.command))
            self.variables[statement.name] = value
            note = "        (the document says " + statement.command + ")" if statement.name in self.knobs else ""
            self._show(f"{statement.name}={value}{note}")
        elif kind == "now":
            self.variables[statement.name] = str(int(time.time()))
            self._show(statement.text)
        elif kind == "arith":
            self.variables[statement.name] = str(_arithmetic(statement.command, self.variables))
            self._show(statement.text)
        elif kind == "heredoc":
            target = self.path(statement.name)
            self._show(f"cat > {self.expand(statement.name)} <<EOF")
            content = [self.expand(line) for line in statement.words]
            for line in content:
                self.say(f"  {line}")
            target.write_text("".join(line + "\n" for line in content), encoding="utf-8")
        elif kind == "mkdir":
            self._show(statement.text)
            for word in statement.words:
                self.path(word).mkdir(parents=True, exist_ok=True)
        elif kind == "cp":
            self._show(statement.text)
            target = self.path(statement.words[-1])
            if not target.is_dir():
                raise WalkthroughError(f"line {statement.line}: cp needs an existing directory as its last word")
            for word in statement.words[:-1]:
                shutil.copy(self.path(word), target)
        elif kind == "cd":
            self._show(statement.text)
            target = self.path(statement.words[0])
            if not target.is_dir() or self.workdir.resolve() not in (target, *target.parents):
                raise WalkthroughError(f"line {statement.line}: cd outside the walkthrough's directory")
            self.cwd = target
        elif kind == "stop":
            self.stop_nodes()
        else:  # pragma: no cover
            raise WalkthroughError(f"line {statement.line}: unknown statement {kind}")

    def run_document(self, text: str) -> None:
        """Run every runnable block of the document, in order."""
        for block, statements in document_statements(text):
            if block.section != self.section:
                self.section = block.section
                self.say("")
                self.say(f"== {self.section}")
            started = time.monotonic()
            try:
                for statement in statements:
                    self.execute(statement)
            finally:
                self.section_seconds[self.section] = self.section_seconds.get(self.section, 0.0) + time.monotonic() - started


def record_of(runner: Runner) -> dict[str, object]:
    """Everything a runner did, as JSON-safe data (it holds outputs and public values, never the password)."""
    return {
        "knobs": dict(runner.knobs),
        "lines_run": sorted(runner.lines_run),
        "node_exits": [{"args": list(args), "returncode": code, "seconds": seconds} for args, code, seconds in runner.node_exits],
        "ports": {str(documented): actual for documented, actual in runner.ports.items()},
        "records": [
            {
                "args": list(record.args),
                "cwd": record.cwd,
                "line": record.line,
                "returncode": record.returncode,
                "seconds": record.seconds,
                "section": record.section,
                "stderr": record.stderr,
                "stdout": record.stdout,
            }
            for record in runner.records
        ],
        "section_seconds": dict(runner.section_seconds),
        "variables": dict(runner.variables),
    }


def walk(
    workdir: pathlib.Path,
    *,
    document: pathlib.Path = DOCUMENT,
    setup_seconds: int = 45,
    voting_seconds: int = 20,
    say: Callable[[str], None] | None = None,
    password: str | None = None,
    record: pathlib.Path | None = None,
) -> Runner:
    """Run the whole document in ``workdir`` (which must be empty).  Stops or kills every node it started.

    With ``record`` what was done is written there as JSON, also when the run fails half way.
    """
    if any(workdir.iterdir()):
        raise WalkthroughError(f"{workdir} is not empty")
    actual, held = reserve_ports(len(DOCUMENT_PORTS))
    try:
        runner = Runner(
            workdir,
            password if password is not None else secrets.token_urlsafe(12),
            dict(zip(DOCUMENT_PORTS, actual)),
            {"SETUP_SECONDS": str(setup_seconds), "VOTING_SECONDS": str(voting_seconds)},
            say if say is not None else _say,
        )
        try:
            runner.run_document(document.read_text(encoding="utf-8"))
        finally:
            runner.close()
            if record is not None:
                record.write_text(json.dumps(record_of(runner), indent=1, sort_keys=True), encoding="utf-8")
    finally:
        for sock in held:
            sock.close()
    return runner


def _sections(runner: Runner) -> Iterator[str]:
    yield "How long each part took:"
    for name, seconds in runner.section_seconds.items():
        yield f"  {seconds:7.1f} s  {name}"
    yield f"  {sum(runner.section_seconds.values()):7.1f} s  in all"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--dir", help="an empty directory to work in and keep (default: a temporary one, removed at the end)")
    parser.add_argument("--setup-seconds", type=int, default=45, help="time from writing an election's definition to its opening (default 45)")
    parser.add_argument("--voting-seconds", type=int, default=20, help="how long each election is open (default 20)")
    parser.add_argument("--record", help="also write what was run, with every output, to this file as JSON (the test reads it)")
    options = parser.parse_args(argv)
    # SIGTERM ends this script like Ctrl-C does: through the 'finally' blocks that stop the nodes.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))

    print(f"Running the commands of {DOCUMENT}")
    print("Every password prompt of the document is answered from the environment variable")
    print(f"{PASSWORD_ENV} (one throwaway password for every key of this demonstration: the one")
    print("that variable holds now, or else a random one that is never shown); a real election types")
    print("each password at a prompt.  Ports are free ports of 127.0.0.1.", flush=True)
    temporary = None if options.dir else tempfile.TemporaryDirectory(prefix="medivote-quickstart-")
    workdir = pathlib.Path(options.dir if options.dir else temporary.name if temporary else ".")
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        runner = walk(
            workdir,
            setup_seconds=options.setup_seconds,
            voting_seconds=options.voting_seconds,
            password=os.environ.get(PASSWORD_ENV) or None,
            record=pathlib.Path(options.record) if options.record else None,
        )
    except WalkthroughError as error:
        print(f"\nThe walkthrough stopped: {error}", file=sys.stderr)
        return 1
    finally:
        kill_everything()
        if temporary is not None:
            temporary.cleanup()
    print()
    for line in _sections(runner):
        print(line)
    print("\nBoth elections were run, counted and verified from their exported records; every node stopped with exit status 0.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
