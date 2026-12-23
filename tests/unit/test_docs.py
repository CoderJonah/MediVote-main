"""The documents name only things that exist.

For the documents listed in ``DOCUMENTS`` this file checks that

* every relative link leads to a file in the repository;
* every file or directory named in backticks exists (a name that starts with
  ``medivote/`` may also be a hash tag that the code uses);
* every dotted name that starts with ``medivote.`` can be imported;
* every ``medivote ...`` command and every ``--option`` is one the real
  command line parser knows (the parser is built, nothing is run);
* every ``make`` target is in the Makefile;
* the layering the documents describe is the layering of the imports;
* there is no unfinished-work marker, no dash used as punctuation, no
  character outside the plain ones and no count of tests.

Documents that are not in ``DOCUMENTS`` are checked only as link targets.

``BEING_WRITTEN`` is an allowance for documents that are linked before they
exist in the tree.  It is empty: every linked document is here.
"""

from __future__ import annotations

import argparse
import ast
import importlib
import re
from pathlib import Path

import pytest

from medivote.cli.main import build_parser

REPO = Path(__file__).resolve().parents[2]

DOCUMENTS: tuple[str, ...] = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/ARCHITECTURE.md",
    "docs/PROTOCOL.md",
    "docs/THREAT_MODEL.md",
    "docs/WEBSITE.md",
    "docs/TALLY_RULES.md",
    "docs/STATUS.md",
)
#: Only its comments are a document; it is checked for names and words, not for links.
WORKFLOW = ".github/workflows/ci.yml"

#: Links that may lead nowhere until the other workers' documents are merged (see the top).
BEING_WRITTEN: frozenset[str] = frozenset()

#: Options of other programs that the documents show.
OTHER_PROGRAMS_OPTIONS: frozenset[str] = frozenset({"--check", "--ignore-missing-imports", "--test"})

#: Files an operator makes, which are therefore not in the repository.
OPERATORS_FILES: frozenset[str] = frozenset({"config.json", "genesis.json"})

#: Where a short name such as ``crypto/ring.py`` or ``consensus/wal.py`` is looked for.
SEARCH_ROOTS: tuple[str, ...] = ("", "medivote", "medivote/chain", "docs", "web", "web/js/medivote", "tests", "tools")

FILE_SUFFIXES: tuple[str, ...] = (".py", ".md", ".mjs", ".json", ".yml", ".toml", ".html", ".css", ".txt")

#: The layers of CONTRIBUTING.md, "The layering rule", from the foundation upwards.
LAYERS: tuple[str, ...] = (
    "codec",
    "errors",
    "crypto",
    "tally",
    "protocol",
    "chain",
    "backup",
    "audit",
    "client",
    "election",
    "node",
    "cli",
)
#: ``codec`` and ``errors`` are one layer.
LAYER_OF: dict[str, int] = {name: max(0, index - 1) for index, name in enumerate(LAYERS)}

_LINK = re.compile(r"\[[^\]\n]*\]\(([^)\s]+)\)")
_CODE_SPAN = re.compile(r"`([^`\n]+)`")
_PATH = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./*-]*")
_DOTTED = re.compile(r"medivote(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
_OPTION = re.compile(r"--[a-z][a-z0-9-]*")
_TAG_LITERAL = re.compile(r"\"(medivote/[a-z0-9/_-]+)\"")


def _read(name: str) -> str:
    return (REPO / name).read_text(encoding="utf-8")


def _code_spans(text: str) -> list[str]:
    """Every inline code span, every line of every fenced block, and every indented command line."""
    spans: list[str] = []
    fenced = False
    prose: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif fenced:
            spans.append(line.strip())
        elif line.startswith("    ") and line.strip().startswith(("medivote ", "python3 ", "node ", "make ")):
            spans.append(line.strip())
        else:
            prose.append(line)
    spans.extend(_CODE_SPAN.findall("\n".join(prose)))
    return spans


def _workflow_comments() -> str:
    lines = (line.strip() for line in _read(WORKFLOW).splitlines())
    return "\n".join(line.lstrip("#").strip() for line in lines if line.startswith("#"))


def _texts() -> dict[str, str]:
    texts = {name: _read(name) for name in DOCUMENTS}
    texts[WORKFLOW] = _workflow_comments()
    return texts


def _commands() -> dict[str, dict[str, frozenset[str]]]:
    """``{group: {command: its options}}`` from the parser the command line really uses."""

    def choices(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                return dict(action.choices)
        return {}

    table: dict[str, dict[str, frozenset[str]]] = {}
    for group, group_parser in choices(build_parser()).items():
        table[group] = {
            command: frozenset(option for action in parser._actions for option in action.option_strings)
            for command, parser in choices(group_parser).items()
        }
    return table


def _code_tags() -> frozenset[str]:
    """Every string literal in the package that starts with ``medivote/``: the hash tags and their prefixes."""
    tags: set[str] = set()
    for path in (REPO / "medivote").rglob("*.py"):
        tags.update(_TAG_LITERAL.findall(path.read_text(encoding="utf-8")))
    return frozenset(tags)


def _exists(name: str) -> bool:
    name = name.rstrip("/") or name
    for root in SEARCH_ROOTS:
        base = REPO / root
        if "*" in name:
            if any(base.glob(name)):
                return True
        elif (base / name).exists():
            return True
    if "/" not in name:  # a bare file name, as in "`roll.py` says ..."
        return any(found.name == name for top in ("medivote", "web", "tests", "tools") for found in (REPO / top).rglob(name))
    return False


def _is_being_written(name: str) -> bool:
    return any((Path(root) / name).as_posix() in BEING_WRITTEN for root in SEARCH_ROOTS)


def _looks_like_a_path(span: str) -> bool:
    if not _PATH.fullmatch(span) or not any(c.isalpha() for c in span):
        return False
    if span.endswith(FILE_SUFFIXES):
        return True
    return "/" in span and span.split("/")[0] in {"medivote", "web", "tests", "tools", "docs", "legacy", ".github"}


def _packages_imported(path: Path) -> set[str]:
    """The top-level parts of ``medivote`` that the module at ``path`` imports from."""
    inside = path.relative_to(REPO / "medivote").parts
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.ImportFrom):
            continue
        module = node.module.split(".") if node.module else []
        if node.level:
            package = list(inside[:-1])
            parts = package[: len(package) - (node.level - 1)] + module
        elif module[:1] == ["medivote"]:
            parts = module[1:]
        else:
            continue
        found.update([parts[0]] if parts else [alias.name for alias in node.names])
    return found


# -- links -------------------------------------------------------------------------


def _links() -> list[tuple[str, str]]:
    """``(document, repository path the link leads to)`` for every relative link."""
    found: list[tuple[str, str]] = []
    for name in DOCUMENTS:
        for target in _LINK.findall(_read(name)):
            if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue
            path = (REPO / name).parent / target.split("#")[0]
            found.append((name, path.resolve().relative_to(REPO).as_posix()))
    return found


def test_every_relative_link_leads_to_a_file() -> None:
    links = _links()
    assert len(links) > 30  # the pattern still finds them
    broken = sorted({(name, target) for name, target in links if target not in BEING_WRITTEN and not (REPO / target).exists()})
    assert broken == []


def test_the_allowance_for_documents_being_written_is_used_and_nothing_else_hides_behind_it() -> None:
    linked = {target for _, target in _links()}
    assert BEING_WRITTEN <= linked  # an entry nobody links to should be taken out
    assert all(target.startswith("docs/") and target.endswith(".md") for target in BEING_WRITTEN)
    assert not BEING_WRITTEN & set(DOCUMENTS)


def test_the_readme_leads_to_the_status_page_and_the_status_page_says_what_it_must() -> None:
    assert "(docs/STATUS.md)" in _read("README.md") and "(docs/QUICKSTART.md)" in _read("README.md")
    status = " ".join(_read("docs/STATUS.md").split())
    assert "must not be used for a real election" in status
    assert len(_read("docs/STATUS.md").splitlines()) <= 140  # two screens, not a third document


# -- names of files, modules and tags ---------------------------------------------------


def test_every_file_named_in_the_documents_exists() -> None:
    tags = _code_tags()
    checked, missing = 0, []
    for name, text in _texts().items():
        for span in _code_spans(text):
            for word in span.split():
                word = word.lstrip("(\"'").rstrip("),.;:\"'")
                if not _looks_like_a_path(word):
                    continue
                checked += 1
                if not (_exists(word) or word in tags or word in OPERATORS_FILES or _is_being_written(word)):
                    missing.append((name, word))
    assert checked > 300
    assert sorted(set(missing)) == []


def test_the_check_of_file_names_can_fail() -> None:
    assert _looks_like_a_path("medivote/crypto/no_such_module.py") and not _exists("medivote/crypto/no_such_module.py")
    assert _looks_like_a_path("docs/NO_SUCH.md") and not _exists("docs/NO_SUCH.md")
    assert not _exists("no_such_file.py") and not _exists("tests/unit/test_no_such_*.py")
    assert _exists("tests/unit/test_review_*.py") and _exists("crypto/ring.py") and _exists("consensus/wal.py")
    assert "medivote/election/no-such-tag" not in _code_tags() and "medivote/tally/tie" in _code_tags()


def test_every_dotted_name_can_be_imported() -> None:
    names = sorted({name for text in _texts().values() for span in _code_spans(text) for name in _DOTTED.findall(span)})
    assert "medivote.node.aio.stop_tasks" in names  # the search finds names at all
    for dotted in names:
        parts = dotted.split(".")
        for cut in range(len(parts), 0, -1):
            try:
                target: object = importlib.import_module(".".join(parts[:cut]))
            except ImportError:
                continue
            for attribute in parts[cut:]:
                assert hasattr(target, attribute), dotted
                target = getattr(target, attribute)
            break
        else:
            pytest.fail(dotted)


def test_the_tags_listed_in_the_protocol_document_are_in_the_code() -> None:
    text = _read("docs/PROTOCOL.md")
    section = text[text.index("## 18. Tags in use") : text.index("## 19.")]
    block = section[section.index("```") + 3 : section.index("```", section.index("```") + 3)]
    listed = block.split()
    assert len(listed) > 25 and all(tag.startswith("medivote/") for tag in listed)
    assert sorted(set(listed) - _code_tags()) == []


def test_every_row_of_the_threat_table_names_a_test_file_that_exists() -> None:
    text = _read("docs/THREAT_MODEL.md")
    table = text[text.index("## 2. Who can do what") : text.index("## 3. Cryptographic assumptions")]
    rows = [line for line in table.splitlines() if line.startswith("| **")]
    assert len(rows) == 11  # the eleven attackers of the work order
    for row in rows:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert len(cells) == 3 and all(cells), row[:40]
        files = [span for span in _CODE_SPAN.findall(cells[2]) if span.startswith(("tests/", "web/tests/"))]
        assert files and all((REPO / name).is_file() for name in files), row[:40]


# -- commands ----------------------------------------------------------------------


def test_every_command_and_option_in_the_documents_is_one_the_parser_knows() -> None:
    commands = _commands()
    every_option = {option for group in commands.values() for options in group.values() for option in options}
    assert {"keys", "genesis", "node", "election", "tally", "audit", "store", "backup"} == set(commands)
    seen_commands, unknown = 0, []
    for name, text in _texts().items():
        for span in _code_spans(text):
            words = span.split()
            if words[:1] == ["medivote"] and len(words) > 1:
                seen_commands += 1
                group = commands.get(words[1])
                if group is None:
                    unknown.append((name, span))
                    continue
                options = set(_OPTION.findall(span))
                if len(words) > 2 and not words[2].startswith("-"):
                    if words[2] not in group:
                        unknown.append((name, span))
                        continue
                    allowed = set(group[words[2]])
                else:
                    allowed = {option for known in group.values() for option in known}
                unknown.extend((name, f"{span}: {option}") for option in sorted(options - allowed))
            elif words[:1] != ["medivote"]:
                for option in _OPTION.findall(span):
                    if option not in every_option and option not in OTHER_PROGRAMS_OPTIONS:
                        unknown.append((name, f"{span}: {option}"))
    assert seen_commands >= 8
    assert unknown == []


def test_the_check_of_commands_reads_indented_command_lines_too() -> None:
    spans = _code_spans("Text.\n\n    medivote tally run --rule irv\n\nMore `medivote audit verify` text.\n")
    assert spans == ["medivote tally run --rule irv", "medivote audit verify"]
    lines = [span for span in _code_spans(_read("docs/TALLY_RULES.md")) if span.startswith("medivote tally run --rule")]
    assert len(lines) == 2 and all("--ballots" in line for line in lines)


def test_the_command_line_has_the_groups_the_status_page_lists() -> None:
    status = _read("docs/STATUS.md")
    listed = status[status.index("with the groups") : status.index("(`medivote/cli/`)")]
    assert set(_CODE_SPAN.findall(listed)) == set(_commands())


def test_every_make_target_in_the_documents_is_in_the_makefile() -> None:
    makefile = _read("Makefile")
    targets = set(re.findall(r"^([a-z][a-z-]*):", makefile, flags=re.MULTILINE))
    named = {
        span.split()[1]
        for text in _texts().values()
        for span in _code_spans(text)
        if span.startswith("make ") and len(span.split()) >= 2
    }
    assert {"check", "test"} <= named
    assert sorted(named - targets) == []


def test_the_workflow_runs_what_the_documents_say_it_runs() -> None:
    workflow = _read(WORKFLOW)
    for version in ("3.11", "3.12", "3.13"):
        assert f'"{version}"' in workflow
    assert 'python -m pytest -m "not slow"' in workflow and "python -m pytest -m slow" in workflow
    assert "node --test web/tests/" in workflow and 'node-version: "22"' in workflow
    assert re.search(r"^on:\n  push:\n  pull_request:\n", workflow, flags=re.MULTILINE)
    for name in ("README.md", "CONTRIBUTING.md", WORKFLOW):
        assert "never run" not in _read(name)


# -- the layering the documents describe -----------------------------------------------


def test_no_package_imports_from_a_layer_listed_after_it() -> None:
    contributing = _read("CONTRIBUTING.md")
    rule = contributing[contributing.index("## The layering rule") : contributing.index("## Conventions")]
    listed = re.findall(r"^\d+\. (.+)$", rule, flags=re.MULTILINE)
    in_document = [re.sub(r"medivote/|\.py|/", "", span) for line in listed for span in _CODE_SPAN.findall(line)]
    assert tuple(in_document) == LAYERS
    upward = []
    for path in sorted((REPO / "medivote").rglob("*.py")):
        own = path.relative_to(REPO / "medivote").parts[0].removesuffix(".py")
        if own not in LAYER_OF:
            continue  # __init__.py and __main__.py at the top
        upward.extend(
            (path.relative_to(REPO).as_posix(), other)
            for other in _packages_imported(path)
            if other in LAYER_OF and LAYER_OF[other] > LAYER_OF[own]
        )
    assert upward == []


def test_the_auditor_imports_nothing_from_the_code_it_checks() -> None:
    imported: set[str] = set()
    for path in (REPO / "medivote" / "audit").rglob("*.py"):
        imported |= _packages_imported(path)
    assert imported - {"audit"} == {"codec", "crypto", "errors", "protocol", "tally"}


def test_the_architecture_document_says_what_each_package_imports() -> None:
    text = " ".join(_read("docs/ARCHITECTURE.md").split())
    paragraph = text[text.index("As built: `crypto`") : text.index("`cli` imports from all of them")]
    checked = []
    for sentence in paragraph.removeprefix("As built: ").split(";"):
        names = _CODE_SPAN.findall(sentence.split(", and nothing from")[0])
        if not names:
            continue
        package, said = names[0], set(names[1:])
        checked.append(package)
        imported: set[str] = set()
        for path in (REPO / "medivote" / package).rglob("*.py"):
            imported |= _packages_imported(path)
        assert imported - {package} == said, package
    assert checked == ["crypto", "tally", "protocol", "chain", "backup", "audit", "client", "election", "node"]


# -- words ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", DOCUMENTS + (WORKFLOW,))
def test_plain_words_only(name: str) -> None:
    text = _texts()[name]
    assert "TODO" not in text and "FIXME" not in text and "XXX" not in text
    assert not [c for c in text if ord(c) > 0x2000]  # no long dashes, no typographic quotes, no pictures
    assert not re.search(r"\b\d[\d,]* (passed|failed|deselected|xfailed|skipped)\b", text)  # results go stale
    assert not re.search(r"\b\d[\d,]* (fast |slow |unit )?tests\b", text)


def _shouts(line: str) -> bool:
    """A heading in which several words after the first start with a capital for no reason."""
    names = {"MediVote", "Python", "JavaScript", "Schnorr", "Chaum-Pedersen", "ElGamal", "Condorcet", "Tideman"}
    words = re.sub(r"`[^`]*`|\([^)]*\)", "", line.lstrip("# ")).split()
    while words and words[0].rstrip(".").replace(".", "").isdigit():  # a section number
        words = words[1:]
    capitals = [w for w in words[1:] if w[:1].isupper() and not w.isupper() and w.strip(":,.") not in names]
    return len(capitals) >= 2


def test_headings_are_in_sentence_case() -> None:
    assert _shouts("## Known Limits, Most Serious First") and _shouts("### 3.1 The Key Ceremony")
    assert not _shouts("## Known limits, most serious first") and not _shouts("## 2. Who can do what")
    headings = [(name, line) for name in DOCUMENTS for line in _read(name).splitlines() if line.startswith("#")]
    assert len(headings) > 100
    assert [heading for heading in headings if _shouts(heading[1])] == []
