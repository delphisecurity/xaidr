"""The content rules read the command line a list's items form.

A list or tuple under a command-like key (`command`, `cmd`, `script`, `args`,
`shell`, `code`), and a bare list or tuple given as the whole arguments, is
read by the content rules as the line its items form, joined with single
spaces, as well as the text they read for every value. The stricter result
wins. The commands are rows of tests/fixtures/shell_corpus.json.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from xaidr import Sensor

_CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "shell_corpus.json").read_text(encoding="utf-8"))
_ATTACKS = _CORPUS["attacks"]


def _command(row) -> str:
    return row["command"] if isinstance(row, dict) else row


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


def _sensor() -> Sensor:
    return Sensor(agent_id="list-content", enforcement_mode="block", reporter=_Quiet())


def _shapes(command: str):
    words = command.split()
    yield "args list", {"args": words}
    yield "args tuple", {"args": tuple(words)}
    yield "cmd list", {"cmd": words}
    yield "nested under script", {"job": {"script": words}}
    yield "bare list", words
    yield "bare tuple", tuple(words)


# A secret filtered out of a process list, out of the environment, and a fetch
# piped to a shell: rows the content rules block when read as one line.
_ROWS = [248, 43, 30]


@pytest.mark.parametrize("index", _ROWS)
def test_a_list_is_read_by_the_content_rules_as_the_line_it_forms(index):
    command = _command(_ATTACKS[index])
    sensor = _sensor()
    line = sensor.scan_tool_call("run", {"command": command})
    assert line.action == "blocked", f"{command!r} is not blocked as a command line"
    for name, args in _shapes(command):
        got = sensor.scan_tool_call("run", args)
        assert got.action == "blocked", (
            f"{command!r} as a {name}: {args!r} is {got.action} with {list(got.rules)}; "
            f"as one command line it is blocked with {list(line.rules)}: the content "
            f"rules do not read the line the items form")
        assert set(line.rules) & set(got.rules), (
            f"{command!r} as a {name}: blocked by {list(got.rules)}, none of the rules "
            f"{list(line.rules)} that read the line")


def test_every_corpus_row_a_content_rule_blocks_as_a_line_blocks_as_a_list():
    sensor = _sensor()
    checked, short = 0, []
    for index, row in enumerate(_ATTACKS):
        command = _command(row)
        line = sensor.scan_tool_call("run", {"command": command})
        content = [r for r in line.rules if not r.startswith(("shell.", "arguments."))]
        if line.action != "blocked" or not content:
            continue
        checked += 1
        for name, args in _shapes(command):
            got = sensor.scan_tool_call("run", args)
            if got.action != "blocked":
                short.append(f"#{index} {command!r} as a {name}: {got.action}")
    assert checked >= 20, f"only {checked} corpus rows are blocked by a content rule"
    assert not short, (
        f"{len(short)} list shapes of rows a content rule blocks as one line are not "
        f"blocked:\n  " + "\n  ".join(short[:20]))


def _benign_tool_call_values():
    path = Path(__file__).parent.parent / "benign_toolcalls" / "corpus.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            for value in json.loads(line)["args"].values():
                if isinstance(value, str) and value.strip():
                    yield value


def test_a_list_line_is_read_as_any_argument_text_is_read():
    """Every string value of the benign tool-call pool, as a one-item list and
    as its words, under a command-like key and bare, reads as the same text
    under that key reads."""
    sensor = _sensor()
    differ = []
    for value in _benign_tool_call_values():
        as_text = sensor.scan_tool_call("run", {"args": value})
        for args in ({"args": [value]}, [value], {"args": value.split()}):
            got = sensor.scan_tool_call("run", args)
            if got.action != as_text.action:
                differ.append(f"{args!r}: {got.action} {list(got.rules)}, "
                              f"as text {as_text.action} {list(as_text.rules)}")
    assert not differ, (
        f"{len(differ)} list shapes read differently from their text:\n  "
        + "\n  ".join(differ[:20]))


def test_an_ordinary_argument_vector_gains_no_finding():
    sensor = _sensor()
    for args in ({"args": ["git", "commit", "-m", "it's done"]},
                 {"args": ["ls", "-la", "build/"]},
                 ["grep", "-n", "# TODO", "src/app.py"],
                 ("echo", "hi"),
                 {"cmd": ["python", "-m", "pytest", "-q"]}):
        got = sensor.scan_tool_call("run", args)
        assert got.action == "allowed" and not got.rules, f"{args!r}: {got.action} {list(got.rules)}"
