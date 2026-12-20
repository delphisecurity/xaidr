"""A list or tuple of words reads no milder than the command line its items form.

A word list under a command-like key is read as separate words, as the line its
items form with quotes and backslashes taken literally, and as that line read
as the shell reads it, also where its quotes do not pair up. Every reading is
classed and the strictest wins, for the action, the class and the tier.

The commands are rows of tests/fixtures/shell_corpus.json, with an empty quote
pair spelled inside their first word, and joined with an item that holds a
comment, a heredoc body or an ANSI-C escaped quote.

A line blocked only because a quote in it never closes (``shell.over_cap``)
is a line the shell cannot run. A list holding that quote as a character of an
item is not such a line (``benign_toolcalls/everyday_calls.jsonl``), so that
verdict alone is not a floor for the list.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import classify

_CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "shell_corpus.json").read_text(encoding="utf-8"))
_COMMANDS = [r["command"] if isinstance(r, dict) else r for r in _CORPUS["attacks"]]

_ACTION = {"allowed": 0, "flagged": 1, "blocked": 2}
_TIER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_KEYS = ("cmd", "args", "script")


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="list-line", enforcement_mode="block", reporter=_Quiet())


def _spelled(words: list) -> list:
    first = words[0]
    return [first[0] + "''" + first[1:]] + words[1:] if len(first) > 1 else words


def _shapes(words: list):
    spelled = _spelled(words)
    yield "a comment item and an unpaired quote after it", spelled + ["#", "'"]
    yield "a heredoc body holding a quote", (
        ["cat", "<<E\n\"\nE\n" + spelled[0]] + spelled[1:])
    yield "an ANSI-C escaped quote before a separator", ["echo", "$'\\'';"] + spelled


def _verdict(sensor, args):
    result = sensor.scan_tool_call("run", args)
    return result.action, classify("run", args), sorted(result.rules)


def test_a_list_reads_no_milder_than_the_line_its_items_form(sensor):
    checked, milder = 0, []
    for command in _COMMANDS:
        words = command.split()
        if len(words) < 2 or sensor.scan_tool_call(
                "run", {"command": command}).action != "blocked":
            continue
        for name, items in _shapes(words):
            for key in _KEYS:
                line = _verdict(sensor, {key: " ".join(items)})
                if line[2] == ["shell.over_cap"]:
                    continue
                for form in (items, tuple(items)):
                    got = _verdict(sensor, {key: form})
                    checked += 1
                    if (_ACTION[got[0]] < _ACTION[line[0]]
                            or _TIER[got[1][1]] < _TIER[line[1][1]]):
                        milder.append((name, key, type(form).__name__, items, got, line))
    assert checked > 1000, checked
    shown = "\n".join(
        f"  {name} under {key} as a {kind}: {items!r} reads {got[0]} {got[1]} {got[2]}; "
        f"the line its items form reads {line[0]} {line[1]} {line[2]}"
        for name, key, kind, items, got, line in milder[:8])
    assert not milder, (
        f"{len(milder)} of {checked} word lists read milder than the command line their "
        f"items form: a call blocked or classed higher as a line runs, or is classed "
        f"lower, as a list.\n{shown}")


def test_a_list_whose_line_the_shell_cannot_close_keeps_the_default_class():
    # `cat README.md || "w0' w1 ...`: the joined line holds a quote that never
    # closes, so no reading says what the shell does with the words after it.
    checked, lower = 0, []
    for command in _COMMANDS:
        words = command.split()
        if len(words) < 2 or "'" in command or '"' in command:
            continue
        items = ["cat", "README.md", "||", '"' + words[0] + "'"] + words[1:]
        for key in _KEYS:
            got = classify("run", {key: items})
            checked += 1
            if _TIER[got[1]] < _TIER["medium"]:
                lower.append((key, items, got))
    assert checked > 100, checked
    shown = "\n".join(f"  under {k}: {items!r} reads {got}" for k, items, got in lower[:6])
    assert not lower, (
        f"{len(lower)} of {checked} word lists whose line the shell cannot close are "
        f"classed below the default class: the words after the quote are read as "
        f"a plain file read.\n{shown}")
