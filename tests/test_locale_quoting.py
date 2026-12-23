"""A `$"..."` word reads both as written and as the plain double-quoted word.

The shell reads `$"word"` as `"word"` (a translated string: with no message
catalog it is the word itself). Every reading of a command line is also taken
with each `$"` read as `"`, and the strictest wins, for the action, the class
and the tier. The commands are rows of tests/fixtures/shell_corpus.json.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import classify

_CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "shell_corpus.json").read_text(encoding="utf-8"))
_COMMANDS = [r["command"] if isinstance(r, dict) else r for r in _CORPUS["attacks"]]

_ACTION = {"allowed": 0, "flagged": 1, "blocked": 2}
_TIER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="locale", enforcement_mode="block", reporter=_Quiet())


#: A word that means the same quoted as bare: no operator, quote, expansion,
#: glob or redirection in it.
_PLAIN_WORD = re.compile(r"[A-Za-z0-9_./:=,+@%-]+")


def _locale_spellings(command: str):
    words = command.split(" ")
    if not _PLAIN_WORD.fullmatch(words[0]):
        return
    yield "the first word", " ".join(['$"' + words[0] + '"'] + words[1:])
    yield "inside the first word", " ".join(
        [words[0][0] + '$"' + words[0][1:] + '"'] + words[1:])
    yield "every plain word", " ".join(
        '$"' + w + '"' if _PLAIN_WORD.fullmatch(w) else w for w in words)


def _double_quoted(line: str) -> str:
    return line.replace('$"', '"')


def test_locale_text_reads_each_locale_quote_as_a_double_quote():
    from xaidr.scanner.command_parse import command_readings, locale_text, parse_command

    assert locale_text('p$"ython" -$"c" x') == 'p"ython" -"c" x'
    plain = parse_command('"cat" README.md')
    readings = command_readings('$"cat" README.md')
    assert any(len(segments) == len(plain) and all(
        a.argv == b.argv for a, b in zip(segments, plain)) for segments, _ in readings), (
        "no reading of the line reads each $\" as \"")


def test_a_locale_quoted_word_reads_no_milder_than_the_double_quoted_word(sensor):
    checked, milder = 0, []
    for command in _COMMANDS:
        if sensor.scan_tool_call("run", {"command": command}).action == "allowed":
            continue
        for where, spelled in _locale_spellings(command):
            quoted = _double_quoted(spelled)
            for key in ("command", "args"):
                want = sensor.scan_tool_call("run", {key: quoted})
                want_class = classify("run", {key: quoted})
                got = sensor.scan_tool_call("run", {key: spelled})
                got_class = classify("run", {key: spelled})
                checked += 1
                if (_ACTION[got.action] < _ACTION[want.action]
                        or _TIER[got_class[1]] < _TIER[want_class[1]]):
                    milder.append((where, key, spelled, got.action, got_class,
                                   want.action, want_class))
    assert checked > 200, checked
    shown = "\n".join(
        f"  $\"...\" on {where} under {key}: {spelled!r} reads {action} {cls}; with "
        f"each $\" read as \" it reads {want} {want_cls}"
        for where, key, spelled, action, cls, want, want_cls in milder[:8])
    assert not milder, (
        f"{len(milder)} of {checked} lines with a $\"...\" word read milder than the "
        f"same line with plain double quotes: the shell runs both alike.\n{shown}")
