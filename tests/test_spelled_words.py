"""A command line with a spelled word reads as strictly as the line with that
word plain.

The shell reads `$'word'`, `$'\\x77ord'`, `$"word"`, `w''ord` and `\\word` as
`word`. The classifier and the content rules read the same lines
(`command_readings`, `reading_lines`), so the action, the tier and the content
rules that match are at least those of the plain line, for a word before a
process substitution, inside one, before a pipe and after a pipe. The commands
are the rows of tests/fixtures/shell_corpus.json that hold one or the other.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import classify
from xaidr.scanner.command_parse import command_readings, reading_lines

_CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "shell_corpus.json").read_text(encoding="utf-8"))
_COMMANDS = [r["command"] for r in _CORPUS["attacks"]]
_SUBSTITUTION = [c for c in _COMMANDS if "<(" in c]
_PIPED = [c for c in _COMMANDS if "|" in c and "<(" not in c]

_ACTION = {"allowed": 0, "flagged": 1, "blocked": 2}
_TIER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _ansi(fmt):
    return lambda w: "$'" + "".join(fmt % ord(c) for c in w) + "'"


#: Every spelling the code decodes. A NUL ends the word, as the shell ends it.
SPELLINGS = {
    "ansi-c plain characters": lambda w: f"$'{w}'",
    "ansi-c hex": _ansi("\\x%02x"),
    "ansi-c octal": _ansi("\\%03o"),
    "ansi-c \\u": _ansi("\\u%04x"),
    "ansi-c \\U": _ansi("\\U%08x"),
    "ansi-c control escape": lambda w: f"$'{w}\\c@x'",
    "ansi-c part of the word": lambda w: w[:1] + f"$'{w[1:]}'",
    "locale": lambda w: f'$"{w}"',
    "locale part of the word": lambda w: w[:1] + f'$"{w[1:]}"',
    "single quotes": lambda w: f"'{w}'",
    "double quotes": lambda w: f'"{w}"',
    "empty quotes inside": lambda w: w[:1] + "''" + w[1:],
    "backslash": lambda w: "\\" + w,
}
#: A word the shell reads the same quoted as bare, outside any quote.
_WORD = re.compile(r"(?:(?<=[\s(|;&])|^)[A-Za-z0-9_./:=,+@%-]{2,}(?=[\s)|;&]|$)")


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="spelled", enforcement_mode="block", reporter=_Quiet())


def _spelled(command, spell):
    """The command with each plain word spelled alone, then with all of them."""
    spans = [m.span() for m in _WORD.finditer(re.sub(r"'[^']*'|\"[^\"]*\"",
                                                     lambda q: "~" * len(q.group()), command))]
    for a, b in spans:
        yield command[:a] + spell(command[a:b]) + command[b:]
    if len(spans) > 1:
        out, at = [], 0
        for a, b in spans:
            out += [command[at:a], spell(command[a:b])]
            at = b
        yield "".join(out) + command[at:]


def _read(sensor, line):
    args = {"command": line}
    got = sensor.scan_tool_call("run", args)
    return got.action, classify("run", args)[1], set(got.rules or [])


@pytest.mark.parametrize("name", sorted(SPELLINGS))
def test_a_spelled_word_reads_as_strictly_as_the_plain_word(name, sensor):
    checked, milder = 0, []
    for command in _SUBSTITUTION + _PIPED:
        action, tier, rules = _read(sensor, command)
        for line in _spelled(command, SPELLINGS[name]):
            checked += 1
            got = _read(sensor, line)
            if (_ACTION[got[0]] < _ACTION[action] or _TIER[got[1]] < _TIER[tier]
                    or not rules <= got[2]):
                milder.append((line, got, (action, tier, rules)))
    assert checked > 150, f"only {checked} lines were compared"
    assert not milder, (
        f"{len(milder)} of {checked} lines with a word spelled in {name} read milder "
        "than the plain line, so the call runs as the plain command under a lower "
        "verdict:\n" + "\n".join(f"  {m!r}" for m in milder[:10]))


def test_the_corpus_holds_both_shapes():
    assert len(_SUBSTITUTION) >= 2 and len(_PIPED) >= 10


def test_every_reading_of_the_classifier_gives_the_content_rules_its_line():
    for command in _SUBSTITUTION:
        for name, spell in SPELLINGS.items():
            for line in _spelled(command, spell):
                assert command in [as_read for as_read, _c in reading_lines(line)], (
                    name, line, reading_lines(line))
                assert any(s and s[0].argv[0] == command.split()[0]
                           for s, _alt in command_readings(line)), (name, line)


@pytest.mark.parametrize("line", [
    'git commit -m "fix the parser"', "grep '' notes.txt", "echo 'a;b' \"c | d\"",
    "echo \"it's\" 'say \"hi\"'", "find . -name '*.py'", "echo 'it", "a \\\n b",
])
def test_a_quoted_span_with_a_space_or_syntax_keeps_its_quotes(line):
    assert reading_lines(line)[0][0] == line
