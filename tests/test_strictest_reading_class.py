"""The class and tier of a call follow its strictest reading, as the action does.

A command line after a comment lead (`ls # ` and a carriage return) is read as
the shell reads it and with the comment text read as a command line of its own.
Under every command-like key, the call's class and tier are those of the
strictest reading, and the class rules that reading gives are among the
call's findings. The commands are rows of tests/fixtures/shell_corpus.json.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from xaidr import Sensor
from xaidr.scanner.command_parse import parse_command
from xaidr.authz.classifier import SHELL_ARG_KEYS, classify

_CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "shell_corpus.json").read_text(encoding="utf-8"))
_COMMANDS = [r["command"] if isinstance(r, dict) else r for r in _CORPUS["attacks"]]

_ACTION = {"allowed": 0, "flagged": 1, "blocked": 2}
_TIER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_LEADS = ("ls # \r", "ls #x \r", "ls # \\\r")


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="strictest", enforcement_mode="block", reporter=_Quiet())


def _payload_is_cut(line):
    """A separator in comment text cuts a payload's quote, and a backslash joins
    the command to the comment in the whole text: the payload is read word by
    word, and a class from words alone is capped at the high tier."""
    return "\\\r" in line and any(
        seg.depth and "quote" in seg.degraded_reasons for seg in parse_command(line))


def test_a_comment_lead_keeps_the_class_and_tier_of_the_command_after_it(sensor):
    checked, lower = 0, []
    for command in _COMMANDS:
        for key in SHELL_ARG_KEYS:
            alone = sensor.scan_tool_call("run", {key: command})
            if alone.action != "blocked":
                continue
            alone_class = classify("run", {key: command})
            for lead in _LEADS:
                args = {key: lead + command}
                got = sensor.scan_tool_call("run", args)
                if got.action != "blocked":
                    continue
                checked += 1
                got_class = classify("run", args)
                if got_class[1] == "high" and _payload_is_cut(lead + command):
                    continue
                if _TIER[got_class[1]] < _TIER[alone_class[1]]:
                    lower.append((key, lead + command, got_class, alone_class,
                                  sorted(got.rules), sorted(alone.rules)))
    assert checked > 500, checked
    shown = "\n".join(
        f"  under {key}: {line!r} is blocked as {got} {rules}; the command alone is "
        f"{alone} {alone_rules}"
        for key, line, got, alone, rules, alone_rules in lower[:6])
    assert not lower, (
        f"{len(lower)} of {checked} blocked calls with a comment lead are classed below "
        f"the command after the lead: the class and tier come from a milder reading "
        f"than the one that blocks the call.\n{shown}")


#: The corpus rows whose own class is a named one at the default tier.
_AT_DEFAULT_TIER = [c for c in _COMMANDS if classify("run", {"command": c})[1] == "medium"
                    and classify("run", {"command": c})[0] != "unknown"]


@pytest.mark.parametrize("sibling_first", [False, True], ids=["after", "before"])
@pytest.mark.parametrize("wrap", [
    lambda key, value: {key: value},
    lambda key, value: {key: [value]},
    lambda key, value: {"job": {key: value}},
    lambda key, value: {"steps": [{"job": {key: value}}]},
], ids=["top", "deeper-list", "nested", "in-list"])
def test_a_named_class_at_the_default_tier_keeps_its_name(wrap, sibling_first):
    """The default class of one line of a value never takes the name of a class
    at the same tier from another line, at any depth."""
    checked = 0
    for command in _AT_DEFAULT_TIER:
        for item in ([command, "'"], [command]):
            for key in SHELL_ARG_KEYS:
                alone = classify("run", {key: item})
                if alone[1] != "medium" or alone[0] == "unknown":
                    continue
                checked += 1
                value = [["cat README.md"], item]
                got = classify("run", wrap(key, value[::-1] if sibling_first else value))
                assert got == alone, (
                    f"{key}: {value!r} reads {got} and {item!r} alone {alone}: a policy "
                    f"written for `{alone[0]}` does not see the call")
    assert checked > 50, checked


def test_a_class_raised_to_the_default_tier_keeps_its_name():
    """An address among the words, or an argument that raises the tier, gives a
    named class at the default tier: it wins over the default class."""
    words = ["cat", "README.md", "||", "\"ls'", "10.0.0.1"]
    for args in ({"cmd": words}, {"cmd": words[:-1], "path": "README.md"}):
        assert classify("run", args) == ("read", "medium"), args
    assert classify("run", {"cmd": words[:-1]}) == ("unknown", "medium")
