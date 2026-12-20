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
