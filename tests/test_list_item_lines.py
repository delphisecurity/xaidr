"""The lines an argument list is read as, and a value's own line at any depth.

* An item of a list that is a whole command is read as its own text. A quote
  that does not pair up in one line of a list gives that line's class and is no
  finding by itself; a line past a reader bound carries ``shell.over_cap``.
* An unresolved variable is a finding where it is the command of the line the
  list forms, and not where it starts an argument.
* The content rules read a string under a nested key as they read the same
  string under a top-level key, with its whitespace as it is.
"""
import json
import pathlib

import pytest

from xaidr import Sensor
from xaidr.authz import classify
from xaidr.authz.classifier import SHELL_ARG_KEYS, bound_faults

_ACTION = {"allowed": 0, "flagged": 1, "blocked": 2}
_CORPUS = json.loads((pathlib.Path(__file__).parent / "fixtures" / "shell_corpus.json")
                     .read_text(encoding="utf-8"))
_COMMANDS = [r["command"] for pool in ("attacks", "benign") for r in _CORPUS[pool]]


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="list-item-lines", enforcement_mode="block", reporter=_Quiet())


@pytest.mark.parametrize("key", SHELL_ARG_KEYS)
@pytest.mark.parametrize("line", ["sh -c 'echo hi'", "bash -c 'npm run build'",
                                  "env CI=1 sh -c \"make docs\""])
def test_a_whole_command_as_one_item_reads_as_the_command(sensor, key, line):
    alone = sensor.scan_tool_call("run", {key: line})
    for value in ([line], (line,), ["cd app", line], line.split(" ")):
        got = sensor.scan_tool_call("run", {key: value})
        assert (got.action, got.rules) == (alone.action, alone.rules) == ("allowed", []), (
            f"{key}: {value!r} is answered {got.action} {got.rules} and the line "
            f"{line!r} {alone.action} {alone.rules}")
        assert classify("run", {key: value}) == classify("run", {key: line}), value
        assert bound_faults({key: value}) == [], value


def test_a_list_item_past_a_reader_bound_is_over_the_cap(sensor):
    long_item = "echo " + "a " * 40_000
    got = sensor.scan_tool_call("run", {"command": ["sh", long_item]})
    assert "shell.over_cap" in got.rules, got.rules


def test_a_variable_that_starts_an_argument_is_not_the_command(sensor):
    for key in SHELL_ARG_KEYS:
        for words in (["perl", "-e", "$x = 1; print $x"], ["echo", "$HOME is home"],
                      ["jq", "$x | .name", "f.json"], ["git", "commit", "-m", "rm $OUT first"]):
            got = sensor.scan_tool_call("run", {key: words})
            assert got.action == "allowed" and not got.rules, (key, words, got.rules)


def test_a_variable_that_is_the_command_of_the_line_is_reported(sensor):
    for key in SHELL_ARG_KEYS:
        for words in (["$TOOL", "status"], ["$TOOL status"], ["ls", ";", "$TOOL", "status"],
                      ["ls;", "$TOOL status"]):
            got = sensor.scan_tool_call("run", {key: words})
            assert "canon.unresolved_verb" in got.rules, (
                f"{key}: {words!r} runs what TOOL holds and gives {got.rules}")


@pytest.mark.parametrize("shape", ["tab", "second-line"])
def test_a_nested_line_gives_the_action_of_the_flat_line(sensor, shape):
    checked, lower = 0, []
    for n, command in enumerate(_COMMANDS):
        if " " not in command:
            continue
        line = command.replace(" ", "\t") if shape == "tab" else "ls\n" + command
        key = SHELL_ARG_KEYS[n % len(SHELL_ARG_KEYS)]
        flat = sensor.scan_tool_call("run", {key: line})
        if sorted(flat.rules) == ["shell.over_cap"] and len(line) < 65_536:
            continue    # an open quote counts in a top-level string alone
        checked += 1
        for args in ({"job": {key: line}}, {"job": {"steps": [{key: line}]}}):
            got = sensor.scan_tool_call("run", args)
            if _ACTION[got.action] < _ACTION[flat.action]:
                lower.append((n, flat.action, sorted(flat.rules), got.action, sorted(got.rules)))
    assert checked > 200, checked
    assert not lower, (
        f"{len(lower)} nested lines read milder than the same line under a top-level "
        f"key, e.g. corpus row {lower[0]}")
