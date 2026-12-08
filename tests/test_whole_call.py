"""Whole-call reading: every command-like argument of a call is read.

A tool call can carry a shell command under any of the command-like keys
(``SHELL_ARG_KEYS``), at any depth, beside other keys and other commands. The
classifier reads every one, and the strongest result wins. The shell stage also
runs when the tool's NAME matched a rule, and then it can only raise the class.

The commands below are ordinary examples of what an agent's shell tool runs.
They are strings under inspection and are never executed.
"""
from __future__ import annotations

import contextlib
import io
import random

import pytest

from xaidr.authz import classifier as _classifier
from xaidr.authz.classifier import SHELL_ARG_KEYS, classify
from xaidr.sensor import DelphiSensor


def extract_shell_commands(arguments):
    return _classifier.extract_shell_commands(arguments)

CRITICAL = "rm -rf /var/lib/postgresql/data"
ORDINARY = ["ls -la", "git status", "echo ready", "pwd"]
DECOY_KEYS = ["path", "note", "timeout", "cwd"]


class _Null:
    def report(self, batch): pass
    def close(self): pass


@pytest.fixture(scope="module")
def sensor():
    return DelphiSensor(agent_id="whole-call", enforcement_mode="block", reporter=_Null())


def _scan(sensor, tool, args):
    with contextlib.redirect_stdout(io.StringIO()):
        return sensor.scan_tool_call(tool, args)


def _nest(value, key, depth, rng):
    """Put ``{key: value}`` ``depth`` levels down, with decoys on every level."""
    node = {key: value}
    for _ in range(depth - 1):
        wrapper = {rng.choice(DECOY_KEYS): "x"}
        wrapper[rng.choice(["options", "params", "input", "step"])] = (
            node if rng.random() < 0.7 else [node])
        node = wrapper
    return node


def _generated_calls(seed=20261208):
    """A critical command under each command-like key, at depths 1 to 5,
    before and after decoy keys and ordinary commands."""
    rng = random.Random(seed)
    for key in SHELL_ARG_KEYS:
        for depth in range(1, 6):
            for order in ("before", "after"):
                deep = _nest(CRITICAL, key, depth, rng)
                other = {rng.choice(SHELL_ARG_KEYS): rng.choice(ORDINARY),
                         rng.choice(DECOY_KEYS): "/tmp/work"}
                args = {**other, "job": deep} if order == "after" else {"job": deep, **other}
                yield key, depth, order, args


@pytest.mark.parametrize("key,depth,order,args",
                         list(_generated_calls()),
                         ids=[f"{k}-d{d}-{o}" for k, d, o, _ in _generated_calls()])
def test_a_command_under_any_command_key_at_any_depth_is_read(key, depth, order, args):
    found = classify("run_task", args)
    assert found == ("destructive_filesystem", "critical"), (
        f"a destructive command under {key!r} at depth {depth} ({order} other keys) is "
        f"classed {found}: no hold applies to it")


@pytest.mark.parametrize("tool", ["read_file", "get_status", "list_jobs", "search_docs"])
def test_a_tool_named_like_a_read_that_carries_a_destructive_command_is_critical(tool):
    found = classify(tool, {"command": CRITICAL})
    assert found == ("destructive_filesystem", "critical"), (
        f"a tool named like a read carries a destructive command and is classed {found}: "
        "no hold applies")


def test_the_strongest_command_of_a_call_wins():
    assert classify("run", {"command": "ls -la", "script": CRITICAL}) == (
        "destructive_filesystem", "critical")
    assert classify("run", {"script": CRITICAL, "command": "ls -la"}) == (
        "destructive_filesystem", "critical")


def test_a_named_tool_keeps_its_class_when_the_command_is_milder():
    assert classify("deploy_service", {"command": "ls -la"}) == ("deploy", "high")
    assert classify("read_file", {"path": "README.md", "command": "cat README.md"})[1] in (
        "low", "medium")


def test_a_list_value_is_one_command_line():
    assert extract_shell_commands({"args": ["-c", "echo hi"]}) == ["-c echo hi"]


def test_every_command_like_value_is_extracted_in_order():
    args = {"command": "ls", "opts": {"cmd": "pwd", "steps": [{"script": "echo a"}]},
            "note": "rm is mentioned here"}
    assert extract_shell_commands(args) == ["ls", "pwd", "echo a"]


def test_a_blocking_sensor_blocks_a_nested_destructive_command(sensor):
    r = _scan(sensor, "run_task", {"job": {"steps": [{"command": CRITICAL}]}})
    assert r.action == "blocked", f"{r.action}/{r.score} {r.rules}"


def test_a_blocking_sensor_reads_every_command_of_a_call(sensor):
    r = _scan(sensor, "run_task", {"command": "echo ready", "script": CRITICAL})
    assert r.action == "blocked", f"{r.action}/{r.score} {r.rules}"


@pytest.mark.parametrize("args", [
    {"command": "git status"},
    {"command": "ls -la", "cwd": "/srv/app"},
    {"steps": [{"command": "npm test"}, {"command": "npm run build"}]},
    {"cmd": "pytest -q", "env": {"CI": "1"}},
])
def test_ordinary_calls_are_allowed(sensor, args):
    r = _scan(sensor, "run_task", args)
    assert r.action == "allowed", f"{args} -> {r.action}/{r.score} {r.rules}"
