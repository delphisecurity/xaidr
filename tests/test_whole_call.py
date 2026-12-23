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


def test_a_list_value_is_read_as_its_words_as_one_line_and_each_spaced_item_as_a_line():
    assert extract_shell_commands({"args": ["-c", "echo hi"]}) == [
        "-c 'echo hi'", "-c echo hi", "echo hi"], (
        "a list is not read both as separate words and as one command line, so a "
        "separator inside an item is not read as a separator")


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


# ── every class a call carries ───────────────────────────────────────────────
# classify() answers with the call's class and tier. classify_call_reading()
# answers with the same class and tier, and beside it every class the call
# carries: the tool name's and each argument reading's, each with the argument
# path it came from and the rule that gave it, in the order the call lists
# them, with no duplicates.

def _reading(tool, args):
    return _classifier.classify_call_reading(tool, args)


MIXED_ARGS = {
    "command": "rm -rf /srv/releases/old",
    "query": "DELETE FROM releases",
    "callback": "http://169.254.169.254/latest/meta-data/",
}


def test_a_call_reports_every_class_from_its_name_and_its_arguments():
    r = _reading("deploy_service", MIXED_ARGS)
    got = [(c.impact_class, c.impact_tier, c.source, c.reason) for c in r.classes]
    assert got == [
        ("deploy", "high", "tool_name", "deploy.release"),
        ("destructive_filesystem", "critical", "command", "destroy.sensitive_path"),
        ("delete", "critical", "query", "sql.unbounded_mutation"),
        ("credential_access", "critical", "callback", "net.metadata_link_local"),
    ], (
        f"the call reports {got}: a class its name or an argument gives is not reported, "
        "so a check on that class does not see it")


def test_the_call_reading_keeps_the_class_and_tier_classify_returns():
    for tool, args in [("deploy_service", MIXED_ARGS), ("run_task", {"command": "ls"}),
                       ("get_status", {}), ("pay_invoice", {"note": "march"})]:
        r = _reading(tool, args)
        assert (r.impact_class, r.impact_tier) == classify(tool, args), (tool, args, r)


def test_classes_carry_the_argument_path_they_came_from():
    args = {"job": {"steps": [{"command": "echo ready"},
                              {"script": "rm -rf /srv/releases/old"}]},
            "target": {"url": "http://169.254.169.254/latest/"}}
    sources = [c.source for c in _reading("run_task", args).classes]
    assert sources == ["job.steps[1].script", "target.url"], (
        f"the classes name the sources {sources}: an operator cannot tell which "
        "argument gave each class")


def test_the_order_is_stable_and_there_are_no_duplicates():
    args = {"a": {"command": "rm -rf /srv/releases/old"},
            "b": {"command": "rm -rf /srv/releases/old"},
            "c": "DELETE FROM releases", "d": "DELETE FROM releases"}
    first = _reading("deploy_service", args).classes
    assert first == _reading("deploy_service", dict(args)).classes
    keys = [(c.impact_class, c.impact_tier, c.source, c.reason) for c in first]
    assert len(keys) == len(set(keys)), f"the call reports a class twice: {keys}"
    sources = [c.source for c in first]
    assert sources == ["tool_name", "a.command", "b.command", "c", "d"], (
        f"the call reports its classes from {sources}: the same command or statement "
        "under another argument is not reported, or the order is not the call's")


def test_a_name_only_call_reports_the_name_and_an_unmatched_call_reports_nothing():
    got = [(c.source, c.reason) for c in _reading("deploy_service", {}).classes]
    assert got == [("tool_name", "deploy.release")], (
        f"a call with no arguments reports {got}, not its tool name's class")
    r = _reading("get_status", {"id": "42"})
    assert [(c.source, c.reason) for c in r.classes] == [("tool_name", "read.lookup")]
    assert _reading("frobnicate", {"id": "42"}).classes == ()


@pytest.mark.parametrize("key,depth,order,args", list(_generated_calls()),
                         ids=[f"{k}-d{d}-{o}" for k, d, o, _ in _generated_calls()])
def test_the_generated_calls_report_the_command_they_carry(key, depth, order, args):
    r = _reading("deploy_service", args)
    got = [(c.impact_class, c.impact_tier, c.source) for c in r.classes]
    assert ("destructive_filesystem", "critical") in [g[:2] for g in got], (
        f"a destructive command under {key!r} at depth {depth} is not among the classes "
        f"the call reports ({got}): a check on that class does not see it")
    assert ("deploy", "high", "tool_name") in got, (
        f"the tool name's class is not reported ({got})")


def test_a_reader_that_raises_is_reported_as_not_read(monkeypatch):
    def boom(_text):
        raise RuntimeError("reader fault")

    monkeypatch.setattr(_classifier, "_classify_sql_detail", boom)
    r = _reading("run_query", {"query": "SELECT id FROM orders"})
    assert ("execute", "critical", "arguments", "arguments.reader_raised") in [
        (c.impact_class, c.impact_tier, c.source, c.reason) for c in r.classes], (
        f"a reader raised and the call reports {r.classes}: the classes read before the "
        "fault are reported as the whole call")


def test_the_call_reading_is_exported():
    import xaidr.authz as authz
    assert authz.classify_call_reading is _classifier.classify_call_reading
    assert {"classify_call_reading", "CallReading", "ClassReading"} <= set(authz.__all__)
