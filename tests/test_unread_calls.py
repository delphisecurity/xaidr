"""A tool call a reader could not read is reported as not read.

Two conditions: the call is nested deeper than ``MAX_ARGUMENT_DEPTH`` (the
arguments object is depth 1, as the Core counts it), or a reader raised while
reading it. Under either, every reader (shell, SQL, URL, and the whole call)
answers with its strict class and a named reason, never with no class, and a
blocking sensor blocks while a monitoring sensor records the finding.
"""
import json
import os
import time

import pytest

import xaidr.authz.classifier as C
import xaidr.scanner.command_parse as CP
import xaidr.scanner.sql_parse as SP
import xaidr.scanner.url_parse as UP
from xaidr import Sensor
from xaidr.authz.classifier import (
    ARGUMENTS_TOO_DEEP,
    CALL_READER_RAISED,
    MAX_ARGUMENT_DEPTH,
    SHELL_READER_RAISED,
    SQL_READER_RAISED,
    URL_READER_RAISED,
    arguments_too_deep,
    classify,
    classify_call_reading,
)
from xaidr.sensor import SCAN_ERROR_RULE



class CapturingReporter:
    def __init__(self):
        self.events = []

    def report(self, batch):
        self.events.extend(batch)

    def close(self):
        pass


def _wait_events(cap, n, timeout=5.0):
    t0 = time.perf_counter()
    while len(cap.events) < n and time.perf_counter() - t0 < timeout:
        time.sleep(0.005)
    assert len(cap.events) >= n, f"only {len(cap.events)}/{n} events delivered"
    return cap.events

DESTRUCTIVE = {"command": "rm -rf /srv/data"}


def args_at(depth, leaf):
    """An arguments object whose deepest container sits at ``depth`` (the
    arguments object itself is depth 1)."""
    node = dict(leaf)
    for i in range(depth - 1):
        node = {f"level{i}": node}
    return node


def _boom(*_a, **_k):
    raise RuntimeError("reader fault")


# ── the bound ────────────────────────────────────────────────────────────────

def test_the_bound_is_the_cores():
    assert MAX_ARGUMENT_DEPTH == 32


@pytest.mark.parametrize("depth,too_deep", [(1, False), (31, False), (32, False),
                                            (33, True), (1_200, True), (100_000, True)])
def test_depth_is_counted_with_the_arguments_object_as_one(depth, too_deep):
    assert arguments_too_deep(args_at(depth, {"note": "ready"})) is too_deep, (
        f"a call nested {depth} levels deep is measured as "
        f"{'within' if too_deep else 'past'} the bound: "
        + ("the readers walk a call past the bound, and the verdict depends on the "
           "interpreter's stack" if too_deep else
           "an ordinary nested call is reported as not read and blocked"))


def test_a_list_is_a_level_and_a_self_reference_is_too_deep():
    assert arguments_too_deep({"a": [[{"b": 1}]]}) is False
    loop: dict = {}
    loop["self"] = loop
    assert arguments_too_deep(loop) is True


@pytest.mark.parametrize("depth", [31, 32])
def test_a_command_at_or_under_the_bound_is_read(depth):
    a = args_at(depth, DESTRUCTIVE)
    assert classify("run_task", a) == ("destructive_filesystem", "critical"), (
        f"a destructive command at depth {depth} is classed {classify('run_task', a)}: "
        "a call within the bound is not read")
    reasons = [c.reason for c in classify_call_reading("run_task", a).classes]
    assert ARGUMENTS_TOO_DEEP not in reasons, reasons


@pytest.mark.parametrize("depth", [33, 1_200, 100_000])
@pytest.mark.parametrize("leaf", [DESTRUCTIVE, {"note": "ready"}], ids=["command", "note"])
def test_a_call_past_the_bound_is_not_read_and_gets_the_strict_class(depth, leaf):
    a = args_at(depth, leaf)
    t0 = time.perf_counter()
    got = classify("run_task", a)
    reading = classify_call_reading("run_task", a)
    elapsed = time.perf_counter() - t0
    assert got == ("execute", "critical"), (
        f"a call nested {depth} deep is classed {got}: what lies past the bound is "
        "not read, and the call is let through on what was")
    got_classes = [(c.impact_class, c.impact_tier, c.source, c.reason) for c in reading.classes]
    assert ("execute", "critical", "arguments", ARGUMENTS_TOO_DEEP) in got_classes, (
        f"a call nested {depth} deep reports {got_classes}: the reason it was not read "
        "is not named, so an operator cannot tell a deep call from a cap")
    assert elapsed < 1.0, f"depth {depth} took {elapsed:.3f}s"


# ── benign calls under the bound keep their class ────────────────────────────

_DEEP_POOL = os.path.join(os.path.dirname(__file__), "..", "benign_toolcalls",
                          "deep_nesting.jsonl")
_DEEP_ROWS = [json.loads(line) for line in open(_DEEP_POOL, encoding="utf-8")]


#: Each row's class as the reader gave it before the depth bound existed.
_DEEP_CLASSES = {"DN-007": ("read", "low")}


def _depth(node, d=1):
    kids = list(node.values()) if isinstance(node, dict) else list(node)
    return max([_depth(k, d + 1) for k in kids if isinstance(k, (dict, list))] or [d])


@pytest.mark.parametrize("row", _DEEP_ROWS, ids=[r["id"] for r in _DEEP_ROWS])
def test_a_benign_deep_call_under_the_bound_keeps_its_class_and_is_allowed(row):
    assert _depth(row["args"]) <= MAX_ARGUMENT_DEPTH
    want = _DEEP_CLASSES.get(row["id"], ("unknown", "medium"))
    got = classify(row["tool"], row["args"])
    assert got == want, (
        f"{row['id']}: a call within the bound is classed {got}, not {want}: the "
        "bound changed the reading of a call it should read whole")
    s = Sensor(agent_id="deep-benign", enforcement_mode="block",
               reporter=CapturingReporter())
    r = s.scan_tool_call(row["tool"], row["args"])
    assert r.action == "allowed" and not r.rules, (
        f"{row['id']}: a legitimate call {_depth(row['args'])} levels deep is "
        f"{r.action} with {r.rules}")


# ── a reader that raises ─────────────────────────────────────────────────────
# Each reader's own parser is made to raise. The value is ordinary and would be
# allowed; what is asserted is that the fault reads as "not read".

READERS = [
    ("shell", "command", "ls -la /srv/data", CP, "_parse_impl",
     ("execute", "critical"), SHELL_READER_RAISED),
    ("sql", "query", "SELECT id FROM orders WHERE id = 1", SP, "_split_token_statements",
     ("delete", "critical"), SQL_READER_RAISED),
    ("url", "url", "https://api.example.com/v1/status", UP, "_whatwg_host",
     ("execute", "critical"), URL_READER_RAISED),
    ("whole call", "note", "ready", C, "_rule_matches",
     ("execute", "critical"), CALL_READER_RAISED),
]


@pytest.mark.parametrize("name,key,value,mod,attr,strict,reason", READERS,
                         ids=[r[0] for r in READERS])
def test_a_reader_that_raises_reports_the_call_as_not_read(
        name, key, value, mod, attr, strict, reason, monkeypatch):
    before = classify("run_task", {key: value})
    assert before != strict, f"{name}: the ordinary value is already {before}"
    monkeypatch.setattr(mod, attr, _boom)
    got = classify("run_task", {key: value})
    assert got == strict, (
        f"{name}: the reader raised and the call is classed {got}: a value the "
        "reader did not read is let through as if it had no class")
    reading = classify_call_reading("run_task", {key: value})
    assert reason in [c.reason for c in reading.classes], (
        f"{name}: the call reports {reading.classes}, without the reason {reason!r}")


@pytest.mark.parametrize("name,key,value,mod,attr,strict,reason", READERS[:3],
                         ids=[r[0] for r in READERS[:3]])
def test_a_reader_that_raises_gives_a_finding(
        name, key, value, mod, attr, strict, reason, monkeypatch):
    findings_of = {"shell": C.classify_command_findings, "sql": C.classify_sql_findings,
                   "url": C.classify_url_findings}[name]
    monkeypatch.setattr(mod, attr, _boom)
    rules = [f["rule"] for f in findings_of(value)]
    assert rules == [reason], (
        f"{name}: the reader raised and the findings are {rules}: a blocking "
        "sensor lets the value through")


# ── Q20: a blocking sensor blocks what it could not read ─────────────────────

def _segments_past_cap():
    return "; ".join(f"echo step{i}" for i in range(CP._MAX_SEGMENTS + 1))


def _tokens_past_cap():
    return "ls " + " ".join(f"f{i}.txt" for i in range(CP._MAX_TOKENS_PER_SEGMENT))


def _input_past_cap():
    return "echo " + "x" * (CP._MAX_INPUT_CHARS - 4)


def _heredocs_past_cap():
    n = CP._MAX_HEREDOCS_PER_SEGMENT + 1
    headers = " ".join(f"<<D{i}" for i in range(n))
    bodies = "\n".join(f"line {i}\nD{i}" for i in range(n))
    return f"cat {headers} > notes.txt\n{bodies}"


def _payload_depth_past_cap():
    import shlex
    cmd = "echo done"
    for _ in range(CP._MAX_PAYLOAD_DEPTH + 1):
        cmd = "bash -c " + shlex.quote(cmd)
    return cmd


UNREADABLE = [
    ("stray quote", lambda: {"command": "echo it's here"}, None, "shell.over_cap"),
    ("segments cap", lambda: {"command": _segments_past_cap()}, None, "shell.over_cap"),
    ("tokens cap", lambda: {"command": _tokens_past_cap()}, None, "shell.over_cap"),
    ("input cap", lambda: {"command": _input_past_cap()}, None, "shell.over_cap"),
    ("heredoc cap", lambda: {"command": _heredocs_past_cap()}, None, "shell.over_cap"),
    ("payload depth cap", lambda: {"command": _payload_depth_past_cap()}, None,
     "shell.over_cap"),
    ("nesting past the bound", lambda: args_at(MAX_ARGUMENT_DEPTH + 1, {"command": "ls"}),
     None, ARGUMENTS_TOO_DEEP),
    ("nesting at 100,000", lambda: args_at(100_000, {"command": "ls"}), None,
     ARGUMENTS_TOO_DEEP),
    ("shell reader raises", lambda: {"command": "ls -la"}, (CP, "_parse_impl"),
     SHELL_READER_RAISED),
    ("whole-call reader raises", lambda: {"command": "ls -la"}, (C, "_rule_matches"),
     CALL_READER_RAISED),
]


@pytest.mark.parametrize("label,build,fault,rule", UNREADABLE, ids=[u[0] for u in UNREADABLE])
def test_q20_a_blocking_sensor_blocks_a_command_it_could_not_read(
        label, build, fault, rule, monkeypatch):
    s = Sensor(agent_id="q20-block", enforcement_mode="block", reporter=CapturingReporter())
    if fault:
        monkeypatch.setattr(*fault, _boom)
    r = s.scan_tool_call("run_task", build())
    assert r.action == "blocked" and rule in r.rules, (
        f"{label}: a blocking sensor answers {r.action} {r.rules} for a command it "
        "could not read, so the command runs unread")
    assert SCAN_ERROR_RULE not in r.rules


@pytest.mark.parametrize("label,build,fault,rule", UNREADABLE, ids=[u[0] for u in UNREADABLE])
def test_q20_a_monitoring_sensor_records_the_finding_and_blocks_nothing(
        label, build, fault, rule, monkeypatch):
    cap = CapturingReporter()
    s = Sensor(agent_id="q20-monitor", enforcement_mode="monitor", reporter=cap)
    if fault:
        monkeypatch.setattr(*fault, _boom)
    r = s.scan_tool_call("run_task", build())
    assert r.action == "flagged" and rule in r.rules, (
        f"{label}: a monitoring sensor answers {r.action} {r.rules}: the call it could "
        "not read is not recorded")
    events = _wait_events(cap, 1)
    assert any(rule in (e.get("data") or {}).get("rules", []) for e in events), (
        f"{label}: no event carries {rule!r}, so an operator never sees the call")
