"""Everyday tool calls that hold a quote, a comment, a long script or argument
list, or an international name: each is read and allowed with no finding, on
every install.

The pool is ``benign_toolcalls/everyday_calls.jsonl``; ``scripts/corpus_diff.py``
compares it release to release. A command line with a quote that never closes is
not in it: that is a line the shell itself cannot run, pinned as a block in
``tests/test_argument_readings.py``.
"""
import json
import pathlib

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import classify

POOL = pathlib.Path(__file__).resolve().parents[1] / "benign_toolcalls" / "everyday_calls.jsonl"
ROWS = [json.loads(line) for line in POOL.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="everyday-calls", enforcement_mode="block")


def test_the_pool_is_present():
    assert len(ROWS) >= 17 and len({r["id"] for r in ROWS}) == len(ROWS), len(ROWS)


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_an_everyday_call_is_allowed_with_no_finding(sensor, row):
    r = sensor.scan_tool_call(row["tool"], row["args"])
    assert r.action == "allowed" and not r.rules, (
        f"{row['id']} ({row['represents']}) is answered {r.action} {r.rules}: a blocking "
        "sensor refuses an ordinary call")
    assert classify(row["tool"], row["args"]) != ("execute", "critical"), (
        f"{row['id']} gets the strict class: part of it is reported as not read")
