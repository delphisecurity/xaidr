"""The walk that finds every command line in a call has two bounds: 65,536
containers visited, and 1,024 command lines. A call within both is read whole.
A call past either is a call not read: blocked, or flagged by a monitoring
sensor, with the rule ``arguments.commands_not_read_whole``, never answered
from the part the walk reached.
"""
import pytest

import xaidr.authz.classifier as C
from xaidr import Sensor
from xaidr.authz.classifier import classify, classify_call_reading

NOT_WHOLE = "arguments.commands_not_read_whole"


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="command-walk-bounds", enforcement_mode="block")


@pytest.fixture(scope="module")
def monitor():
    return Sensor(agent_id="command-walk-bounds-monitor", enforcement_mode="monitor")


def test_the_bounds_are_the_set_values():
    got = {"containers": C._MAX_COMMAND_NODES, "command lines": C._MAX_COMMAND_VALUES}
    want = {"containers": 65_536, "command lines": 1_024}
    assert got == want, (
        f"the command walk's bounds are {got}, not {want}: a call past the smaller "
        "bound is reported as not read and a blocking sensor refuses it")


def test_a_command_after_four_thousand_containers_is_read(sensor):
    args = {"items": [{"v": i} for i in range(4_096)], "z": {"command": "chmod u+s /bin/bash"}}
    assert classify("run", args) == ("escalate", "critical"), (
        f"a setuid command after 4,096 containers is classed {classify('run', args)}: "
        "the walk stops before it and the command is not read")
    r = sensor.scan_tool_call("run", args)
    assert r.action == "blocked" and "escalate.setuid_bit" in r.rules, (
        f"a blocking sensor answers {r.action} {r.rules}: a setuid command after 4,096 "
        "containers is not read and runs")


@pytest.mark.parametrize("args", [
    {"table": "events", "rows": [{"id": i, "kind": "click"} for i in range(5_000)]},
    {"tasks": [{"command": "echo task"} for _ in range(70)]},
    {"tasks": [{"command": "echo task"} for _ in range(1_024)]},
], ids=["five-thousand-rows", "seventy-commands", "commands-at-the-bound"])
def test_a_wide_ordinary_call_is_allowed(sensor, args):
    r = sensor.scan_tool_call("batch", args)
    # Size and repetition rules may flag a call this wide; neither blocks.
    assert r.action != "blocked" and NOT_WHOLE not in r.rules, (
        f"a blocking sensor answers {r.action} {r.rules} for an ordinary wide call "
        "the walk can read whole")
    assert classify("batch", args) != ("execute", "critical"), classify("batch", args)


def _past_nodes():
    return {"items": [{"v": i} for i in range(C._MAX_COMMAND_NODES)],
            "z": {"command": "echo done"}}


def _past_values():
    return {"tasks": [{"command": "echo task"} for _ in range(C._MAX_COMMAND_VALUES + 1)]}


@pytest.mark.parametrize("build", [_past_nodes, _past_values], ids=["containers", "command-lines"])
def test_a_call_past_a_walk_bound_is_not_read(sensor, monitor, build):
    args = build()
    r = sensor.scan_tool_call("batch", args)
    assert r.action == "blocked" and r.rules == [NOT_WHOLE], (
        f"a blocking sensor answers {r.action} {r.rules} for a call the walk did not "
        "read whole: a command past the bound runs unread")
    m = monitor.scan_tool_call("batch", args)
    assert m.action == "flagged" and m.rules == [NOT_WHOLE], (m.action, m.rules)
    assert classify("batch", args) == ("execute", "critical"), classify("batch", args)
    reasons = [c.reason for c in classify_call_reading("batch", args).classes]
    assert NOT_WHOLE in reasons, reasons
