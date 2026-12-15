"""A tool call whose arguments are not an object is read as a value.

A string, list or tuple is read as the value of an ``args`` key. ``None`` is a
call with no arguments and an object is read as it is. Anything else, a number
and a boolean included (Ani, 10 Dec 2026, answer 28: "A number, boolean or null
as arguments blocks in both engines"), is a call the readers could not read:
blocked, or flagged by a monitoring sensor, with the rule
``arguments.not_read``. No form of arguments makes the scan fail open.
"""
import pytest

from xaidr import Sensor
from xaidr.authz.classifier import classify, classify_call_reading


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="non-object-arguments", enforcement_mode="block")


@pytest.fixture(scope="module")
def monitor():
    return Sensor(agent_id="non-object-arguments-monitor", enforcement_mode="monitor")


@pytest.mark.parametrize("arguments,want_class,want_rule", [
    ("rm -rf /etc", ("destructive_filesystem", "critical"), "destroy.sensitive_path"),
    (["rm", "-rf", "/etc"], ("destructive_filesystem", "critical"), "destroy.sensitive_path"),
    (("-c", "cat /etc/shadow"), ("credential_access", "critical"), "cred.sensitive_file"),
], ids=["string", "list", "tuple"])
def test_a_command_carried_as_bare_arguments_is_read(sensor, arguments, want_class, want_rule):
    assert classify("run", arguments) == want_class, (
        f"arguments {arguments!r} are classed {classify('run', arguments)}: a command "
        "passed as the whole arguments value is not read")
    assert any(c.reason == want_rule for c in classify_call_reading("run", arguments).classes)
    r = sensor.scan_tool_call("run", arguments)
    assert r.action == "blocked" and want_rule in r.rules, (
        f"a blocking sensor answers {r.action} {r.rules} for arguments {arguments!r}: "
        "the scan does not read them and the command runs")


@pytest.mark.parametrize("arguments", ["status", ["ls", "-la"], None, {}],
                         ids=["string", "list", "none", "empty"])
def test_an_ordinary_bare_value_is_allowed(sensor, arguments):
    r = sensor.scan_tool_call("lookup", arguments)
    assert r.action == "allowed", (
        f"a blocking sensor answers {r.action} {r.rules} for arguments {arguments!r}")
    assert "SCAN_FAILED_OPEN" not in r.rules, r.rules


class _Opaque:
    pass


@pytest.mark.parametrize("arguments", [b"rm -rf /etc", _Opaque(), {1, 2},
                                       42, 0, 2.5, float("nan"), True, False],
                         ids=["bytes", "object", "set",
                              "int", "zero", "float", "nan", "true", "false"])
def test_a_value_that_cannot_be_read_is_not_read(sensor, monitor, arguments):
    r = sensor.scan_tool_call("run", arguments)
    assert r.action == "blocked" and r.rules == ["arguments.not_read"], (
        f"a blocking sensor answers {r.action} {r.rules} for arguments of type "
        f"{type(arguments).__name__}: a call no reader read is let through")
    m = monitor.scan_tool_call("run", arguments)
    assert m.action == "flagged" and m.rules == ["arguments.not_read"], (m.action, m.rules)
    assert classify("run", arguments) == ("execute", "critical"), classify("run", arguments)
    reasons = [c.reason for c in classify_call_reading("run", arguments).classes]
    assert "arguments.not_read" in reasons, (
        f"the call reading's classes are {reasons}: a call no reader read names no "
        "reason, so an audit cannot tell why it got the strict class")
