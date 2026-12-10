"""The sensor decides whether the command walk reads a call whole with a count
that parses nothing; the count must agree with the lines the walk reads."""
import pytest

import xaidr.authz.classifier as C
from xaidr import Sensor


@pytest.mark.parametrize("value", [
    "echo hi", "", "   ", ["git", "add", "a b", "c d e"], ["x"], [], ("-c", "cat /etc/shadow"),
    [1, 2.5, True, None, {"k": "v"}, "spaced item"], {"k": "v"}, 7,
])
@pytest.mark.parametrize("key", ["command", "code"])
def test_the_count_matches_the_lines(key, value):
    assert len(C._command_line_slots(key, value)) == len(C._command_lines(key, value)), (
        f"{key}={value!r}: the count says {len(C._command_line_slots(key, value))} lines "
        f"and the walk reads {len(C._command_lines(key, value))}, so the sensor and the "
        "classifier disagree on whether a call is read whole")


def test_a_call_whose_spaced_items_pass_the_bound_is_not_read():
    items = [f"step {i}" for i in range(C._MAX_COMMAND_VALUES)]
    r = Sensor(agent_id="walk-slots", enforcement_mode="block").scan_tool_call(
        "run", {"args": items})
    assert r.action == "blocked" and r.rules == ["arguments.commands_not_read_whole"], (
        f"a blocking sensor answers {r.action} {r.rules}: the lines past the bound are "
        "not read, and the call is let through as read")
