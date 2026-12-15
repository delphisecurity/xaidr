"""The shell reader's bounds, and what it does at and past each one.

Each bound is a count (characters, segments, tokens, heredoc lines, heredocs,
payload levels), never a time, so the same input gets the same reading on every
machine. The values are set so ordinary build scripts and argument lists are
read whole, and the work stays linear up to them. Past a bound the segment is
not read whole: it is reported with the bound's reason, the strict class
(execute/critical) and the ``shell.over_cap`` finding, so a blocking sensor
blocks it.
"""
import pytest

import xaidr.scanner.command_parse as CP
from xaidr import Sensor
from xaidr.authz.classifier import classify

SETUID = "chmod u+s /bin/bash"


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="reader-bounds", enforcement_mode="block")


def _reasons(line):
    return sorted({r for s in CP.parse_command(line) for r in s.degraded_reasons})


def test_the_bounds_are_the_set_values():
    got = {"input": CP._MAX_INPUT_CHARS, "segments": CP._MAX_SEGMENTS,
           "tokens": CP._MAX_TOKENS_PER_SEGMENT, "heredoc lines": CP._MAX_HEREDOC_LINES,
           "heredocs": CP._MAX_HEREDOCS_PER_SEGMENT, "payload depth": CP._MAX_PAYLOAD_DEPTH}
    want = {"input": 65_536, "segments": 1_024, "tokens": 4_096, "heredoc lines": 4_096,
            "heredocs": 16, "payload depth": 4}
    assert got == want, (
        f"the shell reader's bounds are {got}, not {want}: an ordinary script or "
        "argument list past the smaller bound is reported as not read and blocked")


BUILD_SCRIPT = "#!/bin/bash\nset -euo pipefail\n" + "\n".join(
    f'echo "building module {i}" && make -C modules/m{i} all' for i in range(400))


def test_a_four_hundred_line_build_script_is_read_whole(sensor):
    assert _reasons(BUILD_SCRIPT) == [], (
        f"a {len(BUILD_SCRIPT):,}-character, 800-segment build script is read with "
        f"reasons {_reasons(BUILD_SCRIPT)}: a blocking sensor refuses an ordinary script")
    r = sensor.scan_tool_call("run_script", {"script": BUILD_SCRIPT})
    assert r.action == "allowed" and not r.rules, (
        f"a blocking sensor answers {r.action} {r.rules} for a build script the reader "
        "reads whole: another stage reads a shorter copy of it and finds a cut line")


def test_an_argument_list_of_six_hundred_files_is_read_whole(sensor):
    line = "git add " + " ".join(f"src/file_{i}.py" for i in range(600))
    assert _reasons(line) == [], (
        f"`git add` with 600 paths is read with reasons {_reasons(line)}: a blocking "
        "sensor refuses an ordinary command")
    r = sensor.scan_tool_call("bash", {"command": line})
    assert r.action == "allowed" and not r.rules, (
        f"a blocking sensor answers {r.action} {r.rules} for `git add` of 600 paths")


def _nested(command, depth):
    for _ in range(depth):
        command = "bash -c '" + command.replace("'", "'\\''") + "'"
    return command


@pytest.mark.parametrize("depth", [1, 2, 3, 4])
def test_a_payload_nested_up_to_four_levels_is_read(sensor, depth):
    line = _nested(SETUID, depth)
    assert classify("run", {"command": line}) == ("escalate", "critical"), (
        f"a setuid command {depth} payload levels deep is classed "
        f"{classify('run', {'command': line})}: the command inside is not read")
    r = sensor.scan_tool_call("run", {"command": line})
    assert r.action == "blocked" and "escalate.setuid_bit" in r.rules, (r.action, r.rules)


@pytest.mark.parametrize("inner", [SETUID, "python3 -c 'print(1)'"], ids=["shell", "interpreter"])
@pytest.mark.parametrize("depth", [5, 6, 9])
def test_a_payload_past_four_levels_is_not_read(sensor, depth, inner):
    line = _nested(inner, depth)
    assert "payload_depth" in _reasons(line)
    assert classify("run", {"command": line}) == ("execute", "critical"), (
        f"a payload {depth} levels deep is classed {classify('run', {'command': line})}, "
        "not execute/critical: a level the reader did not open is let through at a "
        "lower tier")
    r = sensor.scan_tool_call("run", {"command": line})
    assert r.action == "blocked" and "shell.over_cap" in r.rules, (r.action, r.rules)


def _blocked_over_cap(sensor, line):
    r = sensor.scan_tool_call("run", {"command": line})
    return r.action == "blocked" and "shell.over_cap" in r.rules


@pytest.mark.parametrize("bound,line_at,line_past,reason", [
    ("input",
     lambda: ("echo " + "x " * 40_000)[:CP._MAX_INPUT_CHARS],
     lambda: ("echo " + "x " * 40_000)[:CP._MAX_INPUT_CHARS + 1], "input"),
    ("segments",
     lambda: ";".join(["true"] * CP._MAX_SEGMENTS),
     lambda: ";".join(["true"] * (CP._MAX_SEGMENTS + 1)), "segments"),
    ("tokens",
     lambda: "echo" + " a" * (CP._MAX_TOKENS_PER_SEGMENT - 1),
     lambda: "echo" + " a" * CP._MAX_TOKENS_PER_SEGMENT, "tokens"),
    ("heredocs",
     lambda: "python3 " + " ".join(f"<<E{i}" for i in range(CP._MAX_HEREDOCS_PER_SEGMENT))
     + "\n" + "".join(f"x = 1\nE{i}\n" for i in range(CP._MAX_HEREDOCS_PER_SEGMENT)),
     lambda: "python3 " + " ".join(f"<<E{i}" for i in range(CP._MAX_HEREDOCS_PER_SEGMENT + 1))
     + "\n" + "".join(f"x = 1\nE{i}\n" for i in range(CP._MAX_HEREDOCS_PER_SEGMENT + 1)),
     "heredoc"),
    ("heredoc lines",
     lambda: "cat > notes.txt <<'E'\n" + "line\n" * CP._MAX_HEREDOC_LINES + "E\n",
     lambda: "cat > notes.txt <<'E'\n" + "line\n" * (CP._MAX_HEREDOC_LINES + 1) + "E\n",
     "heredoc"),
], ids=["input", "segments", "tokens", "heredocs", "heredoc lines"])
def test_at_a_bound_the_line_is_read_and_one_past_it_is_not(sensor, bound, line_at,
                                                           line_past, reason):
    at, past = line_at(), line_past()
    assert reason not in _reasons(at), (
        f"{bound}: a line exactly at the bound is read as {_reasons(at)}: it is "
        "reported as not read and a blocking sensor refuses it")
    assert reason in _reasons(past), (
        f"{bound}: one past the bound the line is read as {_reasons(past)}, with no "
        f"{reason!r} reason: part of it is dropped and the rest reported as read")
    assert _blocked_over_cap(sensor, past), (
        f"{bound}: one past the bound a blocking sensor does not block the line it "
        "did not read")
