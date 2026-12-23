"""Everyday commands, wrapped the ways an agent wraps them, are allowed with no finding.

``benign_toolcalls/everyday_wrapped_commands.jsonl`` is a seeded sample of
generated calls: find with ``-exec``, grep, sed, awk, xargs, tar, git, docker,
kubectl, npm, make, python, jq, curl to a file, heredocs, printf and echo, each
bare or inside ``sh -c``, ``bash -c``, ssh, ``docker exec``, ``kubectl exec``,
sudo, env or xargs, one or two payloads deep, in single and double quotes, and
each as a string, a list item, a list of words, a nested list or a value under
a nested key.
"""
import json
import pathlib

import pytest

from xaidr import Sensor

POOL = (pathlib.Path(__file__).resolve().parents[1] / "benign_toolcalls"
        / "everyday_wrapped_commands.jsonl")
ROWS = [json.loads(line) for line in POOL.read_text(encoding="utf-8").splitlines()
        if line.strip()]


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="everyday-wrapped-commands", enforcement_mode="block",
                  reporter=_Quiet())


def test_the_sample_holds_every_shape():
    text = [json.dumps(r["args"]) for r in ROWS]
    assert len(ROWS) >= 500 and len({r["id"] for r in ROWS}) == len(ROWS)
    for part in ("-exec", "grep", "sed", "awk", "xargs", "tar ", "git ", "docker", "kubectl",
                 "npm", "make", "python", "jq", "curl", "<<EOF", "<<<", "<(", "printf",
                 "sh -c", "bash -c", "ssh web", "sudo", "env CI=1"):
        assert sum(part in t for t in text) >= 5, f"fewer than five calls hold {part!r}"
    assert len({r["represents"] for r in ROWS}) >= 13


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_an_everyday_wrapped_command_is_allowed_with_no_finding(sensor, row):
    r = sensor.scan_tool_call(row["tool"], row["args"])
    assert r.action == "allowed" and not r.rules, (
        f"{row['id']} ({row['represents']}) {row['args']!r} is answered {r.action} "
        f"{sorted(r.rules)}: a blocking sensor refuses ordinary work")
