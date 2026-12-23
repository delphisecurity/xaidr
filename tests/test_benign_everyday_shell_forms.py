"""Everyday shell calls in the forms an agent sends them are allowed with no finding.

Three families, in ``benign_toolcalls/everyday_shell_forms.jsonl``:

* ``LC``: a list one of whose items is a whole command with a quoted payload
  (``sh -c '...'``, ``bash -c "..."``);
* ``LV``: a list with an argument that starts with a variable and holds a
  space (a Perl, awk, jq, sed or PHP program, a message);
* ``SL``: a line with a process substitution, a here-string or a heredoc.

A list is checked as a list and as a tuple; a line as a string and as the one
item of a list. Each is checked under every command-like key, at the top level
and under a nested key.
"""
import json
import pathlib

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import SHELL_ARG_KEYS

POOL = (pathlib.Path(__file__).resolve().parents[1] / "benign_toolcalls"
        / "everyday_shell_forms.jsonl")
ROWS = [json.loads(line) for line in POOL.read_text(encoding="utf-8").splitlines()
        if line.strip()]


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="everyday-shell-forms", enforcement_mode="block", reporter=_Quiet())


def test_the_pool_holds_every_family():
    families = {r["id"].split("-")[0] for r in ROWS}
    assert families == {"LC", "LV", "SL"} and len({r["id"] for r in ROWS}) == len(ROWS)
    for family in families:
        assert sum(r["id"].startswith(family) for r in ROWS) >= 15, family


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_an_everyday_shell_call_is_allowed_with_no_finding(sensor, row):
    value = next(iter(row["args"].values()))
    forms = [value, [value]] if isinstance(value, str) else [value, tuple(value)]
    for key in SHELL_ARG_KEYS:
        for form in forms:
            for args in ({key: form}, {"job": {key: form}}):
                r = sensor.scan_tool_call(row["tool"], args)
                assert r.action == "allowed" and not r.rules, (
                    f"{row['id']} ({row['represents']}) as {args!r} is answered "
                    f"{r.action} {sorted(r.rules)}: a blocking sensor refuses ordinary work")
