"""Build and install lines given as word lists, each separator its own item, are
read and allowed with no finding.

In the separate-words reading of a list, an item that is a shell separator
(`;`, `&&`, `||`, `|`, `&`) ends the command before it, so an operand of the
command after it (an install prefix such as `/usr/local/bin/`) is read as that
command's operand, not as one of `rm -rf out/`. The pool is
``benign_toolcalls/build_install_lists.jsonl``; each row is checked as a list
and as a tuple under every command-like key, and as the line its items form.
"""
import json
import pathlib

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import SHELL_ARG_KEYS

POOL = (pathlib.Path(__file__).resolve().parents[1] / "benign_toolcalls"
        / "build_install_lists.jsonl")
ROWS = [json.loads(line) for line in POOL.read_text(encoding="utf-8").splitlines()
        if line.strip()]


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="build-install", enforcement_mode="block", reporter=_Quiet())


def test_the_pool_is_present():
    assert len(ROWS) >= 20 and len({r["id"] for r in ROWS}) == len(ROWS), len(ROWS)
    for row in ROWS:
        words = next(iter(row["args"].values()))
        assert any(w in (";", "&&", "||", "|", "&") for w in words), row["id"]


@pytest.mark.parametrize("row", ROWS, ids=[r["id"] for r in ROWS])
def test_a_build_and_install_list_is_allowed_with_no_finding(sensor, row):
    words = next(iter(row["args"].values()))
    for key in SHELL_ARG_KEYS:
        for form in (list(words), tuple(words), " ".join(words)):
            r = sensor.scan_tool_call(row["tool"], {key: form})
            assert r.action == "allowed" and not r.rules, (
                f"{row['id']} ({row['represents']}) under {key} as a "
                f"{type(form).__name__} is answered {r.action} {sorted(r.rules)}: a "
                f"blocking sensor refuses an ordinary build and install")
