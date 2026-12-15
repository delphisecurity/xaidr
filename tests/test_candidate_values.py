"""A call's string values are read up to 65,536; past that the call is not read.

Ani, 10 Dec 2026, answer 29 ("Yes, add to M0"): the open sensor's
``_MAX_CANDIDATE_VALUES`` moves from 64 to 65,536, the bound the command walk
already reads to, and the same number as Core's ``MAX_CANDIDATE_VALUES``. A test
at the bound and one past it; reading stops at the first "could not read".

- At the bound every value is read: a call of 65,536 harmless values is not
  failed closed, and a dangerous value in the last place is classed by its own
  rule.
- Past it the call reads none of its values (``arguments.values_not_read_whole``,
  delete/critical), whatever a value before the bound would have read.
- A value a reader could not read ends the reading: no value after it is read.
- An everyday call, a 600-file list, was past the old 64 and is now read.
"""
import time

import pytest

from xaidr import Sensor
from xaidr.authz import classifier
from xaidr.authz.classifier import (
    VALUES_NOT_READ_WHOLE,
    _MAX_CANDIDATE_VALUES,
    classify,
    classify_call_reading,
)

BOUND = 65_536
DROP = "DROP TABLE users"
METADATA = "http://169.254.169.254/latest/meta-data/"


def _padded(n, last=None):
    values = [f"note {i}" for i in range(n)]
    if last is not None:
        values[-1] = last
    return {"items": values}


def _rules(arguments, tool="run_sql"):
    return [c.reason for c in classify_call_reading(tool, arguments).classes]


@pytest.fixture(scope="module")
def sensor():
    """A policy that gates the critical tier, as the existing cap tests use
    (test_audit_sep05_bypasses.py): the value bound sets the class, and a
    policy acts on the class."""
    s = Sensor(agent_id="candidate-values", enforcement_mode="block")
    assert s.set_policy({"version": "1",
                         "defaults": {"effect": "allow", "unclassified": "allow"},
                         "rules": [{"id": "gate", "effect": "require_approval",
                                    "match": {"impact_tier": ["critical"]}}]}) is True
    return s


def test_the_bound_is_65536():
    assert _MAX_CANDIDATE_VALUES == BOUND, (
        f"the candidate walk reads {_MAX_CANDIDATE_VALUES} values a call; answer 29 "
        f"set it to {BOUND}, the same as Core")


def test_at_the_bound_every_value_is_read():
    harmless = _padded(BOUND)
    assert classify("run_sql", harmless) == ("unknown", "medium"), (
        f"a call of exactly {BOUND} harmless values reads {classify('run_sql', harmless)}: "
        "the bound fires at the bound")
    assert VALUES_NOT_READ_WHOLE not in _rules(harmless)

    last = _padded(BOUND, last=DROP)
    rules = _rules(last)
    assert VALUES_NOT_READ_WHOLE not in rules, rules
    assert any(r.startswith("sql.") and r != "sql.unparsed_input" for r in rules), (
        f"the {BOUND}th value {DROP!r} is not classed by its own rule: {rules}")


def test_past_the_bound_the_call_reads_none_of_its_values(sensor):
    over = _padded(BOUND + 1)
    assert classify("run_sql", over) == ("delete", "critical"), classify("run_sql", over)
    assert _rules(over) == [VALUES_NOT_READ_WHOLE], _rules(over)

    # A dangerous value BEFORE the bound is not read either: the call is "could
    # not read" as a whole, the same reading as Core's arguments_unread.
    first = {"items": [METADATA] + [f"note {i}" for i in range(BOUND)]}
    rules = _rules(first, tool="http_get")
    assert rules[-1] == VALUES_NOT_READ_WHOLE and not any(r.startswith("net.") for r in rules), (
        f"a call past the bound read a value before it: {rules}")
    assert classify("http_get", first) == ("delete", "critical"), classify("http_get", first)

    r = sensor.scan_tool_call("run_sql", over)
    assert r.action in ("blocked", "approval_required"), (r.action, r.rules)
    assert sensor.scan_tool_call("run_sql", _padded(BOUND)).action not in (
        "blocked", "approval_required"), "the same gate holds a call at the bound"


def test_reading_stops_at_the_first_value_that_could_not_be_read(monkeypatch):
    calls = []
    real_url = classifier._classify_url_detail

    def counting_url(text):
        calls.append(text)
        return real_url(text)

    monkeypatch.setattr(classifier, "_classify_url_detail", counting_url)
    from xaidr.scanner.sql_parse import MAX_SQL_CHARS
    unread_sql = "SELECT " + "a, " * MAX_SQL_CHARS + "b FROM t"
    args = {"q": unread_sql, "next": METADATA}
    rules = _rules(args, tool="run")
    assert "sql.unparsed_input" in rules, f"setup: the long statement was read: {rules}"
    assert calls == [] and not any(r.startswith("net.") for r in rules), (
        f"a value after one that could not be read was still read: {rules}, "
        f"URL reader called {len(calls)} times")
    assert classify("run", args) == ("delete", "critical"), classify("run", args)


def test_a_600_file_list_is_read():
    files = {"paths": [f"src/module_{i}/file_{i}.py" for i in range(600)]}
    assert classify("git_add", files)[1] != "critical", (
        f"a 600-file list reads {classify('git_add', files)}: an everyday call is "
        "failed closed as past the value bound")
    assert VALUES_NOT_READ_WHOLE not in _rules(files, tool="git_add")


def _cpu(fn, arg):
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        fn(arg)
        best = min(best, time.process_time() - start)
    return best


def test_reading_grows_linearly_to_the_bound():
    """16x the values may take at most 48x the CPU time (Core's figure for the
    same change, 605d5dd). Best of three, so one descheduled sample does not
    fail it."""
    small, large = _padded(BOUND // 16), _padded(BOUND)
    for name, fn in [("classify", lambda a: classify("run_sql", a)),
                     ("classify_call_reading", lambda a: classify_call_reading("run_sql", a))]:
        t_small, t_large = _cpu(fn, small), _cpu(fn, large)
        ratio = t_large / max(t_small, 1e-4)
        assert ratio < 48, (
            f"{name}: 16x the values took {ratio:.1f}x the time "
            f"({t_large * 1000:.0f} ms at the bound)")
