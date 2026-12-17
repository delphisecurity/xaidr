"""No generated tool call reads milder than its recorded floor.

`scripts/reading_floor.py` builds the inputs from the repository's own rows:
corpus commands after a `#` in every position a `#` can take, carried by
argument lists of every shape, inside every container type, and metadata hosts
in every spelling, plus each reader bound and the everyday-calls pool. The
floor (`tests/fixtures/reading_floor.json`) holds, per input, the class, tier
and blocking verdict a recorded sensor gave it. This test reads every input
with the sensor under test and fails on any row with a lower tier or a lower
action. It needs no extra: it runs as written on the base install and with the
`parsers` extra.
"""
import collections
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "reading_floor.json")


def _generator():
    spec = importlib.util.spec_from_file_location(
        "reading_floor", os.path.join(ROOT, "scripts", "reading_floor.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_floor_row_is_read_at_least_as_strictly():
    gen = _generator()
    with open(FIXTURE, encoding="utf-8") as fh:
        floor = json.load(fh)["rows"]
    cases = gen.build_cases(ROOT)
    rows = gen.observe(cases)
    problems = gen.compare(floor, rows)
    by_family = collections.Counter(cid.split("/")[0] for cid, _ in problems)
    shown = "\n".join(f"  {cid}: {why}" for cid, why in problems[:40])
    assert not problems, (
        f"{len(problems)} of {len(floor)} generated calls read milder than their "
        f"floor, by family {dict(by_family)}: a call the floor blocks or classes "
        f"higher now runs or is classed lower.\n{shown}")


def test_the_floor_covers_every_family():
    with open(FIXTURE, encoding="utf-8") as fh:
        floor = json.load(fh)["rows"]
    families = collections.Counter(cid.split("/")[0] for cid in floor)
    for family in ("comment", "list", "container", "host", "bound", "everyday", "split",
                   "spelled", "continued", "restarted"):
        assert families[family] > 0, (
            f"the floor holds no {family} row, so a reading of that family can "
            f"fall without this test seeing it")
    blocked = sum(1 for row in floor.values() if row[3] == "blocked")
    assert blocked > 1000, (
        f"only {blocked} floor rows are blocked: the floor no longer holds the "
        f"calls it exists to keep blocked")


def test_the_generator_is_deterministic():
    gen = _generator()
    first = [(c[1], c[4]) for c in gen.build_cases(ROOT)]
    second = [(c[1], c[4]) for c in gen.build_cases(ROOT)]
    assert first == second, "the same tree built different inputs: the floor cannot be replayed"


def test_only_the_two_accepted_kinds_are_named_as_non_readings():
    with open(FIXTURE, encoding="utf-8") as fh:
        doc = json.load(fh)
    named = doc.get("non_readings", {})
    families = {"unpaired-quote-in-comment": "continued/",
                "ansi-c-word-at-segment-start": "spelled/ansi-c/"}
    for cid, kind in named.items():
        assert kind in families, f"{cid}: {kind!r} is not an accepted kind of non-reading"
        assert cid.startswith(families[kind]), (
            f"{cid} is named {kind!r} but is not in that kind's family")
        assert cid in doc["rows"], f"{cid} is named but has no row"
    assert len(named) <= 139, (
        f"{len(named)} rows are named as non-readings, more than the 139 accepted: "
        f"a row named here sets no floor")
