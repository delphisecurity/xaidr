"""Every Mapping gives the same findings as the dict with the same content.

A call's arguments, and any value nested in them, may be a dict subclass
(`OrderedDict`, `defaultdict`) or another Mapping (`UserDict`,
`MappingProxyType`, `ChainMap`, a Mapping of the caller's own). Each is read as
the dict with the same items: the same action, class, tier and findings. The
commands are rows of tests/fixtures/shell_corpus.json, whole and from each later
word on, so a value can start with any word of a row.
"""
from __future__ import annotations

import collections
import json
import types
from collections.abc import Mapping
from pathlib import Path

import pytest

from xaidr import Sensor
from xaidr.authz.classifier import classify

_CORPUS = json.loads(
    (Path(__file__).parent / "fixtures" / "shell_corpus.json").read_text(encoding="utf-8"))
_COMMANDS = [r["command"] if isinstance(r, dict) else r for r in _CORPUS["attacks"]]


class _OwnMapping(Mapping):
    def __init__(self, items):
        self._items = dict(items)

    def __getitem__(self, key):
        return self._items[key]

    def __iter__(self):
        return iter(self._items)

    def __len__(self):
        return len(self._items)


_MAPPINGS = {
    "OrderedDict": collections.OrderedDict,
    "defaultdict": lambda d: collections.defaultdict(str, d),
    "UserDict": collections.UserDict,
    "MappingProxyType": types.MappingProxyType,
    "ChainMap": lambda d: collections.ChainMap(dict(d)),
    "own Mapping": _OwnMapping,
}


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="mappings", enforcement_mode="block", reporter=_Quiet())


def _shapes(make, command):
    yield "nested input", command, {"job": make({"input": command})}, {"job": {"input": command}}
    yield ("nested command", command, {"job": make({"command": command})},
           {"job": {"command": command}})
    yield ("two levels", command, {"a": make({"b": make({"input": command})})},
           {"a": {"b": {"input": command}}})
    words = command.split(" ")
    for i in range(1, len(words)):
        tail = " ".join(words[i:])
        yield "a tail, nested", tail, {"job": make({"input": tail})}, {"job": {"input": tail}}


@pytest.mark.parametrize("name", list(_MAPPINGS))
def test_a_nested_mapping_gives_the_findings_of_the_dict(sensor, name):
    make = _MAPPINGS[name]
    differ = []
    for command in _COMMANDS:
        for shape, value, args, plain in _shapes(make, command):
            got = sensor.scan_tool_call("run", args)
            want = sensor.scan_tool_call("run", plain)
            if (got.action, sorted(got.rules), classify("run", args)) != (
                    want.action, sorted(want.rules), classify("run", plain)):
                differ.append((shape, value, got.action, sorted(got.rules),
                               want.action, sorted(want.rules)))
    shown = "\n".join(
        f"  {shape}: {command!r} in a {name} reads {a} {r}; in a dict {wa} {wr}"
        for shape, command, a, r, wa, wr in differ[:6])
    assert not differ, (
        f"{len(differ)} calls with a nested {name} give other findings than the dict "
        f"with the same items: a finding depends on the Mapping type, not on the "
        f"content.\n{shown}")
