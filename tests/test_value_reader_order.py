"""The value readers run in one order: SQL, then URL.

A call's argument values are read by the SQL reader and then by the URL reader,
whatever order the call lists its keys in; within each reader, values are read
in the order the call lists them. A filesystem path in an argument value is
read by the shell reader when it sits under a command-like key, and is not
read by a value reader of its own.
"""
from __future__ import annotations

import itertools

import pytest

from xaidr.authz.classifier import _read_values, classify_call_reading

SQL = ("q", "DROP TABLE users")
URL = ("u", "http://169.254.169.254/latest/meta-data/")
PATH = ("p", "/etc/shadow")


@pytest.mark.parametrize("order", list(itertools.permutations([SQL, URL, PATH])),
                         ids=lambda o: "-".join(k for k, _ in o))
def test_sql_values_are_read_before_url_values(order):
    args = dict(order)
    sources = [c.source for c in classify_call_reading("tool", args).classes]
    assert sources == ["q", "u"], (
        f"keys listed {list(args)}: the readings come from {sources}, not SQL then URL")
    assert [found[3] for found in _read_values(args)] == ["q", "u"]


def test_a_path_value_has_no_reader_of_its_own():
    reading = classify_call_reading("tool", {"p": "/etc/shadow"})
    assert [c.source for c in reading.classes] == [], reading.classes


def test_values_of_one_reader_are_read_in_the_order_listed():
    args = {"b": "http://metadata.google.internal/", "a": "http://169.254.169.254/x",
            "d": "DELETE FROM accounts", "c": "DROP TABLE users"}
    assert [c.source for c in classify_call_reading("tool", args).classes] == ["d", "c", "b", "a"]
