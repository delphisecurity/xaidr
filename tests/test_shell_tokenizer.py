"""The shell tokenizer reads a segment in time linear in its length.

The tokenizer is ``shlex.split(s, comments=False, posix=True)``'s state machine
with a list buffer. ``shlex`` itself builds each token by string concatenation
on an attribute, so one long word costs time quadratic in its length; this
reader must not. Its tokens are pinned to ``shlex.split``'s by a differential
over fixed-seed random strings, the shell corpus and every string literal in the
test files: any disagreement fails.
"""
import ast
import json
import pathlib
import random
import shlex

import pytest

import xaidr.scanner.command_parse as CP

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALPHABET = list("ab \t\n\r'\"\\$#;|&") + ["é", " "]
SEED = 20261209


def _shlex(s):
    try:
        return shlex.split(s, comments=False, posix=True)
    except ValueError as exc:
        return ("ValueError", str(exc))


def _ours(s):
    try:
        return CP._posix_split(s)
    except ValueError as exc:
        return ("ValueError", str(exc))


def _random_strings():
    rng = random.Random(SEED)
    for length in range(13):
        for _ in range(3_000 if length <= 3 else 40_000):
            yield "".join(rng.choice(ALPHABET) for _ in range(length))


def _corpus_strings():
    out = []

    def walk(x):
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(json.loads((ROOT / "tests" / "fixtures" / "shell_corpus.json").read_text("utf-8")))
    return out


def _test_literals():
    out = []
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and len(node.value) < 5_000:
                out.append(node.value)
    return out


@pytest.mark.parametrize("family,strings", [
    ("random", _random_strings),
    ("shell corpus", _corpus_strings),
    ("test literals", _test_literals),
])
def test_the_tokenizer_reads_every_string_as_shlex_split_does(family, strings):
    compared, differ = 0, []
    for s in strings():
        compared += 1
        if _ours(s) != _shlex(s):
            differ.append(s)
    assert compared > 100, f"{family}: only {compared} strings compared"
    assert not differ, (
        f"{family}: {len(differ)} of {compared} strings tokenize differently from "
        f"shlex.split, first {differ[:3]!r}: a command would be read as other words than "
        "the shell's own tokenizer reads")


def test_a_long_word_is_not_tokenized_by_shlex(monkeypatch):
    def refuse(self):
        raise RuntimeError("shlex token builder used")

    monkeypatch.setattr(shlex.shlex, "read_token", refuse)
    segs = CP.parse_command("echo " + "x" * 15_000 + " done")
    assert segs and not segs[0].parse_degraded and segs[0].args[-1] == "done", (
        "the segment was tokenized by shlex, whose token building is quadratic in a "
        "word's length: a 64 KiB word costs ~50 ms and a 256 KiB one ~630 ms, so a "
        "long argument decides how long a scan takes")


class _CountingList(list):
    sliced = 0

    def __getitem__(self, key):
        got = super().__getitem__(key)
        if isinstance(key, slice):
            _CountingList.sliced += len(got)
        return got


def test_the_segment_loop_does_not_rescan_the_rest_of_the_line(monkeypatch):
    real = CP._split_segments

    def counting(text):
        return _CountingList(real(text))

    monkeypatch.setattr(CP, "_split_segments", counting)
    _CountingList.sliced = 0
    n = CP._MAX_SEGMENTS
    CP.parse_command("a;" * (n - 1) + "a")
    assert _CountingList.sliced <= 2 * n, (
        f"parsing {n} segments sliced {_CountingList.sliced} list entries: each segment "
        "rescans every segment after it, so the parse is quadratic in the segment count")
