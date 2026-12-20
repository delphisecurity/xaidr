"""Every rule pattern that reads tool-argument text or model output grows in step
with its input.

The patterns: the L1 input rules and the DLP patterns, which the tool-call scan
runs over the argument text, the L1 output rules, which the output scan runs
over model output, and the impact-class patterns, which the classifier runs
over each command line. Each is timed on inputs built for it from its own
pieces: a run of each character, class member and literal it holds, the run
after each of its literal words, and the run alternating with spaces. Every literal
word it holds also leads a run of spaces, of tabs, of newlines, of the word's own
last character, and of the four mixed, so a word deep in an alternation is a lead
as much as the first. Each input is
timed at 4,096, 16,384 and 65,536 characters; each 4x step may take at most 10x
the CPU time. A pattern whose cost grows with the square of the input takes 16x.
Best of three, so one descheduled sample does not fail it.
"""
from __future__ import annotations

import json
import re
import time
from importlib import resources

import pytest

from xaidr.scanner import l1 as L1
from xaidr.scanner.dlp import DLP_PATTERNS

SIZES = (4_096, 16_384, 65_536)
STEP_LIMIT = 10
FLOOR_S = 2e-4          # below this a sample is timer noise


def _impact_patterns():
    rules = json.loads(resources.files("xaidr").joinpath("rules/impact-classes.json").read_text())
    out = []

    def walk(o, rid=None):
        if isinstance(o, dict):
            rid = o.get("id", rid)
            for k, v in o.items():
                if isinstance(v, str) and k in ("raw_pattern", "redirect_target_pattern",
                                                "args_pattern", "value_pattern"):
                    out.append((f"{rid}:{k}", re.compile(v)))
                else:
                    walk(v, rid)
        elif isinstance(o, list):
            for v in o:
                walk(v, rid)
    walk(rules)
    return out


def _patterns():
    out = [(f"l1:{r['id']}", r["pattern"]) for r in L1.INPUT_RULES if r.get("pattern") is not None]
    out += [(f"l1out:{r['id']}", r["pattern"]) for r in L1.OUTPUT_RULES
            if r.get("pattern") is not None]
    out += [(f"dlp:{p['id']}", p["pattern"]) for p in DLP_PATTERNS]
    out += [(f"impact:{k}", rx) for k, rx in _impact_patterns()]
    return out


PATTERNS = _patterns()
_TOKEN = re.compile(r"\\[sSdDwWbB]|\[(?:\\.|[^\]])*\]|\\.|[A-Za-z]{2,}|.", re.S)


def _units(src: str) -> list:
    """The pieces a pattern is built from: each character class as a member of
    it, each escaped or literal character, and each literal word."""
    pieces, words = set(), []
    for tok in _TOKEN.findall(src):
        if tok == "\\s":
            pieces.update([" ", "\t", "\n"])
        elif tok == "\\d":
            pieces.add("1")
        elif tok == "\\w":
            pieces.add("a")
        elif tok in ("\\S", "\\D", "\\W"):
            pieces.update(["-", "/"])
        elif tok.startswith("[") and len(tok) > 2:
            body = tok[1:-1].lstrip("^").replace("\\", "")
            pieces.update(c for c in body[:6] if c.isprintable())
        elif len(tok) == 2 and tok[0] == "\\" and tok[1] not in "bBAZz":
            pieces.add(tok[1])
        elif len(tok) > 1 and tok.isalpha():
            words.append(tok)
        elif len(tok) == 1 and tok not in "()|?*+{}^$.\\":
            pieces.add(tok)
    every = list(dict.fromkeys(words))
    words = every[:4] or ["x"]
    return sorted(pieces)[:16] + [w + " " for w in words] + words, words, every


def _shapes(src: str) -> dict:
    units, leads, every = _units(src)
    out = {}
    for word in every:
        for name, run in (("spaces", " "), ("tabs", "\t"), ("newlines", "\n"),
                          ("last", word[-1]), ("mixed", " \t\n" + word[-1])):
            out[f"{word}+{name}"] = (
                lambda n, word=word, run=run: (word + run * (n // len(run) + 1))[:n])
    for u in units:
        out[f"run[{u!r}]"] = lambda n, u=u: (u * (n // len(u) + 1))[:n]
        out[f"alt-space[{u!r}]"] = lambda n, u=u: ((u + " ") * (n // (len(u) + 1) + 1))[:n]
        for lead in leads:
            out[f"{lead}+run[{u!r}]"] = (
                lambda n, u=u, lead=lead: (lead + " " + u * (n // len(u) + 1))[:n])
    return out


def _cpu(rx, text):
    best = float("inf")
    for _ in range(3):
        start = time.process_time()
        rx.search(text)
        best = min(best, time.process_time() - start)
    return max(best, FLOOR_S)


def test_every_reader_of_tool_argument_text_is_covered():
    names = [n for n, _ in PATTERNS]
    assert sum(n.startswith("l1:") for n in names) >= 100
    assert sum(n.startswith("l1out:") for n in names) >= 25
    assert sum(n.startswith("dlp:") for n in names) >= 10
    assert sum(n.startswith("impact:") for n in names) >= 60


@pytest.mark.parametrize("name,rx", PATTERNS, ids=[n for n, _ in PATTERNS])
def test_the_pattern_grows_in_step_with_its_input(name, rx):
    for shape, make in _shapes(rx.pattern).items():
        times = []
        for n in SIZES:
            times.append(_cpu(rx, make(n)))
            if len(times) > 1 and times[-1] / times[-2] > STEP_LIMIT:
                # One retry of the step, so one slow sample does not fail it.
                times[-1] = _cpu(rx, make(n))
                times[-2] = min(times[-2], _cpu(rx, make(n // 4)))
            if len(times) > 1:
                ratio = times[-1] / times[-2]
                assert ratio <= STEP_LIMIT, (
                    f"{name} on {shape}: {n:,} characters take {ratio:.0f}x the time of "
                    f"{n // 4:,} ({times[-1] * 1000:.0f} ms): its cost grows faster than "
                    "the input, so a long argument or model output holds the scan")
