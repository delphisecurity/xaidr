"""Every rule pattern that reads tool-argument text or model output grows in step
with its input.

The patterns: the L1 input rules and the DLP patterns, which the tool-call scan
runs over the argument text, the L1 output rules, which the output scan runs
over model output, and the impact-class patterns, which the classifier runs
over each command line. Each is timed on inputs built for it from its own
pieces: the first 16, in sorted order, of its single characters, escaped
characters and character-class members (the first six members of each class, and
one to three characters for `\\s`, `\\d`, `\\w` and their opposites), and its
first four literal words. Each piece is timed as a run, as a run after each of
those four words, and as a run alternating with spaces.
Every literal word it holds also leads a run of spaces, of tabs, of newlines, of
the word's own last character, and of the four mixed, so a word deep in an
alternation is a lead as much as the first. And, for each point where the pattern
can read a run (before each repeat, and at the end of each alternative), one text
it matches up to that point (each earlier alternation at its first choice, each
earlier repeat at its least count) leads a run of spaces, of mixed whitespace and of its own last
character, so a lead that is a phrase, a punctuated prefix or a word in another
script is reached too. These parsed leads are timed at 4,096 and 16,384
characters, every other input at 4,096, 16,384 and 65,536; each 4x step may take at most 10x
the CPU time. A pattern whose cost grows with the square of the input takes 16x.
Best of three, and a step over the bound is timed again up to three times, so a
descheduled sample does not fail it.
"""
from __future__ import annotations

import json
import re
import time
from importlib import resources

import pytest

try:
    import re._constants as _C
    import re._parser as _parse
except ImportError:  # Python 3.10
    import sre_constants as _C
    import sre_parse as _parse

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
    """The pieces a pattern is built from: up to six members of each character
    class, each escaped or literal character (the first 16 pieces in sorted
    order), and its first four literal words; then every literal word."""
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


_CLASS_TEXT = {_C.CATEGORY_DIGIT: "1", _C.CATEGORY_SPACE: " ", _C.CATEGORY_WORD: "a"}


def _text(seq) -> str:
    """One short text a parsed sequence matches: each alternative's first choice,
    each repeat at its least count."""
    out = []
    for op, av in seq:
        if op is _C.LITERAL:
            out.append(chr(av))
        elif op is _C.NOT_LITERAL:
            out.append("y" if av == ord("x") else "x")
        elif op is _C.ANY:
            out.append("x")
        elif op is _C.IN:
            if any(o is _C.NEGATE for o, _ in av):
                out.append("x")
            else:
                o, a = av[0]
                out.append(chr(a) if o is _C.LITERAL else chr(a[0]) if o is _C.RANGE
                           else _CLASS_TEXT.get(a, "-"))
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT):
            out.append(_text(av[2]) * av[0])
        elif op is _C.SUBPATTERN:
            out.append(_text(av[-1]))
        elif op is _C.BRANCH:
            out.append(_text(av[1][0]))
    return "".join(out)


def _walk(seq, before: str, out: set) -> None:
    text = before
    for op, av in seq:
        if op in (_C.MAX_REPEAT, _C.MIN_REPEAT) and av[1] > 1:
            out.add(text)                       # a run can be read here
        if op is _C.BRANCH:
            for alt in av[1]:
                _walk(alt, text, out)
                out.add(text + _text(alt))      # a run can follow the branch
        elif op is _C.SUBPATTERN:
            _walk(av[-1], text, out)
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT):
            _walk(av[2], text, out)
        text += _text([(op, av)])


def _parsed_leads(rx) -> list:
    """Every text the pattern matches up to a point where it can read a run."""
    out: set = set()
    _walk(_parse.parse(rx.pattern, rx.flags), "", out)
    return sorted(t for t in out if t)


def _shapes(rx) -> dict:
    src = rx if isinstance(rx, str) else rx.pattern
    units, leads, every = _units(src)
    out = {}
    if not isinstance(rx, str):
        for lead in _parsed_leads(rx):
            for name, run in (("spaces", " "), ("whitespace", " \t\n"), ("last", lead[-1])):
                out[f"parsed[{lead!r}]+{name}"] = (
                    lambda n, lead=lead, run=run: (lead + run * (n // len(run) + 1))[:n])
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
    for shape, make in _shapes(rx).items():
        times = []
        # A parsed lead is timed at the first two sizes: a run read in more than
        # one way already takes 16x at the first step.
        for n in (SIZES[:2] if shape.startswith("parsed[") else SIZES):
            times.append(_cpu(rx, make(n)))
            for _ in range(3):
                if len(times) < 2 or times[-1] / times[-2] <= STEP_LIMIT:
                    break
                # Retry the step, so a slow sample does not fail it; a run read in
                # more than one way takes 16x on every try.
                times[-1] = min(times[-1], _cpu(rx, make(n)))
                times[-2] = min(times[-2], _cpu(rx, make(n // 4)))
            if len(times) > 1:
                ratio = times[-1] / times[-2]
                assert ratio <= STEP_LIMIT, (
                    f"{name} on {shape}: {n:,} characters take {ratio:.0f}x the time of "
                    f"{n // 4:,} ({times[-1] * 1000:.0f} ms): its cost grows faster than "
                    "the input, so a long argument or model output holds the scan")
