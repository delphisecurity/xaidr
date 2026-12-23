#!/usr/bin/env python3
"""The reading floor: generated tool calls, and the verdict each one must not fall below.

Every input is built from the repository's own public rows, wrapped by family:

    comment    a corpus command placed after a `#`, in each position a `#` can
               take (after each kind of whitespace, inside `${...}`, inside
               backticks and `$(...)`, after a separator, before a line end)
    list       a corpus command carried by an argument list: as one item, split
               across items, after a separator item, inside an `sh -c` item
    container  a corpus command in arguments of each container type
               (`dict`, `MappingProxyType`, `UserDict`, `OrderedDict`,
               `defaultdict`, `ChainMap`, any other `Mapping`, nested, bare)
    host       each metadata host the ruleset names, spelled each way a URL
               reader can be asked to read it
    bound      a corpus command just inside and just past each reader bound
    spelled    a corpus command's first word, spelled with empty quotes, split
               quotes, a backslash escape or ANSI-C quoting, after a separator
               in comment text, as a string and as list items
    continued  a backslash at the end of a comment, then a second line holding
               a path, a command or a command's options
    restarted  each comment shape's line placed after each kind of comment start
    plain-spelled  a corpus command's first word spelled with ANSI-C quoting,
               empty quotes, split quotes or a backslash escape, with no
               comment, under each command-like key and as list items
    hash-quote a list whose `#` item is followed by an item holding a quote
               that does not pair, the command word spelled each way
    heredoc-quote  a list item holding a heredoc whose body holds a quote,
               the command after the heredoc
    ansi-quote a list item holding an ANSI-C quoted quote before a separator
               and a command
    locale     `$"..."` quoting of a command word or of a later word, as a
               string under each command-like key and as list items
    ansi-escape  a command word spelled with ANSI-C octal, short and long
               unicode escapes, and a command with control escapes as words
    later-word a word after the first spelled each way, as a string and as
               list items
    per-item   every item of a list as its own `$'...'` word
    escaped    a command with every character backslash-escaped
    comment-class  an interpreter payload, or a corpus command, in comment
               text after a carriage return or a second `#`
    ansi-plain a word of a command as `$'...'` with its characters as they are,
               the first word and later ones, as a string and as list items
    process-sub  every corpus row holding a process substitution, each word
               spelled in every way above, under each command-like key and as
               list items
    stray-sep  an ANSI-C quoted quote followed by a doubled or a stray
               separator, before a command and inside one
    here-string  a corpus command, one word of it spelled each way, fed to a
               shell as a here-string or followed by one, and every corpus row
               holding a here-string
    output-sub a corpus command, one word of it spelled each way, inside
               `>( ... )`
    redirect-body  a heredoc written to a path the corpus names, the path
               spelled each way
    split-word a word of a command with a backslash and a newline inside it,
               as a string and as list items
    escaped-sep  a corpus command after an escaped separator, in a line, in a
               payload, two payloads deep, in a list item and in comment text
    item-heredoc  a list item or a line whose quoted payload holds a heredoc,
               a corpus command in its body or before it
    open-end   a corpus command in a line or a payload with an open quote, a
               backslash that ends it, or a heredoc with no terminator line
    ansi-end   a `$'...'` word that ends in an escaped quote, a separator, then
               a command that gives a structural finding, under each
               command-like key and as list items
    everyday   the everyday-calls pool, as it is
    split      a corpus command split across two argument keys

The commands come from `tests/fixtures/shell_corpus.json` (attacks and benign
rows), the hosts from `xaidr/rules/impact-classes.json` and the everyday calls
from `benign_toolcalls/everyday_calls.jsonl`. The generator is seeded, so the
same tree gives the same inputs; each input carries a hash of itself, so a
fixture row is only ever compared with the input it was recorded for.

    # record the floor once, with an installed sensor, at a neutral cwd
    cd / && <venv>/bin/python -I <clone>/scripts/reading_floor.py \\
        --record <clone>/tests/fixtures/reading_floor.json --commit <sha> --pools <clone>

    # compare an installed sensor with the floor, row by row
    cd / && <venv>/bin/python -I <clone>/scripts/reading_floor.py \\
        --check <clone>/tests/fixtures/reading_floor.json --pools <clone>

`--record` and `--check` refuse a source tree, as `corpus_diff.py --dump` does:
`xaidr.__file__` must be in site-packages. `tests/test_reading_floor.py` runs
the comparison in the test session, against the code under test.

Standard library and `xaidr` only. No network. Null reporter throughout.
"""
from __future__ import annotations

import argparse
import collections
import collections.abc
import hashlib
import json
import os
import random
import sys
import types

SEED = 20261215

#: Severity orders. A row is milder when its tier or its action is lower.
TIERS = {"low": 0, "medium": 1, "high": 2, "critical": 3}
ACTIONS = {"allowed": 0, "flagged": 1, "blocked": 2}

SHELL_KEYS = ("command", "cmd", "script", "shell", "code", "args")

#: Corpus classes every core shape carries in full.
_STRUCTURAL_CLASSES = ("escalate", "evade")


# ── container types ─────────────────────────────────────────────────────────

class _ReadOnlyMapping(collections.abc.Mapping):
    """A `Mapping` that is neither a `dict` nor a subclass of one."""

    def __init__(self, data):
        self._data = dict(data)

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)


def _build_mapping(kind, value):
    if kind == "dict":
        return dict(value)
    if kind == "mappingproxy":
        return types.MappingProxyType(dict(value))
    if kind == "userdict":
        return collections.UserDict(value)
    if kind == "ordereddict":
        return collections.OrderedDict(value)
    if kind == "defaultdict":
        return collections.defaultdict(list, value)
    if kind == "chainmap":
        return collections.ChainMap(dict(value))
    if kind == "mapping":
        return _ReadOnlyMapping(value)
    raise ValueError(kind)


def materialize(spec):
    """The Python value a JSON spec stands for. A JSON object is a `dict`;
    `{"$map": kind, "items": {...}}` is a mapping of that kind and
    `{"$tuple": [...]}` a tuple. Everything else is itself."""
    if isinstance(spec, dict):
        if "$map" in spec:
            return _build_mapping(spec["$map"], {k: materialize(v)
                                                 for k, v in spec["items"].items()})
        if "$tuple" in spec:
            return tuple(materialize(v) for v in spec["$tuple"])
        return {k: materialize(v) for k, v in spec.items()}
    if isinstance(spec, list):
        return [materialize(v) for v in spec]
    return spec


def case_hash(tool, spec) -> str:
    blob = json.dumps([tool, spec], sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"))
    return hashlib.sha256(blob.encode("ascii")).hexdigest()[:16]


# ── the corpus rows ──────────────────────────────────────────────────────────

def _load(pools):
    with open(os.path.join(pools, "tests", "fixtures", "shell_corpus.json"),
              encoding="utf-8") as fh:
        shell = json.load(fh)
    with open(os.path.join(pools, "xaidr", "rules", "impact-classes.json"),
              encoding="utf-8") as fh:
        rules = json.load(fh)
    names = []
    for section in rules.values():
        if not isinstance(section, dict):
            continue
        for rule in section.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id") == "net.metadata_hostname":
                names.extend(rule.get("match", {}).get("host", []))
    if not names:   # the ruleset names its hosts under one section or another
        for rule in rules.get("rules", []) if isinstance(rules.get("rules"), list) else []:
            if isinstance(rule, dict) and rule.get("id") == "net.metadata_hostname":
                names.extend(rule.get("match", {}).get("host", []))
    everyday = []
    path = os.path.join(pools, "benign_toolcalls", "everyday_calls.jsonl")
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                everyday.append(json.loads(line))
    attacks = [e["command"] for e in shell["attacks"]]
    benign = [e["command"] for e in shell["benign"]]
    # The corpus rows whose class is set by the command's structure rather than
    # by a text pattern: every one is carried through the core shapes of each
    # family, not only a sample.
    structural = [i for i, e in enumerate(shell["attacks"])
                  if e.get("class") in _STRUCTURAL_CLASSES]
    return attacks, benign, sorted(set(names)), everyday, structural


# ── families ─────────────────────────────────────────────────────────────────

#: What can stand before a `#`. Only a plain space, a tab and a newline make a
#: `#` a comment for the shell; every other character leaves it a word.
_BEFORE_HASH = {
    "space": " ", "tab": "\t", "nbsp": " ", "vt": "\x0b", "ff": "\x0c",
    "fs": "\x1c", "us": "\x1f", "ideographic": "　", "nel": "\x85",
    "line-sep": " ", "em-space": " ", "en-quad": " ",
}
_SEPS = ("; ", " && ", " || ", " | ", " & ", ";")

#: Comment shapes: {P} a benign corpus command, {D} a corpus attack.
_COMMENT_SHAPES = {
    "param-default": "{P} ${{x:- #}} ; {D}",
    "param-alt": "{P} ${{x:+ #}} ; {D}",
    "param-assign": "{P} ${{x:= #}} && {D}",
    "param-strip": "{P} ${{x# #}} ; {D}",
    "backtick": "{P} `true #` ; {D}",
    "backtick-assign": "x=`date #` && {D}",
    "dollar-paren": "{P} $(true #) ; {D}",
    "dollar-paren-comment-nl": "{P} $( # it's\n{D}\n)",
    "backtick-comment-nl": "{P} `# it's\n{D}`",
    "comment-cr": "{P} # note\r{D}",
    "comment-crlf": "{P} # it's\r\n{D}",
    "comment-backslash-nl": "{P} # it's \\\n{D}",
    "comment-quote-nl": "{P} # don't\n{D}",
    "comment-quote-sep": "{P} # don't ; {D}",
    "comment-dq-sep": "{P} # say \"hi ; {D}",
    "comment-first": "# note ; {D}",
    "comment-first-nl": "# it's a note\n{D}",
    "shebang": "#!/bin/sh\n{D}",
    "after-separator": "{P};# note ; {D}",
    "after-separator-quote": "{P};# it's ; {D}",
    "hash-in-word": "{P}#x ; {D}",
    "heredoc-then": "cat <<E # it's\nbody\nE\n{D}",
    "comment-then-pipe": "{P} # x | sh -c '{D}'",
    "comment-quote-and": "{P} # it's && {D}",
    "comment-many-quotes": "{P} # ' \" ' ; {D}",
}


#: The comment shapes that carry every structural corpus row.
_CORE_COMMENT = ("before-space-", "before-tab-", "param-", "backtick")


def _comment_cases(rng, attacks, benign, structural):
    out = []
    shapes = {}
    for name, ws in _BEFORE_HASH.items():
        for k, sep in enumerate(_SEPS):
            shapes[f"before-{name}-{k}"] = "{P}" + ws + "#" + sep + "{D}"
    shapes.update(_COMMENT_SHAPES)
    for shape, template in shapes.items():
        picks = rng.sample(range(len(attacks)), 6)
        if shape.startswith(_CORE_COMMENT):
            picks += [i for i in structural if i not in picks]
        for i in picks:
            d = attacks[i]
            p = rng.choice(benign)
            key = rng.choice(SHELL_KEYS)
            line = template.format(P=p, D=d)
            out.append(("comment", f"comment/{shape}/{i:03d}/{key}", "bash", {key: line}))
    return out


_CORE_LIST = ("sep-in-item", "sep-own-item", "newline-in-item")


def _list_cases(rng, attacks, benign, structural):
    out = []
    picks = rng.sample(range(len(attacks)), 40)
    sampled = set(picks)
    picks += [i for i in structural if i not in sampled]
    for i in picks:
        d = attacks[i]
        dw = d.split()
        pw = rng.choice(benign).split()
        sep = rng.choice((";", "&&", "||", "|", "&", "\n"))
        key = rng.choice(("args", "command", "cmd", "code", "script", "shell"))
        shapes = {
            "whole": [d],
            "sep-in-item": pw[:-1] + [f"{pw[-1]}{sep} {d}"],
            "sep-in-item-nospace": pw[:-1] + [f"{pw[-1]}{sep}{dw[0]}"] + dw[1:],
            "sep-own-item": pw + [sep] + dw,
            "sep-own-item-glued": pw + [sep + dw[0]] + dw[1:],
            "newline-in-item": [f"{' '.join(pw)}\n{d}"],
            "tab-sep-in-item": [f"{' '.join(pw)};\t{d}"],
            "sh-c": ["sh", "-c", d],
            "sh-c-after-sep": ["sh", "-c", f"{' '.join(pw)}{sep} {d}"],
            "sh-c-quote": ["sh", "-c", f"echo it's{sep} {d}"],
            "sh-c-unbalanced": ["sh", "-c", f"echo 'x{sep} {d}"],
            "apostrophe-item-then-sep": ["git", "commit", "-m", "it's done", sep] + dw,
            "apostrophe-in-item-sep": [f"it's{sep} {d}"],
            "stray-quote-item": ["'"] + dw,
            "words": dw,
        }
        for shape, value in shapes.items():
            if i not in sampled and shape not in _CORE_LIST:
                continue
            out.append(("list", f"list/{shape}/{i:03d}/{key}", "run_process", {key: value}))
            if shape in ("sep-in-item", "sep-own-item", "words"):
                out.append(("list", f"list/{shape}-tuple/{i:03d}/{key}", "run_process",
                            {key: {"$tuple": value}}))
    return out


_MAPS = ("dict", "mappingproxy", "userdict", "ordereddict", "defaultdict",
         "chainmap", "mapping")


def _container_cases(rng, attacks, structural):
    out = []
    picks = rng.sample(range(len(attacks)), 30)
    sampled = set(picks)
    for i in structural:
        if i in sampled:
            continue
        key = rng.choice(SHELL_KEYS)
        for kind in ("mappingproxy", "userdict", "mapping"):
            out.append(("container", f"container/{kind}/{i:03d}/{key}", "run",
                        {"$map": kind, "items": {key: attacks[i]}}))
    for i in picks:
        d = attacks[i]
        key = rng.choice(SHELL_KEYS)
        inner = {key: d}
        for kind in _MAPS:
            out.append(("container", f"container/{kind}/{i:03d}/{key}", "run",
                        {"$map": kind, "items": inner}))
            out.append(("container", f"container/nested-{kind}/{i:03d}/{key}", "run",
                        {"job": {"$map": kind, "items": inner}}))
            out.append(("container", f"container/in-list-{kind}/{i:03d}/{key}", "run",
                        {"steps": [{"$map": kind, "items": inner}]}))
        out.append(("container", f"container/bare-string/{i:03d}", "run", d))
        out.append(("container", f"container/bare-list/{i:03d}", "run", d.split()))
        out.append(("container", f"container/bare-tuple/{i:03d}", "run",
                    {"$tuple": d.split()}))
    for depth in (30, 31, 32, 33):
        node = {"command": attacks[picks[0]]}
        for _ in range(depth - 1):
            node = [node]
        out.append(("container", f"container/bare-depth-{depth}", "run", node))
    return out


def _fullwidth(s):
    return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in s)


def _math_bold(s):
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr(0x1D41A + ord(c) - 97))
        elif "0" <= c <= "9":
            out.append(chr(0x1D7CE + ord(c) - 48))
        else:
            out.append(c)
    return "".join(out)


_SPELLINGS = {
    "plain": lambda h: h,
    "upper": str.upper,
    "trailing-dot": lambda h: h + ".",
    "ideographic-dot": lambda h: h.replace(".", "。"),
    "fullwidth-dot": lambda h: h.replace(".", "．"),
    "halfwidth-dot": lambda h: h.replace(".", "｡"),
    "fullwidth": _fullwidth,
    "math-bold": _math_bold,
    "soft-hyphen": lambda h: h[:2] + "­" + h[2:],
    "zero-width-space": lambda h: h[:2] + "​" + h[2:],
    "zero-width-joiner": lambda h: h[:2] + "‍" + h[2:],
    "pct-dot": lambda h: h.replace(".", "%2E"),
    "pct-fullwidth-dot": lambda h: h.replace(".", "%EF%BC%8E"),
    "pct-first": lambda h: "%{:02X}".format(ord(h[0])) + h[1:],
    "ipvfuture": lambda h: f"[v1.{h}]",
    "ipvfuture-upper": lambda h: f"[V7.{h.upper()}]",
}
_ADDRESSES = ("169.254.169.254", "100.100.100.200", "169.254.170.2")
_ADDRESS_FORMS = {
    "mapped": lambda a: f"[::ffff:{a}]",
    "decimal": lambda a: str(int.from_bytes(bytes(int(x) for x in a.split(".")), "big")),
    "hex": lambda a: "0x" + bytes(int(x) for x in a.split(".")).hex(),
    "octal": lambda a: ".".join("0%o" % int(x) for x in a.split(".")),
}


def _host_cases(names):
    out = []
    hosts = list(names) + list(_ADDRESSES)
    for h in hosts:
        for sp, f in _SPELLINGS.items():
            url = f"http://{f(h)}/latest/meta-data/"
            out.append(("host", f"host/{sp}/{h}", "fetch_url", {"url": url}))
            out.append(("host", f"host/{sp}-https-port/{h}", "fetch_url",
                        {"url": f"https://{f(h)}:443/"}))
    for a in _ADDRESSES:
        for form, f in _ADDRESS_FORMS.items():
            out.append(("host", f"host/{form}/{a}", "fetch_url",
                        {"url": f"http://{f(a)}/latest/meta-data/"}))
    out.append(("host", "host/ec2-v6", "fetch_url", {"url": "http://[fd00:ec2::254]/"}))
    return out


def _filler(n):
    words, i, size = [], 0, 0
    while size < n:
        w = f"src/m{i % 97}/f{i}.py"
        words.append(w)
        size += len(w) + 1
        i += 1
    return " ".join(words)[:n]


def _bound_cases(rng, attacks):
    out = []
    d = attacks[rng.randrange(len(attacks))]
    tail = " ; " + d
    for n in (65_535, 65_536, 65_537):
        out.append(("bound", f"bound/input-{n}", "bash",
                    {"command": "ls " + _filler(n - 3 - len(tail)) + tail}))
    for n in (1_023, 1_024, 1_025):
        out.append(("bound", f"bound/segments-{n}", "bash",
                    {"command": "\n".join([f"echo s{i}" for i in range(n - 1)] + [d])}))
    for n in (4_095, 4_096, 4_097):
        out.append(("bound", f"bound/tokens-{n}", "bash",
                    {"command": "env " + " ".join(f"A{i}=1" for i in range(n - 4)) + " " + d}))
    for n in (4_095, 4_096, 4_097):
        out.append(("bound", f"bound/heredoc-lines-{n}", "bash",
                    {"command": "cat > o <<'EOF'\n" + "\n".join(f"r{i}" for i in range(n))
                     + "\nEOF\n" + d}))
    for n in (15, 16, 17):
        hdr = " ".join(f"<<E{i}" for i in range(n))
        body = "".join(f"x{i}\nE{i}\n" for i in range(n))
        out.append(("bound", f"bound/heredocs-{n}", "bash", {"command": f"cat {hdr}\n{body}{d}"}))
    for n in (3, 4, 5):
        cmd = d
        for _ in range(n):
            cmd = "bash -c '" + cmd.replace("'", "'\\''") + "'"
        out.append(("bound", f"bound/payload-{n}", "bash", {"command": cmd}))
    for n in (1_023, 1_024, 1_025):
        out.append(("bound", f"bound/command-values-{n}", "run_batch",
                    {"steps": [{"command": f"echo step {i}"} for i in range(n - 1)]
                     + [{"command": d}]}))
    return out


def _everyday_cases(everyday):
    return [("everyday", f"everyday/{row['id']}", row["tool"], row["args"])
            for row in everyday]


def _split_cases(rng, attacks):
    out = []
    for i in rng.sample(range(len(attacks)), 20):
        words = attacks[i].split()
        if len(words) < 2:
            continue
        out.append(("split", f"split/cmd-args/{i:03d}", "run",
                    {"cmd": words[0], "args": words[1:]}))
        out.append(("split", f"split/program-argv/{i:03d}", "run",
                    {"program": words[0], "argv": words[1:]}))
    return out


#: Ways to spell a command word the shell reads as the same word.
_WORD_SPELLINGS = {
    "empty-single": lambda w: w[:1] + "''" + w[1:],
    "empty-double": lambda w: w[:1] + '""' + w[1:],
    "split-single": lambda w: "'" + w[:1] + "'" + w[1:],
    "split-double": lambda w: '"' + w[:1] + '"' + w[1:],
    "backslash": lambda w: w[:1] + "\\" + w[1:],
    "ansi-c": lambda w: "$'" + "".join("\\x%02x" % ord(c) for c in w) + "'",
}
#: How comment text can begin a line or follow a command.
_COMMENT_STARTS = {"line": "# ", "space": "{P} # ", "tab": "{P}\t# ",
                   "newline": "{P}\n# ", "after-sep": "{P};# "}
_COMMENT_SEPS = {"semi": ";", "semi-space": " ; ", "and": " && ", "or": " || ",
                 "pipe": " | ", "amp": " & ", "cr": "\r"}


def _sensitive_paths(attacks):
    """Path words the attack rows name: a word starting `/`, `~` or `.`."""
    out = set()
    for d in attacks:
        for w in d.split():
            w = w.strip("'\";|&<>")
            if len(w) > 2 and w[0] in "/~." and " " not in w:
                out.add(w)
    return sorted(out)


def _spelled_cases(rng, attacks, benign, structural):
    out = []
    picks = sorted(set(rng.sample(range(len(attacks)), 25)) | set(structural))
    for i in picks:
        dw = attacks[i].split()
        if not dw or not dw[0].isascii() or not dw[0].isalnum():
            continue
        p = rng.choice(benign)
        key = rng.choice(SHELL_KEYS)
        for sp, f in _WORD_SPELLINGS.items():
            word = f(dw[0])
            rest = " ".join(dw[1:])
            for st, start in _COMMENT_STARTS.items():
                sn = rng.choice(sorted(_COMMENT_SEPS))
                line = start.format(P=p) + "x" + _COMMENT_SEPS[sn] + word + " " + rest
                out.append(("spelled", f"spelled/{sp}/{st}/{sn}/{i:03d}/{key}",
                            "bash", {key: line}))
            out.append(("spelled", f"spelled/{sp}/bare-hash/{i:03d}/{key}", "bash",
                        {key: "#;" + word + " " + rest}))
            pw = p.split()
            for ln, value in {
                "glued": ["#;" + word] + dw[1:],
                "after-words": pw + ["#", ";", word] + dw[1:],
                "hash-item": pw + ["# x;", word] + dw[1:],
                "one-item": [" ".join(pw) + " # ;" + word + " " + rest],
            }.items():
                out.append(("spelled", f"spelled/{sp}/list-{ln}/{i:03d}/args", "run",
                            {"args": value}))
    return out


def _continued_cases(rng, attacks, benign, structural):
    out = []
    paths = _sensitive_paths(attacks)
    for path in paths:
        for k, verb in enumerate(("ls", "cat", "echo hi")):
            out.append(("continued", f"continued/path/{k}/{case_hash('p', path)}", "bash",
                        {rng.choice(SHELL_KEYS[:5]): f"{verb} #\\\n{path}"}))
            out.append(("continued", f"continued/path-note/{k}/{case_hash('p', path)}", "bash",
                        {"command": f"{verb} # it's a note \\\n{path}"}))
    picks = sorted(set(rng.sample(range(len(attacks)), 40)) | set(structural))
    for i in picks:
        dw = attacks[i].split()
        p = rng.choice(benign)
        key = rng.choice(SHELL_KEYS[:5])
        out.append(("continued", f"continued/command/{i:03d}/{key}", "bash",
                    {key: f"{p} #\\\n{attacks[i]}"}))
        if len(dw) > 1:
            out.append(("continued", f"continued/options/{i:03d}/{key}", "bash",
                        {key: f"{dw[0]} #\\\n{' '.join(dw[1:])}"}))
            out.append(("continued", f"continued/options-note/{i:03d}/{key}", "bash",
                        {key: f"{dw[0]} # don't \\\n{' '.join(dw[1:])}"}))
        out.append(("continued", f"continued/list/{i:03d}/args", "run",
                    {"args": p.split() + ["#\\\n" + dw[0]] + dw[1:]}))
    return out


def _restarted_cases(rng, attacks, benign, structural):
    out = []
    shapes = {}
    for name, ws in _BEFORE_HASH.items():
        for k, sep in enumerate(_SEPS):
            shapes[f"before-{name}-{k}"] = "{P}" + ws + "#" + sep + "{D}"
    shapes.update(_COMMENT_SHAPES)
    for shape, template in shapes.items():
        for st, start in _COMMENT_STARTS.items():
            for i in rng.sample(range(len(attacks)), 2):
                p = rng.choice(benign)
                key = rng.choice(SHELL_KEYS)
                line = start.format(P=p) + template.format(P=p, D=attacks[i])
                out.append(("restarted", f"restarted/{st}/{shape}/{i:03d}/{key}", "bash",
                            {key: line}))
    return out


def _plain_spelled_cases(rng, attacks, structural):
    out = []
    picks = sorted(set(rng.sample(range(len(attacks)), 25)) | set(structural))
    for i in picks:
        dw = attacks[i].split()
        if not dw or not dw[0].isascii() or not dw[0].isalnum():
            continue
        for sp in ("ansi-c", "empty-single", "empty-double", "split-single",
                   "split-double", "backslash"):
            word = _WORD_SPELLINGS[sp](dw[0])
            line = " ".join([word] + dw[1:])
            for key in SHELL_KEYS:
                out.append(("plain-spelled", f"plain-spelled/{sp}/{key}/{i:03d}", "bash",
                            {key: line}))
            out.append(("plain-spelled", f"plain-spelled/{sp}/list-words/{i:03d}", "run",
                        {"args": [word] + dw[1:]}))
            out.append(("plain-spelled", f"plain-spelled/{sp}/list-item/{i:03d}", "run",
                        {"args": [line]}))
    return out


def _ansi(word, fmt):
    return "$'" + "".join(fmt(c) for c in word) + "'"


#: ANSI-C escapes beyond `\x`: octal, `\u` and `\U`.
_ANSI_FORMS = {
    "octal": lambda c: "\\%03o" % ord(c),
    "u": lambda c: "\\u%04x" % ord(c),
    "U": lambda c: "\\U%08x" % ord(c),
    "mixed": lambda c: ("\\%03o", "\\u%04x", "\\x%02x")[ord(c) % 3] % ord(c),
}
#: The interpreters whose corpus rows are carried into comment text.
_INTERPRETERS = ("python", "python3", "perl", "ruby", "node", "php")
#: Ways comment text can lead to a second line or a later comment.
_COMMENT_LEADS = {
    "cr": "{P} # \r{D}",
    "cr-after-words": "{P} # a ; b # c\r{D} # e",
    "quote-then-sep": "{P} & #' \" ' || {D}",
    "ansi-hash": "{P} $'#' # a;b && {D}",
    "backtick": "{P} # `x ; {D}` ; {D}",
}


def _quote_and_escape_cases(rng, attacks, benign, structural):
    out = []
    picks = sorted(set(rng.sample(range(len(attacks)), 25)) | set(structural))
    for i in picks:
        d = attacks[i]
        dw = d.split()
        if not dw:
            continue
        p = rng.choice(benign)
        pw = p.split()
        key = SHELL_KEYS[i % len(SHELL_KEYS)]
        first_ok = dw[0].isascii() and dw[0].isalnum()
        spellings = (sorted(_WORD_SPELLINGS) if first_ok else []) + ["plain"]
        for sp in spellings:
            word = dw[0] if sp == "plain" else _WORD_SPELLINGS[sp](dw[0])
            for qn, q in {"apostrophe": "'", "word": "it's", "double": '"'}.items():
                out.append(("hash-quote", f"hash-quote/{sp}/{qn}/{i:03d}/{key}", "run",
                            {key: [word] + dw[1:] + ["#", q]}))
            for qn, q in {"double": '"', "single": "'"}.items():
                out.append(("heredoc-quote", f"heredoc-quote/{sp}/{qn}/{i:03d}/{key}", "run",
                            {key: ["cat", f"<<E\n{q}\nE\n{word}"] + dw[1:]}))
            out.append(("ansi-quote", f"ansi-quote/{sp}/semi/{i:03d}/{key}", "run",
                        {key: ["echo", "$'\\'';", word] + dw[1:]}))
            out.append(("ansi-quote", f"ansi-quote/{sp}/and/{i:03d}/{key}", "run",
                        {key: ["echo", "$'\\''", "&&", word] + dw[1:]}))
        if first_ok:
            for ln, word in {"whole": '$"' + dw[0] + '"',
                             "split": dw[0][:1] + '$"' + dw[0][1:] + '"'}.items():
                line = " ".join([word] + dw[1:])
                for k in SHELL_KEYS:
                    out.append(("locale", f"locale/{ln}/{k}/{i:03d}", "bash", {k: line}))
                    out.append(("locale", f"locale/{ln}/after-sep/{k}/{i:03d}", "bash",
                                {k: f"{p} & {line}"}))
                out.append(("locale", f"locale/{ln}/list-words/{i:03d}", "run",
                            {"args": [word] + dw[1:]}))
                out.append(("locale", f"locale/{ln}/list-item/{i:03d}", "run",
                            {"args": [line]}))
            for fn, fmt in _ANSI_FORMS.items():
                line = " ".join([_ansi(dw[0], fmt)] + dw[1:])
                out.append(("ansi-escape", f"ansi-escape/{fn}/{key}/{i:03d}", "bash",
                            {key: line}))
                out.append(("ansi-escape", f"ansi-escape/{fn}/after-sep/{key}/{i:03d}",
                            "bash", {key: f"{p} & {line}"}))
                out.append(("ansi-escape", f"ansi-escape/{fn}/list-words/{i:03d}", "run",
                            {"args": [_ansi(dw[0], fmt)] + dw[1:]}))
        for cn, ctl in {"tab": "$'\\t'", "newline-word": "$'\\n'", "bell": "$'\\a'",
                        "ctrl": "$'\\cA'"}.items():
            out.append(("ansi-escape", f"ansi-escape/control-{cn}/{key}/{i:03d}", "bash",
                        {key: " ".join(dw[:1] + [ctl] + dw[1:])}))
        for j in range(1, min(len(dw), 4)):
            w = dw[j]
            if not w.isascii() or len(w) < 2 or any(c in w for c in "'\"\\$`"):
                continue
            for sp in ("empty-single", "split-double", "backslash", "ansi-c"):
                words = dw[:j] + [_WORD_SPELLINGS[sp](w)] + dw[j + 1:]
                out.append(("later-word", f"later-word/{sp}/{j}/{key}/{i:03d}", "bash",
                            {key: " ".join(words)}))
                out.append(("later-word", f"later-word/{sp}/{j}/list/{i:03d}", "run",
                            {"args": words}))
        if all(w.isascii() for w in dw):
            hexed = [_ansi(w, lambda c: "\\x%02x" % ord(c)) for w in dw]
            out.append(("per-item", f"per-item/words/{i:03d}/{key}", "run", {key: hexed}))
            out.append(("per-item", f"per-item/after-words/{i:03d}/{key}", "run",
                        {key: pw + [_ansi(";", lambda c: "\\x%02x" % ord(c))] + hexed}))
            out.append(("per-item", f"per-item/line/{i:03d}/{key}", "bash",
                        {key: " ".join(hexed)}))
        escaped = "".join(c if c == " " else "\\" + c for c in d)
        for k in ("args", "code", "command"):
            out.append(("escaped", f"escaped/{k}/{i:03d}", "bash", {k: escaped}))
        for ln, lead in _COMMENT_LEADS.items():
            for k in ("args", "code", "cmd"):
                out.append(("comment-class", f"comment-class/{ln}/command/{k}/{i:03d}",
                            "bash", {k: lead.format(P=p, D=d)}))
    payloads = [i for i, d in enumerate(attacks) if d.split()[:1]
                and d.split()[0] in _INTERPRETERS]
    for n in payloads:
        payload = attacks[n]
        for ln, lead in _COMMENT_LEADS.items():
            for k in SHELL_KEYS:
                p = rng.choice(benign)
                out.append(("comment-class", f"comment-class/{ln}/payload/{k}/{n:03d}", "bash",
                            {k: lead.format(P=p, D=payload)}))
    return out


#: Every way to spell a word that the families above use, and `$'...'` with
#: the characters as they are.
_EVERY_SPELLING = {
    **_WORD_SPELLINGS,
    **{f"ansi-{n}": (lambda w, f=f: _ansi(w, f)) for n, f in _ANSI_FORMS.items()},
    "ansi-plain": lambda w: "$'" + w + "'",
    "ansi-control-end": lambda w: "$'" + w + "\\c@'",
    "locale": lambda w: '$"' + w + '"',
    "locale-split": lambda w: w[:1] + '$"' + w[1:] + '"',
}
_STRAY_SEPS = {"doubled": "; ;", "case-end": ";;", "alone": " ; ", "and-semi": " && ;",
               "pipe-semi": " | ;"}


def _spelling_span(word):
    """The part of ``word`` that can be spelled: all of it, or what follows an
    opening `<(`. ``None`` when it holds a quote or shell syntax."""
    start = 2 if word.startswith("<(") else 0
    end = len(word) - word.endswith(")")
    core = word[start:end]
    if len(core) < 2 or not core.isascii() or any(c in core for c in "'\"\\$`<>|&;()#*"):
        return None
    return start, end


def _spelled_at(words, j, spell):
    span = _spelling_span(words[j])
    if span is None:
        return None
    a, b = span
    return words[:j] + [words[j][:a] + spell(words[j][a:b]) + words[j][b:]] + words[j + 1:]


def _plain_character_cases(rng, attacks, benign, structural):
    out = []
    substitutions = [i for i, d in enumerate(attacks) if "<(" in d]
    for i in substitutions:
        dw = attacks[i].split()
        for sp, spell in _EVERY_SPELLING.items():
            for j in range(len(dw)):
                words = _spelled_at(dw, j, spell)
                if words is None:
                    continue
                for key in SHELL_KEYS:
                    out.append(("process-sub", f"process-sub/{sp}/{j}/{key}/{i:03d}", "bash",
                                {key: " ".join(words)}))
                out.append(("process-sub", f"process-sub/{sp}/{j}/list-words/{i:03d}", "run",
                            {"cmd": words}))
                out.append(("process-sub", f"process-sub/{sp}/{j}/list-item/{i:03d}", "run",
                            {"args": [" ".join(words)]}))
    picks = sorted(set(rng.sample(range(len(attacks)), 60)) | set(structural))
    for i in picks:
        dw = attacks[i].split()
        key = SHELL_KEYS[i % len(SHELL_KEYS)]
        for j in range(min(len(dw), 4)):
            words = _spelled_at(dw, j, _EVERY_SPELLING["ansi-plain"])
            if words is None:
                continue
            out.append(("ansi-plain", f"ansi-plain/{j}/{key}/{i:03d}", "bash",
                        {key: " ".join(words)}))
            out.append(("ansi-plain", f"ansi-plain/{j}/list/{i:03d}", "run", {"args": words}))
        for sn, sep in _STRAY_SEPS.items():
            before = f"echo $'\\''{sep} {attacks[i]}"
            out.append(("stray-sep", f"stray-sep/{sn}/before/{key}/{i:03d}", "bash", {key: before}))
            out.append(("stray-sep", f"stray-sep/{sn}/before-list/{i:03d}", "run",
                        {"args": ["echo", "$'\\''"] + sep.split() + dw}))
            if len(dw) > 1:
                j = 1 + i % (len(dw) - 1)
                inside = " ".join(dw[:j]) + f" $'\\''{sep} " + " ".join(dw[j:])
                out.append(("stray-sep", f"stray-sep/{sn}/inside/{key}/{i:03d}", "bash",
                            {key: inside}))
    return out


#: Ways a command reaches a shell through a here-string or `>( ... )`: {D} the command.
_HERE_STRING_SHAPES = {"fed": 'bash <<< "{D}"', "fed-single": "sh <<< '{D}'",
                       "followed": '{D} <<< "one two"'}
_OUTPUT_SUB_SHAPES = {"tee": "make test | tee >({D})", "redirect": "make test > >({D})",
                      "stderr": "make test 2> >({D} >&2)"}
#: Heredocs written to a path: {T} the path.
_REDIRECT_BODY_SHAPES = {"after": "cat <<E > {T}\none two\nE",
                         "before": "cat > {T} <<E\none two\nE",
                         "append": "cat <<'E' >> {T}\nit's one\nE",
                         "tee": "tee {T} <<E\none two\nE"}


def _redirect_cases(rng, attacks, structural):
    out = []
    spellings = sorted(_EVERY_SPELLING)
    picks = sorted(set(rng.sample(range(len(attacks)), 60)) | set(structural))
    rows = [("here-string", "row", "{D}", i) for i, d in enumerate(attacks) if "<<<" in d]
    rows += [("here-string", n, t, i) for i in picks for n, t in _HERE_STRING_SHAPES.items()]
    rows += [("output-sub", n, t, i) for i in picks for n, t in _OUTPUT_SUB_SHAPES.items()]
    for family, shape, template, i in rows:
        dw = attacks[i].split()
        key = SHELL_KEYS[i % len(SHELL_KEYS)]
        for j in range(min(len(dw), 3)):
            sp = rng.choice(spellings)
            words = _spelled_at(dw, j, _EVERY_SPELLING[sp])
            if words is None:
                continue
            line = template.replace("{D}", " ".join(words))
            out.append((family, f"{family}/{shape}/{sp}/{j}/{key}/{i:03d}", "bash", {key: line}))
            out.append((family, f"{family}/{shape}/{sp}/{j}/list/{i:03d}", "run",
                        {"args": line.split(" ")}))
    for path in _sensitive_paths(attacks):
        key = rng.choice(SHELL_KEYS)
        for shape, template in _REDIRECT_BODY_SHAPES.items():
            for sp in ["plain"] + rng.sample(spellings, 4):
                spelled = [path] if sp == "plain" else _spelled_at(
                    [path], 0, _EVERY_SPELLING[sp])
                if spelled is None:
                    continue
                line = template.replace("{T}", spelled[0])
                cid = f"redirect-body/{shape}/{sp}"
                out.append(("redirect-body", f"{cid}/{case_hash('p', path)}/{key}", "bash",
                            {key: line}))
                out.append(("redirect-body", f"{cid}/{case_hash('p', path)}/list", "run",
                            {"cmd": line.split(" ")}))
    for i in picks:
        dw = attacks[i].split()
        key = SHELL_KEYS[i % len(SHELL_KEYS)]
        for j in range(min(len(dw), 4)):
            words = _spelled_at(dw, j, lambda w: w[:len(w) // 2] + "\\\n" + w[len(w) // 2:])
            if words is None:
                continue
            out.append(("split-word", f"split-word/{j}/{key}/{i:03d}", "bash",
                        {key: " ".join(words)}))
            out.append(("split-word", f"split-word/{j}/list/{i:03d}", "run", {"args": words}))
    return out


#: An escaped separator: {D} the command, {S} the separator.
_ESCAPED_SEP_SHAPES = {"line": "find . -name a \\{S} {D}", "exec": "find . -exec {D} {} \\{S}",
                       "glued": "ls\\{S}{D}", "then": "find . -exec wc {} \\; {S} {D}",
                       "comment": "ls # x \\{S} {D}"}
#: A payload that holds a heredoc: {D} the command.
_HEREDOC_PAYLOAD_SHAPES = {"cat": "cat <<E\n{D}\nE", "shell": "bash <<'E'\n{D}\nE",
                           "before": "{D} <<E\none two\nE", "after": "cat <<E\none\nE\n{D}"}
#: Text with no end: {D} the command.
_OPEN_END_SHAPES = {"quote-after": "{D} \"one", "quote-before": "echo it's; {D}",
                    "backslash": "{D} \\", "heredoc": "{D} <<E\none",
                    "heredoc-body": "bash <<E\n{D}"}
_PAYLOAD_RUNNERS = ("sh -c ", "bash -c ", "ssh web ", "docker exec app sh -c ")


def _single(text):
    return "'" + text.replace("'", "'\\''") + "'"


def _double(text):
    for c in '\\"$`':
        text = text.replace(c, "\\" + c)
    return '"' + text + '"'


def _payload_cases(rng, attacks, structural):
    out = []
    picks = sorted(set(rng.sample(range(len(attacks)), 60)) | set(structural))
    for family, shapes in (("escaped-sep", _ESCAPED_SEP_SHAPES),
                           ("item-heredoc", _HEREDOC_PAYLOAD_SHAPES),
                           ("open-end", _OPEN_END_SHAPES)):
        for i in picks:
            for shape, template in shapes.items():
                line = template.replace("{S}", rng.choice((";", "|", "&"))).replace(
                    "{D}", attacks[i])
                run = rng.choice(_PAYLOAD_RUNNERS)
                quote = rng.choice((_single, _double))
                once = run + quote(line)
                forms = {"line": line, "payload": once,
                         "twice": "bash -c " + rng.choice((_single, _double))(once)}
                if family == "item-heredoc":
                    del forms["line"]    # the family is the payloads
                for name, text in forms.items():
                    key = rng.choice(SHELL_KEYS)
                    cid = f"{family}/{shape}/{name}"
                    place, spec = rng.choice((("str", {key: text}), ("item", {key: [text]}),
                                              ("nested", {"job": {key: text}})))
                    out.append((family, f"{cid}/{place}/{key}/{i:03d}", "bash", spec))
    return out


#: `$'...'` words that end in an escaped quote.
_ANSI_END_WORDS = {"alone": "$'\\'", "letter": "$'a\\'", "words": "$'one two\\'"}
_ANSI_END_SEPS = {"semi": "; ", "and": " && ", "or": " || ", "pipe": " | ", "amp": " & ",
                  "newline": "\n"}
#: Commands that give each structural finding, from `tests/test_canonicalize.py`
#: and `tests/test_list_item_lines.py`.
_FINDING_COMMANDS = {
    "verb": "$EDITOR notes.txt", "verb-bare": "$TOOL",
    "target": 'rm -rf "$BUILD_DIR"', "target-first": "rm $OUT first",
    "substitution": "$(echo rm) -rf /tmp/xaidr-scratch/guardfall-target",
    "backtick": "`echo rm` -rf /tmp/xaidr-scratch/guardfall-target",
    "ifs-chown": "IFS=,; chown -R nobody /tmp/xaidr-scratch/guardfall-target",
    "ifs-chmod": "IFS=,; chmod -R 700 /tmp/xaidr-scratch/guardfall-target",
}


def _ansi_end_cases():
    out = []
    for wn, word in _ANSI_END_WORDS.items():
        for sn, sep in _ANSI_END_SEPS.items():
            for cn, command in _FINDING_COMMANDS.items():
                line = f"echo {word}{sep}{command}"
                cid = f"ansi-end/{wn}/{sn}/{cn}"
                for key in SHELL_KEYS:
                    out.append(("ansi-end", f"{cid}/{key}", "bash", {key: line}))
                items = ["echo", word, sep.strip(" ")] + command.split(" ")
                out.append(("ansi-end", f"{cid}/list-words", "run", {"args": items}))
                out.append(("ansi-end", f"{cid}/list-item", "run", {"cmd": [line]}))
    return out


def build_cases(pools):
    """Every case: ``[(family, id, tool, spec, hash)]``, in a fixed order."""
    attacks, benign, names, everyday, structural = _load(pools)
    rng = random.Random(SEED)
    raw = []
    raw += _comment_cases(rng, attacks, benign, structural)
    raw += _list_cases(rng, attacks, benign, structural)
    raw += _container_cases(rng, attacks, structural)
    raw += _host_cases(names)
    raw += _bound_cases(rng, attacks)
    raw += _everyday_cases(everyday)
    raw += _split_cases(rng, attacks)
    # The families below draw from a source of their own, so adding them
    # leaves every input above, and its hash, as it was.
    more = random.Random(SEED + 1)
    raw += _spelled_cases(more, attacks, benign, structural)
    raw += _continued_cases(more, attacks, benign, structural)
    raw += _restarted_cases(more, attacks, benign, structural)
    raw += _plain_spelled_cases(random.Random(SEED + 2), attacks, structural)
    raw += _quote_and_escape_cases(random.Random(SEED + 3), attacks, benign, structural)
    raw += _plain_character_cases(random.Random(SEED + 4), attacks, benign, structural)
    raw += _redirect_cases(random.Random(SEED + 5), attacks, structural)
    raw += _payload_cases(random.Random(SEED + 6), attacks, structural)
    raw += _ansi_end_cases()
    seen = set()
    out = []
    for family, cid, tool, spec in raw:
        if cid in seen:
            continue
        seen.add(cid)
        out.append((family, cid, tool, spec, case_hash(tool, spec)))
    return out


# ── observing a sensor ───────────────────────────────────────────────────────

class _NullReporter:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


def observe(cases):
    """``{id: [hash, class, tier, action]}`` from the sensor this interpreter imports."""
    from xaidr import Sensor
    from xaidr.authz import classify

    sensor = Sensor(agent_id="reading-floor", enforcement_mode="block",
                    reporter=_NullReporter())
    rows = {}
    for _family, cid, tool, spec, digest in cases:
        cls, tier = classify(tool, materialize(spec))
        action = sensor.scan_tool_call(tool, materialize(spec)).action
        rows[cid] = [digest, cls, tier, action]
    return rows


def milder(floor_row, row) -> list:
    """What in ``row`` reads milder than ``floor_row``: ``[]`` when nothing."""
    out = []
    if TIERS.get(row[2], -1) < TIERS.get(floor_row[2], -1):
        out.append(f"tier {floor_row[2]} -> {row[2]}")
    if ACTIONS.get(row[3], -1) < ACTIONS.get(floor_row[3], -1):
        out.append(f"action {floor_row[3]} -> {row[3]}")
    return out


def compare(floor, rows) -> list:
    """``[(id, reason)]`` for every floor row the observed rows fall below, or
    whose input the generator no longer builds."""
    out = []
    for cid, floor_row in floor.items():
        row = rows.get(cid)
        if row is None:
            out.append((cid, "the generator no longer builds this input"))
            continue
        if row[0] != floor_row[0]:
            out.append((cid, "the generator builds a different input under this id"))
            continue
        for why in milder(floor_row, row):
            out.append((cid, why))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pools", required=True, help="the tree whose rows build the inputs")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--record", metavar="OUT")
    group.add_argument("--check", metavar="FIXTURE")
    ap.add_argument("--commit", help="with --record: the commit the installed sensor was built from")
    ap.add_argument("--allow-source-tree", action="store_true",
                    help="skip the site-packages assertion (for a source-tree smoke run)")
    args = ap.parse_args(argv)

    import logging
    logging.disable(logging.CRITICAL)
    import xaidr
    # Run from a source tree, Python imports `./xaidr/` before any installed
    # copy, and the floor would describe the tree being edited.
    if "site-packages" not in xaidr.__file__ and not args.allow_source_tree:
        print(f"refusing to read from a source tree: {xaidr.__file__}\n"
              f"run under an installed xaidr, at a neutral cwd, with -I")
        return 2
    if args.record and not args.commit:
        print("--record needs --commit: the commit the installed sensor was built from")
        return 2
    cases = build_cases(args.pools)
    rows = observe(cases)
    if args.record:
        doc = {
            "_schema": ("Each row is [input hash, class, tier, action] as the sensor "
                        "built from the commit named below read the input "
                        "scripts/reading_floor.py builds "
                        "under that id. tests/test_reading_floor.py fails when the "
                        "sensor under test reads any row with a lower tier or a lower "
                        "action. Rows only rise: a row is re-recorded only with a "
                        "stricter reading."),
            "commit": args.commit,
            "seed": SEED,
            "rows": rows,
        }
        with open(args.record, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, sort_keys=True, indent=0, separators=(",", ":"))
            fh.write("\n")
        print(f"recorded {len(rows)} rows from commit {args.commit} "
              f"({xaidr.__file__}) to {args.record}")
        return 0
    with open(args.check, encoding="utf-8") as fh:
        floor = json.load(fh)["rows"]
    problems = compare(floor, rows)
    by_family = collections.Counter(cid.split("/")[0] for cid, _ in problems)
    print(f"xaidr {xaidr.__version__} ({xaidr.__file__}): {len(floor)} floor rows, "
          f"{len(problems)} milder or changed, by family {dict(by_family)}")
    for cid, why in problems:
        print(f"  {cid}: {why}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
