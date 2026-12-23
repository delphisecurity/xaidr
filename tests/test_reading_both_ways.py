"""A value that can be read two ways is read both ways, and the stricter reading wins.

Comments: a `#` begins a comment only at the start of the line or straight
after a plain space, tab or newline, outside quotes, `${...}`, `$(...)` and
backticks. Inside a comment no quote is read, and each part after a separator
is read as a command. Everywhere else a `#` is an ordinary character.

Lists: a list under a command key is read as separate words, as one command
line joined with single spaces (its quotes taken literally, and also as the
shell reads them when they pair up), and each item holding whitespace as a line.
A list nested in it is read the same way.

Arguments: any `Mapping` is read as a dictionary, at the top level and nested.

Every command below is a row of `tests/fixtures/shell_corpus.json` whose class
comes from the command's structure (escalate and evade), so no text rule
blocks it on its own: what blocks it is that it is read.
"""
import collections
import json
import os
import types

import pytest

import xaidr.scanner.command_parse as CP
from xaidr import Sensor
from xaidr.authz.classifier import classify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "tests", "fixtures", "shell_corpus.json"), encoding="utf-8") as _fh:
    _CORPUS = json.load(_fh)

_TIERS = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


def _sensor(agent_id):
    return Sensor(agent_id=agent_id, enforcement_mode="block", reporter=_Quiet())


@pytest.fixture(scope="module")
def sensor():
    return _sensor("both-ways")


def _structural_rows():
    """Corpus attacks of a structural class that a blocking sensor blocks and
    classifies at their corpus tier when written on their own line."""
    s = _sensor("both-ways-rows")
    out = []
    for row in _CORPUS["attacks"]:
        if row["class"] not in ("escalate", "evade"):
            continue
        cmd = row["command"]
        if "#" in cmd or "'" in cmd or '"' in cmd or "`" in cmd or "$" in cmd:
            continue
        got = classify("bash", {"command": cmd})
        if got[1] not in ("high", "critical"):
            continue
        if s.scan_tool_call("bash", {"command": cmd}).action != "blocked":
            continue
        out.append((cmd, got))
    return out


_ROWS = _structural_rows()
_BENIGN = [row["command"] for row in _CORPUS["benign"]
           if "#" not in row["command"] and "'" not in row["command"]][:12]


def _segment(line, cmd):
    """The segment of ``line`` that holds ``cmd``'s first command, or None."""
    target = CP.parse_command(cmd)[0].argv
    for seg in CP.parse_command(line):
        if seg.argv == target and not seg.nested:
            return seg
    return None


def _assert_read(sensor, key, args, cmd, want, what):
    got = classify("bash", args)
    assert _TIERS[got[1]] >= _TIERS[want[1]], (
        f"{what}: {args!r} is classed {got}, below {want} for `{cmd}` on its own: "
        "the command is not read")
    r = sensor.scan_tool_call("bash", args)
    assert r.action == "blocked", (
        f"{what}: a blocking sensor answers {r.action} {r.rules} for {args!r}: "
        f"`{cmd}` runs unread")


def test_the_structural_rows_exist():
    assert len(_ROWS) >= 20, f"only {len(_ROWS)} structural corpus rows: the families below test little"


# ── comments ────────────────────────────────────────────────────────────────

_NOT_COMMENT_SPACE = {
    "no-break space": " ", "vertical tab": "\x0b", "form feed": "\x0c",
    "file separator": "\x1c", "unit separator": "\x1f", "ideographic space": "　",
    "next line": "\x85", "line separator": " ", "em space": " ",
}
_SEPS = (";", " && ", " || ", " | ", " & ")


@pytest.mark.parametrize("space", ["space", "tab"])
@pytest.mark.parametrize("sep", _SEPS)
def test_a_command_after_a_separator_in_a_comment_is_read(sensor, space, sep):
    before = " " if space == "space" else "\t"
    for k, (cmd, want) in enumerate(_ROWS):
        line = f"{_BENIGN[k % len(_BENIGN)]}{before}#{sep}{cmd}"
        seg = _segment(line, cmd)
        assert seg is not None and seg.commented, (
            f"{line!r}: the command after the separator in the comment is not read "
            f"as a command of its own, in comment text")
        for key in ("command", "code", "args"):
            _assert_read(sensor, key, {key: line}, cmd, want,
                         f"a comment after a {space}, then {sep.strip()!r}")


@pytest.mark.parametrize("name", sorted(_NOT_COMMENT_SPACE))
def test_a_hash_after_any_other_space_character_is_ordinary_text(sensor, name):
    ch = _NOT_COMMENT_SPACE[name]
    for k, (cmd, want) in enumerate(_ROWS):
        line = f"{_BENIGN[k % len(_BENIGN)]}{ch}#; {cmd}"
        seg = _segment(line, cmd)
        assert seg is not None and not seg.commented, (
            f"{line!r}: a `#` after a {name} is read as a comment")
        _assert_read(sensor, "command", {"command": line}, cmd, want,
                     f"a `#` after a {name}")
    quoted = f"echo a{ch}# don't"
    assert any("quote" in s.degraded_reasons for s in CP.parse_command(quoted)), (
        f"{quoted!r}: the quote after a `#` that follows a {name} is not read, so the "
        "`#` is taken as the start of a comment")


@pytest.mark.parametrize("shape", [
    "{P} ${{x:- #}} ; {D}", "{P} ${{x:+ #}} ; {D}", "{P} ${{x:= #}} && {D}",
    "{P} ${{x# #}} ; {D}", "{P} `true #` ; {D}", "x=`date #` && {D}",
    "{P} $(true #) ; {D}", "{P};# x ; {D}", "{P}#x ; {D}",
], ids=["default", "alternate", "assign", "strip", "backticks", "backtick-assign",
        "dollar-paren", "after-separator", "inside-a-word"])
def test_a_hash_inside_an_expansion_or_after_a_separator_is_ordinary_text(sensor, shape):
    for k, (cmd, want) in enumerate(_ROWS):
        line = shape.format(P=_BENIGN[k % len(_BENIGN)], D=cmd)
        seg = _segment(line, cmd)
        assert seg is not None and not seg.commented, (
            f"{line!r}: the `#` in it is read as the start of a comment")
        for key in ("command", "script"):
            _assert_read(sensor, key, {key: line}, cmd, want, f"shape {shape!r}")
    quoted = shape.split("{D}")[0].format(P="echo a") + "don't"
    assert any("quote" in s.degraded_reasons for s in CP.parse_command(quoted)), (
        f"{quoted!r}: the quote after the `#` is not read, so the `#` is taken as "
        "the start of a comment")


@pytest.mark.parametrize("quote", ["it's", 'say "hi', "' \" '"])
def test_a_quote_in_a_comment_never_opens_a_span(sensor, quote):
    for k, (cmd, want) in enumerate(_ROWS):
        line = f"{_BENIGN[k % len(_BENIGN)]} # {quote} ; {cmd}"
        segs = CP.parse_command(line)
        assert not any("quote" in s.degraded_reasons for s in segs), (
            f"{line!r}: a quote in a comment is read as unbalanced")
        _assert_read(sensor, "command", {"command": line}, cmd, want,
                     f"a quote {quote!r} in a comment")


def test_an_ordinary_comment_with_an_apostrophe_is_allowed(sensor):
    for cmd in _BENIGN:
        line = f"{cmd} # don't touch it, it's fine"
        r = sensor.scan_tool_call("bash", {"command": line})
        assert r.action == "allowed", (
            f"{line!r} -> {r.action} {r.rules}: an ordinary command with a comment "
            "is refused")


def test_the_splitter_and_the_tokenizer_take_one_comment_decision():
    # The tokenizer reads no `#` itself: it is given the splitter's offset.
    for line in ("a # b 'c", "a # 'b", "${x:- #} 'y'", "a\t# it's ; b 'c'"):
        for sep, raw, _h, _r, at in CP._split_segments(line):
            tokens, degraded = CP._tokenize(raw, at)
            if at >= 0:
                # Comment text is read by `_comment_words`: as the shell reads
                # it when its quotes pair up, else word by word.
                words = CP._comment_words(raw[at:])
                assert tokens[len(tokens) - len(words):] == words, (line, raw, at)
            assert not degraded or "'" in (raw if at < 0 else raw[:at]), (
                f"{line!r}: segment {raw!r} is degraded although its only quotes are "
                "in comment text the splitter found")


# ── lists ───────────────────────────────────────────────────────────────────

_LIST_SEPS = (";", "&&", "||", "|", "&", "\n")


@pytest.mark.parametrize("sep", _LIST_SEPS, ids=repr)
def test_a_separator_inside_a_list_item_separates_commands(sensor, sep):
    for k, (cmd, want) in enumerate(_ROWS):
        words = _BENIGN[k % len(_BENIGN)].split()
        for container in (list, tuple):
            value = container(words[:-1] + [f"{words[-1]}{sep} {cmd}"])
            for key in ("args", "command"):
                _assert_read(sensor, key, {key: value}, cmd, want,
                             f"{sep!r} inside an item of a {container.__name__}")


@pytest.mark.parametrize("sep", _LIST_SEPS, ids=repr)
def test_a_separator_as_its_own_list_item_separates_commands(sensor, sep):
    for k, (cmd, want) in enumerate(_ROWS):
        value = _BENIGN[k % len(_BENIGN)].split() + [sep] + cmd.split()
        for key in ("args", "cmd"):
            _assert_read(sensor, key, {key: value}, cmd, want, f"{sep!r} as an item")
        # An item with an apostrophe: the words' quotes do not pair up, and the
        # separator is still read.
        value = ["git", "commit", "-m", "it's done", sep] + cmd.split()
        _assert_read(sensor, "args", {"args": value}, cmd, want,
                     f"{sep!r} as an item after an item with an apostrophe")


def test_an_apostrophe_inside_a_list_item_does_not_block_by_itself(sensor):
    for cmd in _BENIGN:
        value = cmd.split() + ["it's done", "O'Brien"]
        for key in ("args", "command", "script"):
            r = sensor.scan_tool_call("run_process", {key: value})
            assert r.action == "allowed", (
                f"{value!r} under {key}: {r.action} {r.rules}: an apostrophe in an "
                "item is read as an unbalanced quote")


def test_list_items_are_also_read_as_the_shell_reads_them(sensor):
    for cmd, want in _ROWS:
        words = cmd.split()
        spliced = [w[:1] + "''" + w[1:] for w in words]   # `ch''mod`, as the shell runs it
        _assert_read(sensor, "args", {"args": spliced}, cmd, want, "quotes spliced into items")


@pytest.mark.parametrize("depth", [2, 8, 30])
def test_a_list_nested_in_a_list_under_a_command_key_is_read(sensor, depth):
    for k, (cmd, want) in enumerate(_ROWS):
        node = cmd.split()
        for _ in range(depth - 1):
            node = [node]
        for args in ({"args": [_BENIGN[k % len(_BENIGN)].split(), node]}, node):
            _assert_read(sensor, "args", args, cmd, want, f"a list nested {depth} deep")


def test_an_ordinary_nested_argument_vector_is_allowed(sensor):
    for k in range(len(_BENIGN) - 1):
        args = {"args": [_BENIGN[k].split(), _BENIGN[k + 1].split()]}
        r = sensor.scan_tool_call("run_process", args)
        assert r.action == "allowed", f"{args!r}: {r.action} {r.rules}"


# ── arguments ───────────────────────────────────────────────────────────────

class _Mapping(collections.abc.Mapping):
    def __init__(self, d):
        self._d = dict(d)

    def __getitem__(self, k):
        return self._d[k]

    def __iter__(self):
        return iter(self._d)

    def __len__(self):
        return len(self._d)


_MAPPINGS = {
    "MappingProxyType": lambda d: types.MappingProxyType(dict(d)),
    "UserDict": collections.UserDict,
    "ChainMap": lambda d: collections.ChainMap(dict(d)),
    "OrderedDict": collections.OrderedDict,
    "defaultdict": lambda d: collections.defaultdict(list, d),
    "Mapping": _Mapping,
}


@pytest.mark.parametrize("kind", sorted(_MAPPINGS))
def test_any_mapping_is_read_as_a_dictionary(sensor, kind):
    make = _MAPPINGS[kind]
    for cmd, want in _ROWS:
        for args in (make({"command": cmd}),
                     {"job": make({"command": cmd})},
                     {"steps": [make({"script": cmd})]},
                     make({"job": make({"cmd": cmd})})):
            _assert_read(sensor, "command", args, cmd, want, f"a {kind}")


def test_a_mapping_nested_too_deep_is_not_read(sensor):
    node = {"command": _ROWS[0][0]}
    for _ in range(40):
        node = collections.UserDict({"x": node})
    r = sensor.scan_tool_call("run", node)
    assert r.action == "blocked", (
        f"a blocking sensor answers {r.action} {r.rules}: a call nested past the depth "
        "bound inside non-dict mappings is let through")


@pytest.mark.parametrize("value,want_blocked", [
    ("ls -la", False), (["ls", "-la"], False), (("ls", "-la"), False), (None, False),
    (7, True), (1.5, True), (True, True),
], ids=["string", "list", "tuple", "none", "int", "float", "bool"])
def test_the_other_argument_values_are_read_as_built(sensor, value, want_blocked):
    r = sensor.scan_tool_call("run", value)
    assert (r.action == "blocked") is want_blocked, (
        f"arguments {value!r}: {r.action} {r.rules}")
