"""What makes a call one that could not be read, and what does not.

Two things do: a quote that never closes in a string under ``command``,
``cmd``, ``shell`` or ``script`` at the top level of the call, outside a
comment; and an input past a size bound. Every other reading is derived from
the text (a payload, a line of a list, a nested value, comment text, a decoded
or canonical line): when it cannot be read it gives its class, and no finding
by itself.
"""
import base64

import pytest

from xaidr import Sensor
from xaidr.authz import classify
from xaidr.authz.classifier import SHELL_ARG_KEYS, SHELL_LINE_KEYS, classify_command_findings
from xaidr.scanner import command_parse as CP

OVER = "shell.over_cap"
FIND = r"find . -exec wc -l {} \;"
DOC = "cat <<EOF\nhello\nEOF"


class _Quiet:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="derived-readings", enforcement_mode="block", reporter=_Quiet())


def _single(text):
    return "'" + text.replace("'", "'\\''") + "'"


def _double(text):
    for c in '\\"$`':
        text = text.replace(c, "\\" + c)
    return '"' + text + '"'


def _reasons(line):
    return {r for seg in CP.parse_command(line) for r in seg.degraded_reasons}


def _allowed(sensor, args, why):
    r = sensor.scan_tool_call("run", args)
    assert r.action == "allowed" and not r.rules, (
        f"{args!r} is answered {r.action} {sorted(r.rules)}: {why}")


# ── an escaped separator is text ─────────────────────────────────────────────

@pytest.mark.parametrize("quote", [_single, _double], ids=["single", "double"])
@pytest.mark.parametrize("runner", ["sh -c ", "bash -c ", "eval ", "ssh web ",
                                    "docker exec app sh -c "])
@pytest.mark.parametrize("sep", [";", "|", "&"])
def test_a_payload_that_ends_in_an_escaped_separator_is_read_whole(sensor, runner, quote, sep):
    line = f"find . -exec wc -l {{}} \\{sep}"
    for depth in range(1, 4):
        line = runner + quote(line)
        assert not _reasons(line), (
            f"{depth} payloads deep {line!r} is read with reasons {_reasons(line)}: "
            "the escaped separator is taken off and the backslash is left with nothing after it")
        for key in SHELL_ARG_KEYS:
            for args in ({key: line}, {key: [line]}, {"job": {key: line}}):
                _allowed(sensor, args, "an escaped separator in a payload blocks an ordinary call")


@pytest.mark.parametrize("token,kept", [
    ("a;", "a"), ("a;;", "a"), (r"a\;", r"a\;"), (r"a\\;", r"a\\"), (r"a\\\;", r"a\\\;"),
    (r"a\;;", r"a\;"), (";", ""), ("a", "a")])
def test_the_separators_a_word_ends_in_are_dropped_and_an_escaped_one_is_kept(token, kept):
    assert CP._without_separators(token) == kept


def test_an_escaped_separator_does_not_split_comment_text():
    def parts(line):
        return len(CP.parse_command(line))
    assert parts(r"ls # a \; b") == 1, "an escaped separator in a comment starts a command"
    assert parts(r"ls # a \\; b") == 2, "an escaped backslash does not escape the separator"
    assert parts("ls # a ; b") == 2


# ── each derived reading, by the reason it cannot be read ────────────────────

ENCODED = "powershell -EncodedCommand " + base64.b64encode(b"\xff\xff\xff").decode()

DERIVED = [
    ("quote in a payload", {"cmd": "sh -c 'echo \"one'"}),
    ("backslash that ends a payload", {"cmd": "sh -c 'make build \\'"}),
    ("heredoc with no end in a payload", {"cmd": "sh -c 'cat <<EOF\nhello'"}),
    ("quote in a payload of a payload", {"cmd": "bash -c \"sh -c 'echo \\\"one'\""}),
    ("quote in a heredoc body", {"cmd": "bash <<EOF\necho it's here\nEOF"}),
    ("encoded payload that does not decode", {"cmd": ENCODED}),
    ("quote in comment text", {"cmd": "ls # it's here"}),
    ("quote in the whole text", {"cmd": "make build # don't keep it"}),
    ("quote in a list's line", {"cmd": ["echo", "it's", "here"]}),
    ("quote in an item", {"cmd": ["echo it's here"]}),
    ("heredoc in an item's payload", {"cmd": ["bash -c '" + DOC + "'"]}),
    ("heredoc in an item's payload under args", {"args": ["ssh web '" + DOC + "'"]}),
    ("heredoc in an item's nested payload", {"args": ["docker exec app sh -c '" + DOC + "'"]}),
    ("heredoc body split on spaces", {"cmd": ["cat", "<<EOF\nhello", "world\nEOF"]}),
    ("backslash that ends a list", {"cmd": ["make", "build", "\\"]}),
    ("quote in a list in a list", {"cmd": [["echo", "it's", "here"]]}),
    ("quote under args", {"args": "echo it's here"}),
    ("quote under code", {"code": "echo it's here"}),
    ("quote under a nested key", {"job": {"cmd": "echo it's here"}}),
    ("quote in a list of steps", {"steps": [{"cmd": "echo it's here"}]}),
    ("heredoc with no end under a nested key", {"job": {"cmd": "cat <<EOF\nhello"}}),
    ("backslash that ends the line", {"cmd": "make build \\"}),
    ("heredoc with no end", {"cmd": "cat <<EOF\nhello"}),
]


@pytest.mark.parametrize("label,args", DERIVED, ids=[d[0].replace(" ", "-") for d in DERIVED])
def test_a_derived_reading_that_cannot_be_read_is_no_finding_by_itself(sensor, label, args):
    _allowed(sensor, args, f"{label}: a reading derived from the text blocks the call by itself")
    assert classify("run", args)[1] != "critical", (label, classify("run", args))


def test_a_canonical_line_that_cannot_be_read_is_no_finding_by_itself(sensor):
    from xaidr.authz.classifier import ReadingLine, read_as
    line = read_as("echo ok", "echo it's here")
    assert isinstance(line, ReadingLine) and not line.written
    assert "quote" in _reasons(line) and not classify_command_findings(line)
    past = read_as("echo ok", "; ".join(["true"] * (CP._MAX_SEGMENTS + 1)))
    assert "segments" in _reasons(past) and not classify_command_findings(past), (
        "a rewritten line past a bound counts as an input past a bound")


def test_a_derived_reading_that_cannot_be_read_still_gives_its_class():
    assert classify("run", {"cmd": "cat <<EOF\nhello"}) == ("read", "low")
    assert classify("run", {"job": {"cmd": "sudo ls 'one"}}) == (
        "escalate", "high")


# ── the two things that do ───────────────────────────────────────────────────

@pytest.mark.parametrize("key", sorted(SHELL_LINE_KEYS))
@pytest.mark.parametrize("line", ["echo it's here", 'echo "one', "ls; echo 'one\\"])
def test_an_open_quote_in_a_string_as_given_could_not_be_read(sensor, key, line):
    r = sensor.scan_tool_call("run", {key: line})
    assert r.action == "blocked" and OVER in r.rules, (
        f"{key}={line!r} is answered {r.action} {sorted(r.rules)}: the shell cannot run it, "
        "and what it holds is not known")


@pytest.mark.parametrize("make", [
    lambda: "; ".join(["true"] * (CP._MAX_SEGMENTS + 1)),
    lambda: "echo" + " a" * CP._MAX_TOKENS_PER_SEGMENT,
    lambda: "cat > notes.txt <<'E'\n" + "line\n" * (CP._MAX_HEREDOC_LINES + 1) + "E\n",
], ids=["segments", "tokens", "heredoc-lines"])
def test_an_input_past_a_bound_could_not_be_read_wherever_it_is(sensor, make):
    line = make()
    for args in ({"cmd": line}, {"args": line}, {"cmd": ["bash", "-c", _single(line)]},
                 {"job": {"cmd": line}}, {"cmd": "bash -c " + _single(line)}):
        r = sensor.scan_tool_call("run", args)
        assert r.action == "blocked" and OVER in r.rules, (
            f"{str(args)[:60]}...: a line past a size bound is answered {r.action}, so what "
            "is past the bound runs unread")
