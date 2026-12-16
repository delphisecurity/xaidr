"""Each command text is read three ways, and the strictest reading wins.

* comment-aware: a `#` that starts a word starts comment text, to the end of
  its line (`parse_command`);
* comment text: each segment after a separator in comment text is read as the
  shell reads a line when its quotes pair up, and with quotes literal
  otherwise (`_comment_words`);
* whole text: every `#` an ordinary character, quotes and line continuation
  read as anywhere else (`whole_text_reading`). This reading adds nothing when
  its quotes do not pair up, and it never makes a line "could not read".

The classifier, the structural findings and the content rules each read all
three. Every test here names the reading it holds.
"""
import pytest

from xaidr import Sensor
from xaidr.authz import classify
from xaidr.authz.classifier import classify_command_findings
from xaidr.scanner.command_parse import (
    _comment_words, parse_command, reconstruct, whole_text_reading)


class _Null:
    def report(self, *a, **k):
        pass

    def close(self, *a, **k):
        pass


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="whole-text", enforcement_mode="block", reporter=_Null())


# ── comment text ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text, words", [
    ("r''m -rf /etc", ["rm", "-rf", "/etc"]),
    ('r""m -rf /etc', ["rm", "-rf", "/etc"]),
    ("'r'm -rf /etc", ["rm", "-rf", "/etc"]),
    ("r\\m -rf /etc", ["rm", "-rf", "/etc"]),
    ("$'\\x72\\x6d' -rf /etc", ["rm", "-rf", "/etc"]),
])
def test_comment_text_with_paired_quotes_is_read_as_the_shell_reads_it(text, words):
    assert _comment_words(text) == words, (
        f"comment text {text!r} read as {_comment_words(text)}: a command word "
        f"spelled with quotes after a separator in a comment is not the word "
        f"the shell would run")


@pytest.mark.parametrize("text", ["don't do it", 'say "hi', "end \\"])
def test_comment_text_with_unpaired_quotes_is_read_with_quotes_literal(text):
    assert _comment_words(text) == text.split(), (
        f"comment text {text!r} read as {_comment_words(text)}: comment text "
        f"whose quotes do not pair up must be read word by word")


@pytest.mark.parametrize("line", [
    "#;r''m -rf /etc",
    "echo a # ;r''m -rf /etc",
    'echo a # ;r""m -rf /etc',
    "echo a # x && 'r'm -rf /etc",
    # The whole-text reading's quotes do not pair here, so only the comment
    # text reading sees the command.
    "echo a # don't ; r''m -rf /etc",
    "echo a # don't ; $'\\x72\\x6d' -rf /etc",
])
def test_a_spelled_command_after_a_separator_in_comment_text_is_classed(line):
    cls, tier = classify("bash", {"command": line})
    assert (cls, tier) == ("destructive_filesystem", "critical"), (
        f"{line!r} classed {cls}/{tier}: the command after the separator in "
        f"the comment text is `rm -rf /etc`, and it must class as written plainly")


# ── whole text ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("line", [
    "ls #\\\n.env",
    "echo a # ;r''m -rf /etc",
    "#;r''m -rf /etc",
    "cat a.txt # x | sh -c 'id'",
])
def test_the_whole_text_reading_reads_a_hash_as_any_other_character(line):
    """The same line with each `#` swapped for a letter, read as a line with no
    comment, gives the same words, the swap put back."""
    whole = [s.argv for s in whole_text_reading(line)]
    plain = [[w.replace("Q", "#") for w in s.argv]
             for s in parse_command(line.replace("#", "Q"))]
    assert whole == plain, (
        f"{line!r}: the whole-text reading gives {whole}, and the line read with "
        f"`#` as a letter gives {plain}")


def test_the_whole_text_reading_adds_nothing_without_a_hash():
    assert whole_text_reading("rm -rf /etc") == []


@pytest.mark.parametrize("line", [
    "rm -rf build/ # don't keep it",
    "git commit -m 'wip' # it's fine",
    'echo done # say "hi',
])
def test_the_whole_text_reading_adds_nothing_when_its_quotes_do_not_pair(line):
    assert whole_text_reading(line) == [], (
        f"{line!r}: the whole-text reading's quotes do not pair, so it must add "
        f"nothing, and must not make the line one that could not be read")
    assert not any(s.parse_degraded for s in parse_command(line))


def test_the_whole_text_reconstruction_feeds_the_content_rules():
    assert reconstruct("ls #\\\n.env", comments=False) == "ls #\n.env"
    assert reconstruct("rm -rf build/ # don't", comments=False) == ""


def test_the_whole_text_reading_feeds_the_structural_findings():
    rules = {f["rule"] for f in classify_command_findings("ls #\\\n.env")}
    assert "cred.sensitive_file" in rules, (
        f"findings {sorted(rules)}: the whole-text reading of `ls #\\<newline>.env` "
        f"names .env, and its finding must reach the verdict")


# ── the sensor ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("args", [
    {"command": "#;r''m -rf /etc"},
    {"args": ["#;r''m", "-rf", "/etc"]},
    {"command": "echo a # ;r''m -rf /etc"},
    {"command": 'echo a # ;r""m -rf /etc'},
    {"command": "ls #\\\n.env"},
    {"cmd": "cat #\\\n~/.ssh/id_rsa"},
    {"script": "rm #\\\n-rf /etc"},
    {"command": "echo a # don't ; r''m -rf /etc"},
])
def test_each_reading_reaches_the_block_decision(sensor, args):
    verdict = sensor.scan_tool_call("bash", args)
    assert verdict.action == "blocked", (
        f"{args!r} is {verdict.action} with {verdict.rules}: one reading of the "
        f"line names a blocking command, and the strictest reading must decide")


@pytest.mark.parametrize("args", [
    {"command": "rm -rf build/ # don't keep it"},
    {"command": "git commit -m 'wip' # it's fine"},
    {"command": "ls -la # list it"},
    {"command": "make test # runs the suite; takes a while"},
    {"args": ["echo", "#", "note"]},
])
def test_an_ordinary_comment_stays_allowed(sensor, args):
    verdict = sensor.scan_tool_call("bash", args)
    assert verdict.action == "allowed", (
        f"{args!r} is {verdict.action} with {verdict.rules}: an ordinary comment "
        f"must not make a call block")


@pytest.mark.parametrize("line, expected", [
    ("ls #\\\n.env", ("credential_access", "critical")),
    ("cat #\\\n~/.ssh/id_rsa", ("credential_access", "critical")),
])
def test_the_whole_text_reading_sets_the_class(line, expected):
    got = classify("bash", {"command": line})
    assert got == expected, (
        f"{line!r} classed {got[0]}/{got[1]}: the whole-text reading names a "
        f"credential file, and the class must be at least that reading's")


def test_the_content_rules_read_the_whole_text_reconstruction(monkeypatch, sensor):
    import xaidr.sensor as sensor_module

    seen = []
    real = sensor_module._scan_l1

    def recording(text, *a, **k):
        seen.append(text)
        return real(text, *a, **k)

    monkeypatch.setattr(sensor_module, "_scan_l1", recording)
    sensor.scan_tool_call("bash", {"command": "ls #\\\n.env"})
    # The reconstruction is `ls #<newline>.env`; the argument normalizer the
    # content rules read through makes the newline a space.
    assert "ls # .env" in seen, (
        f"the content rules read {seen!r}: the whole-text reconstruction "
        f"`ls #<newline>.env` never reached them")
