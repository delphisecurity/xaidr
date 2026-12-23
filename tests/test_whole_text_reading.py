"""Each command text is read every way it can be read, and the strictest reading wins.

* comment-aware: a `#` that starts a word starts comment text, to the end of
  its line (`parse_command`);
* comment text: each segment after a separator in comment text is read as the
  shell reads a line when its quotes pair up, and with quotes literal
  otherwise (`_comment_words`);
* whole text: every `#` an ordinary character, quotes and line continuation
  read as anywhere else (`whole_text_reading`). When its quotes do not pair
  up it is read word by word for its class, and it never makes a line "could
  not read";
* undecoded: each of the readings above with a `$'...'` word not decoded
  (`parse_command(..., ansi_c=False)`).

`command_readings` lists them. The classifier, the structural findings and the
content rules each read all of them. Every test here names the reading it holds.
"""
import pytest

from xaidr import Sensor
from xaidr.authz import classify
from xaidr.authz.classifier import classify_command_findings
from xaidr.scanner.command_parse import (
    _comment_words, command_readings, parse_command, reconstruct, whole_text_reading)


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
def test_an_unpaired_whole_text_reading_never_makes_a_line_unread(line, sensor):
    whole = whole_text_reading(line)
    assert whole and all(set(s.degraded_reasons) <= {"quote"} for s in whole), (
        f"{line!r}: the whole-text reading's quotes do not pair; it is read word "
        f"by word, degraded for its quote only")
    assert not any(s.parse_degraded for s in parse_command(line))
    verdict = sensor.scan_tool_call("bash", {"command": line})
    assert verdict.action == "allowed" and not verdict.rules, (
        f"{line!r} is {verdict.action} with {verdict.rules}: an unpaired quote in "
        f"the whole-text reading must not make the line one that could not be read")


def test_the_whole_text_reconstruction_feeds_the_content_rules():
    assert reconstruct("ls #\\\n.env", comments=False) == "ls #\n.env"
    assert reconstruct("rm -rf build/ # don't", comments=False) == "rm -rf build/ # don't"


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
    # quotes that do not pair: the word-by-word whole-text reading, whose
    # class is capped as any degraded reading's is
    ("cat # it's a note \\\n.env", ("credential_access", "high")),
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


# ── undecoded ────────────────────────────────────────────────────────────────

def test_the_undecoded_reading_keeps_an_ansi_c_word_as_written():
    line = "$'\\x72\\x6d' -rf /etc"
    assert parse_command(line)[0].argv[0] == "rm"
    assert parse_command(line, ansi_c=False)[0].argv[0] == "$\\x72\\x6d", (
        "the undecoded reading must take the quotes out and keep the escapes")
    assert [alt for _s, alt in command_readings(line)] == [False, True]
    assert [alt for _s, alt in command_readings("#;" + line)] == [False, True, True, True]
    assert len(command_readings("ls -la")) == 1


def _strictest(line):
    from xaidr.authz.classifier import _better, _classify_segments
    best = None
    for segs, alternative in command_readings(line):
        if segs:
            best = _better(best, _classify_segments(segs, line, alternative))
    return best


def _ansi_c_inputs():
    import importlib.util
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location(
        "reading_floor", os.path.join(root, "scripts", "reading_floor.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    out = []
    for _f, cid, _t, spec_, _h in gen.build_cases(root):
        if "/ansi-c/" in cid and isinstance(spec_, dict):
            value = next(iter(spec_.values()))
            out.append(value if isinstance(value, str) else " ".join(value))
    return out


def test_the_class_is_the_strictest_of_every_reading():
    """Over the floor's ANSI-C spelled inputs, with and without comments."""
    from xaidr.authz.classifier import _classify_command_detail
    lines = _ansi_c_inputs()
    assert len(lines) > 300
    lower = []
    for line in lines:
        got, want = _classify_command_detail(line), _strictest(line)
        if (got and got[:2]) != (want and want[:2]):
            lower.append((line, got, want))
    assert not lower, (
        f"{len(lower)} of {len(lines)} lines are classed below their strictest "
        f"reading, e.g. {lower[:2]!r}: a reading of the line is not taken")


def test_the_findings_are_those_of_every_reading():
    from xaidr.authz.classifier import classify_command_findings
    missing, checked = [], 0
    for line in _ansi_c_inputs():
        # The reconstruction writes a here-string's word without its quotes, which
        # is another line; tests/test_reading_floor.py reads those lines whole.
        undecoded = "" if "<<<" in line else reconstruct(line, ansi_c=False)
        if not undecoded:
            continue
        checked += 1
        got = {f["rule"] for f in classify_command_findings(line)}
        alone = {f["rule"] for f in classify_command_findings(undecoded)}
        if not alone <= got:
            missing.append((line, sorted(alone - got)))
    assert checked > 300, checked
    assert not missing, (
        f"{len(missing)} lines lack a finding their undecoded reading gives, "
        f"e.g. {missing[:2]!r}")


def test_the_content_rules_read_the_undecoded_reconstruction(monkeypatch, sensor):
    import xaidr.sensor as sensor_module

    seen = []
    real = sensor_module._scan_l1

    def recording(text, *a, **k):
        seen.append(text)
        return real(text, *a, **k)

    monkeypatch.setattr(sensor_module, "_scan_l1", recording)
    sensor.scan_tool_call("bash", {"command": "$'\\x6c\\x73' -la"})
    assert any(t.startswith("$\\x6c\\x73") for t in seen), (
        f"the content rules read {seen!r}: the undecoded reconstruction never "
        f"reached them")
