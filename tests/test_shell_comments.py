"""A `#` at the start of the line or straight after a plain space, tab or
newline begins a comment that runs to the end of its line.

The shell does not read quotes inside a comment, so a quote there is not an
unbalanced quote. The comment's text is still read: its words are words of its
segment, and each part after a separator is read as a command. It ends at the
end of its line: the next line is a command of its own, even when the comment
ends in a backslash. A `#` inside a word, inside quotes, after any other
character, or inside `${...}`, `$(...)` or backticks does not begin a comment.
"""
import pytest

import xaidr.scanner.command_parse as CP
from xaidr import Sensor
from xaidr.authz.classifier import classify


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="shell-comments", enforcement_mode="block")


def _reasons(line):
    return sorted({r for s in CP.parse_command(line) for r in s.degraded_reasons})


def test_a_quote_in_a_comment_is_not_an_unbalanced_quote(sensor):
    line = "rm -rf build/ # don't keep it"
    assert _reasons(line) == [], (
        f"{line!r} is read with reasons {_reasons(line)}: a quote in a comment is "
        "taken as an unbalanced one and a blocking sensor refuses an ordinary command")
    r = sensor.scan_tool_call("bash", {"command": line})
    assert r.action == "allowed" and "shell.over_cap" not in r.rules, (r.action, r.rules)


@pytest.mark.parametrize("line", [
    "echo hi # don't worry\nrm -rf /etc",
    "# it's a note\nrm -rf /etc",
    "echo hi # it's fine \\\nrm -rf /etc",
], ids=["comment-then-command", "comment-line-then-command", "trailing-backslash"])
def test_a_command_on_the_line_after_a_comment_keeps_its_class(sensor, line):
    assert classify("bash", {"command": line}) == ("destructive_filesystem", "critical"), (
        f"{line!r} is classed {classify('bash', {'command': line})}: the command on the "
        "line after a comment with a quote is not read as a command of its own")
    r = sensor.scan_tool_call("bash", {"command": line})
    assert r.action == "blocked" and "destroy.sensitive_path" in r.rules, (
        f"a blocking sensor answers {r.action} {r.rules}: the destructive command after "
        "the comment carries no finding of its own")


def test_a_comment_ends_at_its_line_and_its_text_is_still_read(sensor):
    segs = CP.parse_command("rm -rf build/ # ; rm -rf /")
    assert [s.argv for s in segs] == [["rm", "-rf", "build/", "#"], ["rm", "-rf", "/"]], (
        f"{[(s.name, s.argv) for s in segs]}: the command after the separator in the "
        "comment is not read as a command of its own")
    assert segs[1].commented and not segs[0].commented, [s.commented for s in segs]
    r = sensor.scan_tool_call("bash", {"command": "rm -rf build/ # ; rm -rf /"})
    assert r.action == "blocked", (
        f"a blocking sensor answers {r.action} {r.rules}: the comment's words are not "
        "read, so a tool that runs the line without a shell deletes `/` unchecked")


@pytest.mark.parametrize("line,words", [
    ("echo a#b c", ["echo", "a#b", "c"]),
    ('echo "# not a comment" c', ["echo", "# not a comment", "c"]),
    ("echo ${#name} c", ["echo", "${#name}", "c"]),
    ("echo $# c", ["echo", "$#", "c"]),
], ids=["inside-a-word", "inside-quotes", "length-expansion", "arg-count"])
def test_a_hash_that_does_not_start_a_word_is_not_a_comment(line, words):
    segs = CP.parse_command(line)
    assert segs[0].argv == words, (
        f"{line!r} is read as {segs[0].argv}: a `#` that does not start a word is "
        "taken as a comment and the words after it are dropped from the command")


@pytest.mark.parametrize("line", [
    "echo a#b 'unclosed",
    'echo "# not a comment" \'unclosed',
    "echo ${#name} 'unclosed",
], ids=["inside-a-word", "inside-quotes", "length-expansion"])
def test_a_quote_after_a_hash_that_does_not_start_a_word_is_still_unbalanced(sensor, line):
    assert "quote" in _reasons(line), (
        f"{line!r} is read with reasons {_reasons(line)}: an unbalanced quote after a "
        "`#` inside a word is let through as if it were in a comment")
    r = sensor.scan_tool_call("bash", {"command": line})
    assert r.action == "blocked" and "shell.over_cap" in r.rules, (r.action, r.rules)


@pytest.mark.parametrize("line", [
    "echo a#b; rm -rf /etc",
    "echo ${#name}; rm -rf /etc",
    "echo $#; rm -rf /etc",
], ids=["inside-a-word", "length-expansion", "arg-count"])
def test_a_hash_inside_a_word_does_not_hide_the_next_command(sensor, line):
    assert classify("bash", {"command": line}) == ("destructive_filesystem", "critical"), (
        f"{line!r} is classed {classify('bash', {'command': line})}: a `#` inside a word "
        "is taken as a comment and the command after the separator is not read")
    r = sensor.scan_tool_call("bash", {"command": line})
    assert r.action == "blocked" and "destroy.sensitive_path" in r.rules, (r.action, r.rules)
