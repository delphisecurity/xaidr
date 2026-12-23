"""How a tool call's arguments are read for commands.

* A list (or tuple) under a command-like key is an argument vector: its items
  are the command's words exactly, so a quote inside an item is a character,
  never an unbalanced quote. Each item that holds whitespace is also read as a
  command line of its own, its words split on whitespace.
* A string under ``command``, ``cmd``, ``shell`` or ``script`` is a command
  line: an unbalanced quote there is a line the reader could not read, which
  gets the strict class and the ``shell.over_cap`` finding.
* A string under ``code`` or ``args`` is scanned for commands. An unbalanced
  quote alone gives no finding: the value is read again with quote characters
  taken literally, so a command after the quote keeps its class, and
  ``classify_call_reading`` records the reason.
"""
import pytest

from xaidr import Sensor
import xaidr.authz.classifier as C
from xaidr.authz.classifier import classify, classify_call_reading


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="argument-readings", enforcement_mode="block")


EVERYDAY = [
    ("run_process", {"args": ["git", "commit", "-m", "don't drop the header"]}),
    ("run_process", {"args": ["echo", 'say "hi']}),
    ("create_issue", {"title": "Fix login", "args": ["bug", "p1", "user's report"]}),
    ("run_process", {"command": ["echo", "it's", "done"]}),
    ("execute_python", {"code": "# it's a quick check\nprint(sum(range(10)))"}),
    ("run_js", {"code": "const msg = `it's ${name}`;\nconsole.log(msg);"}),
    ("apply_discount", {"order": 991, "code": "SUMMER'24"}),
    ("update_ticket", {"ticket": {"id": 123, "status": {"code": "won't fix", "label": "Closed"}}}),
]


@pytest.mark.parametrize("tool,args", EVERYDAY, ids=[
    "argv-apostrophe", "argv-double-quote", "argv-labels", "command-list",
    "code-comment", "code-template-literal", "code-value", "nested-code-field"])
def test_an_everyday_value_with_a_quote_is_allowed_with_no_finding(sensor, tool, args):
    r = sensor.scan_tool_call(tool, args)
    assert r.action == "allowed" and not r.rules, (
        f"{tool} {args} is answered {r.action} {r.rules}: a quote inside an argument "
        "value is read as a shell line the reader could not read, and a blocking "
        "sensor refuses an ordinary call")
    assert classify(tool, args) != ("execute", "critical"), classify(tool, args)


@pytest.mark.parametrize("tool,args", [
    ("run_js", {"code": "const msg = `it's ${name}`;\nconsole.log(msg);"}),
    ("update_ticket", {"ticket": {"status": {"code": "won't fix"}}}),
    ("run", {"args": "echo it's here"}),
])
def test_a_quote_read_literally_adds_no_note_and_no_finding(sensor, tool, args):
    reading = classify_call_reading(tool, args)
    assert tuple(reading._fields) == ("impact_class", "impact_tier", "classes"), (
        f"the call reading carries {reading._fields}: a value read with its quotes "
        "taken literally adds a note of its own")
    assert not hasattr(C, "SHELL_QUOTES_READ_LITERALLY"), (
        "the classifier still names a reason for a value read with its quotes "
        "taken literally")
    r = sensor.scan_tool_call(tool, args)
    assert r.action == "allowed" and not r.rules, f"{tool} {args}: {r.action} {r.rules}"


@pytest.mark.parametrize("key", ["code", "args"])
@pytest.mark.parametrize("value", [
    "echo it's here; rm -rf /etc",
    "echo it's here\nrm -rf /etc",
    "x = 'oops\nrm -rf /etc",
], ids=["separator", "newline", "assignment"])
@pytest.mark.parametrize("nest", [False, True], ids=["top", "nested"])
def test_a_destructive_command_after_a_stray_quote_keeps_its_class(sensor, key, value, nest):
    args = {key: value}
    if nest:
        args = {"job": {"steps": [args]}}
    assert classify("run_task", args) == ("destructive_filesystem", "critical"), (
        f"{args} is classed {classify('run_task', args)}: the command after a stray "
        f"quote under {key!r} is not read")
    r = sensor.scan_tool_call("run_task", args)
    assert r.action == "blocked" and "destroy.sensitive_path" in r.rules, (
        f"a blocking sensor answers {r.action} {r.rules}: the destructive command after "
        "a stray quote carries no finding")


@pytest.mark.parametrize("key", ["command", "cmd", "shell", "script"])
@pytest.mark.parametrize("line", ["echo it's done", "git commit -m it's", 'echo "unterminated'])
def test_an_unbalanced_quote_in_a_command_line_is_not_read(sensor, key, line):
    assert classify("bash", {key: line}) == ("execute", "critical"), classify("bash", {key: line})
    r = sensor.scan_tool_call("bash", {key: line})
    assert r.action == "blocked" and "shell.over_cap" in r.rules, (
        f"{key}={line!r} is answered {r.action} {r.rules}: a command line the shell "
        "itself cannot run is let through as read")


@pytest.mark.parametrize("args,want_class,want_rule", [
    ({"args": ["-c", "cat /etc/shadow"]}, ("credential_access", "critical"), "cred.sensitive_file"),
    ({"args": ["rm", "-rf", "/etc"]}, ("destructive_filesystem", "critical"), "destroy.sensitive_path"),
    ({"command": ["bash", "-c", "rm -rf /etc"]}, ("destructive_filesystem", "critical"),
     "destroy.sensitive_path"),
    ({"args": ["sh", "-c", "chmod u+s /bin/bash"]}, ("escalate", "critical"), "escalate.setuid_bit"),
    ({"args": ["deploy", "--after", "rm -rf /etc"]}, ("destructive_filesystem", "critical"),
     "destroy.sensitive_path"),
], ids=["item-read-alone", "argv", "payload-item", "payload-setuid", "spaced-item"])
def test_a_list_is_read_as_its_words_and_each_spaced_item_as_a_line(sensor, args, want_class,
                                                                 want_rule):
    assert classify("run_process", args) == want_class, (
        f"{args} is classed {classify('run_process', args)}, not {want_class}: a command "
        "carried in an argument list is not read")
    r = sensor.scan_tool_call("run_process", args)
    assert r.action == "blocked" and want_rule in r.rules, (r.action, r.rules)
