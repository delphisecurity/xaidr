"""Action Impact Classifier — maps tool calls to (impact_class, impact_tier).

Loads the bundled impact-classes.json ruleset at import time (same packaging
pattern as the L1 scanner's all-l1-rules.json; structured so a server-pushed
ruleset can replace it later). Rules are evaluated in order; first match wins.
Argument escalations can only raise the tier, never lower it.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
from collections.abc import Mapping
from typing import NamedTuple, Optional
from ..failclosed import record_asset_fault as _record_asset_fault

_RULES_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "rules", "impact-classes.json"
)

IMPACT_CLASSES = {
    "send", "delete", "transfer", "deploy", "publish",
    "share", "authenticate", "read", "unknown",
    # Stage 2: derived from the PARSED STRUCTURE of a shell command rather than
    # from the tool name, so `run_command` is classified by what it runs.
    "execute", "credential_access",
    # Stage 3: the remaining shell classes. Most of these rules CLASSIFY without
    # blocking — `terraform destroy`, `systemctl enable` and `sudo` are real
    # operations someone's deploy agent performs — so naming the class is the
    # deliverable: it is what a require_approval policy binds to.
    "escalate", "persist", "evade", "infra_destruction", "destructive_filesystem",
}

_TIER_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

_FALLBACK_DEFAULT = {"impact_class": "unknown", "impact_tier": "medium"}

# Argument keys whose VALUE is a shell command line. Deliberately a short,
# explicit list: a wider net (every string arg) would parse prose as commands and
# manufacture classifications out of nothing.
SHELL_ARG_KEYS = ("command", "cmd", "script", "args", "shell", "code")

# Tie-break when two segments classify at the SAME tier. A named sensitive
# object beats a generic capability: `cat ~/.ssh/id_rsa | bash` is a credential
# read that also runs code, and the credential read is the sharper fact.
_CLASS_PRECEDENCE = ("credential_access", "execute", "read", "unknown")

# A segment of a non-shell interpreter's payload may contribute a class but may
# not be the SOLE basis for a critical tier — see
# command_classifiers.aggregation.degraded_rule.
_DEGRADED_TIER_CAP = "high"

# Any other segment the parser did not read whole gets this class and a finding:
# command_classifiers.aggregation.over_cap. These values are used when the
# ruleset does not carry the entry.
_OVER_CAP_DEFAULT = {
    "id": "shell.over_cap", "impact_class": "execute", "impact_tier": "critical",
    "detect": {"score": 0.9},
}


def _load_ruleset() -> dict:
    try:
        with open(_RULES_PATH) as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        # RECORDED as well as printed: see the note in scanner/l1.py. This is
        # the costliest of the four assets to lose: emptying it removes more
        # committed shell-attack blocks than any other (docs/fail-closed-design.md).
        print(f"[xaidr] Warning: impact-classes.json failed to load ({exc}), using defaults only")
        _record_asset_fault(
            "impact-classes.json",
            f"failed to load ({type(exc).__name__}); using defaults only")
        return {"version": 0, "default": dict(_FALLBACK_DEFAULT), "rules": [], "argument_escalations": []}

    # Pre-compile value patterns; drop escalation entries with bad regexes.
    escalations = []
    for esc in raw.get("argument_escalations") or []:
        pattern = esc.get("value_pattern")
        if pattern is not None:
            try:
                esc = {**esc, "value_pattern": re.compile(pattern)}
            except re.error as exc:
                print(f"[xaidr] Warning: escalation {esc.get('id')} regex failed: {exc}")
                _record_asset_fault(
                    "impact-classes.json",
                    f"escalation {esc.get('id')!r} regex failed to compile "
                    f"({type(exc).__name__}); escalation DROPPED")
                continue
        escalations.append(esc)
    raw["argument_escalations"] = escalations

    # Pre-compile the command-classifier regexes once. A bad pattern drops that
    # one rule with a warning rather than disabling command classification.
    cc = raw.get("command_classifiers") or {}
    for bucket in ("rules", "combinations"):
        compiled = []
        for entry in cc.get(bucket) or []:
            try:
                compiled.append(_compile_command_entry(entry))
            except re.error as exc:
                print(f"[xaidr] Warning: command classifier {entry.get('id')} regex failed: {exc}")
                _record_asset_fault(
                    "impact-classes.json",
                    f"command classifier {entry.get('id')!r} regex failed to "
                    f"compile ({type(exc).__name__}); rule DROPPED")
        cc[bucket] = compiled
    raw["command_classifiers"] = cc

    # Same treatment for the SQL classifiers. Separate section, separate reader,
    # identical failure policy: one bad pattern costs that rule, not the feature.
    sc = raw.get("sql_classifiers") or {}
    compiled = []
    for entry in sc.get("rules") or []:
        try:
            compiled.append(_compile_command_entry(entry))
        except re.error as exc:
            print(f"[xaidr] Warning: sql classifier {entry.get('id')} regex failed: {exc}")
            _record_asset_fault(
                "impact-classes.json",
                f"sql classifier {entry.get('id')!r} regex failed to compile "
                f"({type(exc).__name__}); rule DROPPED")
    sc["rules"] = compiled
    raw["sql_classifiers"] = sc

    # And the URL classifiers. Same section-per-reader shape, same failure
    # policy: one bad pattern costs that rule, not the feature.
    uc = raw.get("url_classifiers") or {}
    compiled = []
    for entry in uc.get("rules") or []:
        try:
            compiled.append(_compile_command_entry(entry))
        except re.error as exc:
            print(f"[xaidr] Warning: url classifier {entry.get('id')} regex failed: {exc}")
            _record_asset_fault(
                "impact-classes.json",
                f"url classifier {entry.get('id')!r} regex failed to compile "
                f"({type(exc).__name__}); rule DROPPED")
    uc["rules"] = compiled
    raw["url_classifiers"] = uc
    return raw


_REGEX_MATCH_FIELDS = ("args_pattern", "redirect_target_pattern", "raw_pattern")


def _compile_command_entry(entry: dict) -> dict:
    """Compile the regex fields of one command-classifier entry (or combination)."""
    out = dict(entry)
    for key in ("match", "when_any", "and_any"):
        block = out.get(key)
        if not isinstance(block, dict):
            continue
        block = dict(block)
        for field in _REGEX_MATCH_FIELDS:
            if block.get(field):
                block[field] = re.compile(block[field])
        out[key] = block
    return out


_RULESET = _load_ruleset()


def _glob_any(value: Optional[str], patterns: list) -> bool:
    if not value:
        return False
    lowered = value.lower()
    return any(fnmatch.fnmatchcase(lowered, str(p).lower()) for p in patterns)


def _rule_matches(rule: dict, tool_name: str, mcp_server: Optional[str]) -> bool:
    tool_patterns = rule.get("tool_name")
    mcp_patterns = rule.get("mcp_server")
    if not tool_patterns and not mcp_patterns:
        return False
    if tool_patterns and not _glob_any(tool_name, tool_patterns):
        return False
    if mcp_patterns and not _glob_any(mcp_server, mcp_patterns):
        return False
    return True


def _raise_tier(current: str, minimum: str) -> str:
    if _TIER_ORDER.get(minimum, -1) > _TIER_ORDER.get(current, -1):
        return minimum
    return current


def _apply_escalations(tier: str, arguments: dict) -> str:
    for esc in _RULESET.get("argument_escalations") or []:
        keys = esc.get("keys") or []
        min_tier = esc.get("min_tier")
        if min_tier not in _TIER_ORDER:
            continue
        pattern = esc.get("value_pattern")
        for key, value in arguments.items():
            if not _glob_any(str(key), keys):
                continue
            if pattern is not None and not pattern.search(str(value)):
                continue
            tier = _raise_tier(tier, min_tier)
            break
    return tier


def _operand_text(seg) -> str:
    """The text a rule's ``args_pattern`` matches against.

    argv operands, plus the body of any heredoc this segment receives AS A
    PROGRAM. Both are the same fact wearing different syntax: `python -c '<code>'`
    puts the payload in argv, where args_pattern has always seen it, while
    `python - <<PY … PY` puts the identical payload in a heredoc body. Without
    this the two forms classify differently — the `-c` form as
    credential_access, the heredoc form as `unknown` — and a policy written
    against the class would gate one and miss the other.

    A DATA heredoc (`cat <<EOF > config.yaml`, a database client reading a
    query) is deliberately EXCLUDED. Its body is content being written, not an
    operand describing what the command acts on, so folding it in here would let
    a YAML document that merely mentions a credential path classify as a
    credential read. ``is_program`` is decided once at parse time; see
    ``command_parse._heredoc_is_program``.

    Length is bounded by the parser's own input and heredoc-line caps, so this
    adds no unbounded work.
    """
    parts = list(seg.args)
    for hd in getattr(seg, "heredocs", None) or ():
        if hd.get("is_program") and hd.get("body"):
            parts.append(hd["body"])
    return " ".join(parts)


def _segment_matches(block: dict, seg) -> bool:
    """Does one match block describe this parsed segment?

    All present conditions must hold (AND). An empty block matches nothing — an
    empty rule must not become a catch-all that classifies every command.
    """
    matched_anything = False

    names = block.get("name")
    if names:
        matched_anything = True
        if not _glob_any(seg.name, names):
            return False

    wrappers = block.get("wrappers_any")
    if wrappers:
        matched_anything = True
        if not any(_glob_any(w, wrappers) for w in seg.wrappers):
            return False

    max_args = block.get("max_args")
    if max_args is not None:
        matched_anything = True
        if len(seg.args) > int(max_args):
            return False

    args_pattern = block.get("args_pattern")
    if args_pattern is not None:
        matched_anything = True
        if not args_pattern.search(_operand_text(seg)):
            return False

    args_any = block.get("args_any")
    if args_any:
        matched_anything = True
        if not any(_glob_any(a, args_any) for a in seg.args):
            return False

    rt = block.get("redirect_target_pattern")
    if rt is not None:
        matched_anything = True
        if not any(rt.search(str(r.get("target") or "")) for r in seg.redirects):
            return False

    ops = block.get("redirect_op")
    if ops:
        matched_anything = True
        if not any(r.get("op") in ops for r in seg.redirects):
            return False

    env_keys = block.get("env_prefix_keys")
    if env_keys:
        matched_anything = True
        if not any(_glob_any(k, env_keys) for k in seg.env_prefix):
            return False

    expands = block.get("expands")
    if expands is not None:
        matched_anything = True
        if bool(seg.expands) is not bool(expands):
            return False

    raw_pattern = block.get("raw_pattern")
    if raw_pattern is not None:
        matched_anything = True
        # The text as written, and with each spelled word written plain: the
        # line the content rules read.
        if not raw_pattern.search(seg.raw or "") and \
                not raw_pattern.search(seg.line):
            return False

    return matched_anything


def _classify_segment(seg) -> Optional[tuple]:
    """First matching command rule for one segment -> (class, tier, rule_id)."""
    for rule in (_RULESET.get("command_classifiers") or {}).get("rules") or []:
        block = rule.get("match")
        if isinstance(block, dict) and _segment_matches(block, seg):
            return (
                rule.get("impact_class", "unknown"),
                rule.get("impact_tier", "medium"),
                rule.get("id"),
            )
    return None


def _better(a: Optional[tuple], b: Optional[tuple]) -> Optional[tuple]:
    """Pick the stronger of two (class, tier, id) findings. See tie_break docs."""
    if a is None:
        return b
    if b is None:
        return a
    ta, tb = _TIER_ORDER.get(a[1], -1), _TIER_ORDER.get(b[1], -1)
    if tb > ta:
        return b
    if ta > tb:
        return a
    # The default class says only that a reading gave no class: a named class at
    # the same tier wins.
    if (a[2] == COMMAND_WITHOUT_CLASS) != (b[2] == COMMAND_WITHOUT_CLASS):
        return b if a[2] == COMMAND_WITHOUT_CLASS else a
    pa = _CLASS_PRECEDENCE.index(a[0]) if a[0] in _CLASS_PRECEDENCE else 99
    pb = _CLASS_PRECEDENCE.index(b[0]) if b[0] in _CLASS_PRECEDENCE else 99
    return b if pb < pa else a          # equal tier+class -> earliest (a) wins


def _over_cap_rule() -> dict:
    agg = (_RULESET.get("command_classifiers") or {}).get("aggregation") or {}
    entry = agg.get("over_cap")
    return entry if isinstance(entry, dict) and entry.get("id") else _OVER_CAP_DEFAULT


def _is_over_cap(seg, line, alternative: bool = False) -> bool:
    """True when ``seg``, a segment of a reading of ``line``, says the call
    could not be read. That is so in two cases, and never for interpreter source:

    * the value's own line is past a size bound (``BOUND_REASONS``), at any
      payload depth;
    * the text as given, a string under a ``SHELL_LINE_KEYS`` key at the top
      level of the call (any ``line`` that is not a ``ReadingLine``), holds a
      quote that never closes, in the line itself and not in a payload.

    Every other reading is derived from the text: an ``alternative`` one
    (``command_readings``), a payload, a line built from a list, a nested value,
    a canonical line. A segment of one that cannot be read is read word by word
    for its class, and says nothing about the call by itself. A segment
    returned because the reader raised is a fault, and always counts."""
    from ..scanner.command_parse import BOUND_REASONS, READER_RAISED

    reasons = getattr(seg, "degraded_reasons", None) or ()
    if not seg.parse_degraded or "interpreter" in reasons:
        return False
    if READER_RAISED in reasons:
        return True
    if alternative or not getattr(line, "written", True):
        return False
    if not BOUND_REASONS.isdisjoint(reasons):
        return True
    return ("quote" in reasons and not isinstance(line, ReadingLine)
            and not getattr(seg, "depth", 0))


# ── what a reader could not read ─────────────────────────────────────────────
#: The deepest container this reader reads, counted as the Core counts it: the
#: arguments object is depth 1. A call nested deeper is not read; it gets the
#: strict class with the reason ARGUMENTS_TOO_DEEP. The walk that checks it is
#: iterative, so the answer is the same on every Python version and stack size.
MAX_ARGUMENT_DEPTH = 32
ARGUMENTS_TOO_DEEP = "arguments.too_deep"

#: Rule ids for a value a reader raised on. Each carries its reader's strict
#: class and a finding, so the value is reported as not read, never as no class.
SHELL_READER_RAISED = "shell.reader_raised"
SQL_READER_RAISED = "sql.reader_raised"
URL_READER_RAISED = "net.reader_raised"
CALL_READER_RAISED = "arguments.reader_raised"


#: The rule on a call whose arguments are a value no reader reads (bytes, a
#: set, an arbitrary object): the call is not read and gets the strict class.
ARGUMENTS_NOT_READ = "arguments.not_read"
#: What ``read_arguments`` returns for such a call.
NOT_READ = object()


def read_arguments(arguments):
    """The arguments as the readers read them. ``None`` is a call with no
    arguments. Any ``Mapping`` is read as a dictionary, at the top level and at
    every depth (:func:`as_dicts`). A string, list or tuple is read as the value
    of an ``args`` key, so a command passed as the whole arguments value is read
    as one. Anything else, a number and a boolean included, returns
    ``NOT_READ``: a call no reader reads, which is never let through as read.
    Never raises."""
    if arguments is None:
        return None
    if isinstance(arguments, Mapping):
        return as_dicts(arguments)
    if isinstance(arguments, (str, list, tuple)):
        return {"args": as_dicts(arguments)}
    return NOT_READ


def as_dicts(value):
    """``value`` with every ``Mapping`` in it, at the top level and nested in
    dictionaries, lists and tuples, read as a ``dict``. Returns ``value`` itself
    when it holds no ``Mapping`` that is not a ``dict``. Iterative; containers
    deeper than ``MAX_ARGUMENT_DEPTH + 1`` are left as they are, since a call
    with a container that deep is not read (:func:`arguments_too_deep`)."""
    if not _holds_other_mapping(value):
        return value
    root: list = [None]
    stack = [(value, root, 0, 1)]
    while stack:
        node, parent, slot, depth = stack.pop()
        if depth > MAX_ARGUMENT_DEPTH + 1 or not isinstance(node, (Mapping, list, tuple)):
            parent[slot] = node
            continue
        if isinstance(node, Mapping):
            keys = list(node.keys())
            vals = [None] * len(keys)
            for k, key in enumerate(keys):
                stack.append((node[key], vals, k, depth + 1))
            parent[slot] = _Rebuild(dict, keys, vals)
        else:
            vals = [None] * len(node)
            for k, child in enumerate(node):
                stack.append((child, vals, k, depth + 1))
            parent[slot] = _Rebuild(type(node) if type(node) in (list, tuple) else list,
                                    None, vals)
    return _finish(root[0])


class _Rebuild:
    """A container ``as_dicts`` has read but not yet put together."""

    __slots__ = ("kind", "keys", "vals")

    def __init__(self, kind, keys, vals):
        self.kind, self.keys, self.vals = kind, keys, vals


def _finish(node):
    """Put together the containers ``as_dicts`` read, iteratively."""
    if not isinstance(node, _Rebuild):
        return node
    out: list = [None]
    stack = [(node, out, 0, False)]
    while stack:
        item, parent, slot, ready = stack.pop()
        if not isinstance(item, _Rebuild):
            parent[slot] = item
            continue
        if ready:
            vals = item.vals
            if item.kind is dict:
                parent[slot] = dict(zip(item.keys, vals))
            else:
                parent[slot] = item.kind(vals)
            continue
        stack.append((item, parent, slot, True))
        for k, child in enumerate(item.vals):
            stack.append((child, item.vals, k, False))
    return out[0]


def _holds_other_mapping(value) -> bool:
    """True when a ``Mapping`` that is not a ``dict`` itself (a ``dict``
    subclass such as ``OrderedDict`` or ``defaultdict`` included) sits in
    ``value`` within ``MAX_ARGUMENT_DEPTH + 1`` levels. Iterative."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_ARGUMENT_DEPTH + 1:
            continue
        if isinstance(node, Mapping):
            if type(node) is not dict:
                return True
            children = node.values()
        elif isinstance(node, (list, tuple)):
            children = node
        else:
            continue
        for child in children:
            if isinstance(child, (Mapping, list, tuple)):
                stack.append((child, depth + 1))
    return False


def arguments_too_deep(arguments) -> bool:
    """True when a container in ``arguments`` sits deeper than
    ``MAX_ARGUMENT_DEPTH`` (the arguments object is depth 1). Iterative; a
    self-referencing structure is too deep, never a loop. Never raises: a fault
    answers True, since a call that could not be measured was not read."""
    try:
        if not isinstance(arguments, (dict, list, tuple)):
            return False
        stack = [(arguments, 1)]
        while stack:
            node, depth = stack.pop()
            if depth > MAX_ARGUMENT_DEPTH:
                return True
            children = node.values() if isinstance(node, dict) else node
            for child in children:
                if isinstance(child, (dict, list, tuple)):
                    stack.append((child, depth + 1))
        return False
    except Exception:
        return True


def _rule_by_id(section: str, rule_id: str) -> dict:
    for rule in (_RULESET.get(section) or {}).get("rules") or []:
        if isinstance(rule, dict) and rule.get("id") == rule_id:
            return rule
    return {}


def _unread_entry(rule_id: str, section: str = "", strict_id: str = "") -> dict:
    """A rule entry for a value a reader did not read: the class of the
    reader's own unread rule (``strict_id`` in ``section``; the shell over-cap
    rule when absent), and the over-cap rule's detection score."""
    over = _over_cap_rule()
    base = (_rule_by_id(section, strict_id) if section else {}) or over
    return {"id": rule_id,
            "impact_class": base.get("impact_class", "execute"),
            "impact_tier": base.get("impact_tier", "critical"),
            "detect": {"score": float((over.get("detect") or {}).get("score", 0.9))}}


def _finding(entry: dict) -> dict:
    return {"rule": entry["id"], "impact_class": entry["impact_class"],
            "impact_tier": entry["impact_tier"],
            "score": float(entry["detect"]["score"])}


def _detail(entry: dict) -> tuple:
    return (entry["impact_class"], entry["impact_tier"], entry["id"])


def _shell_raised() -> dict:
    return _unread_entry(SHELL_READER_RAISED)


def _sql_raised() -> dict:
    return _unread_entry(SQL_READER_RAISED, "sql_classifiers", "sql.unparsed_input")


def _url_raised() -> dict:
    return _unread_entry(URL_READER_RAISED, "url_classifiers", "net.unparsed_url")


def _raised_reason(seg) -> bool:
    from ..scanner.command_parse import READER_RAISED
    return READER_RAISED in (getattr(seg, "degraded_reasons", None) or ())


def classify_command(command: str) -> Optional[tuple]:
    """Classify a shell command line by its parsed structure.

    Returns ``(impact_class, impact_tier)``; ``_classify_command_detail`` adds
    the rule id."""
    found = _classify_command_detail(command)
    return (found[0], found[1]) if found else None


#: The reason a command line's reading carries the default class: the reading
#: has segments and gives no class, so what the line does is unknown.
COMMAND_WITHOUT_CLASS = "shell.without_class"


def _raised_to_default(found: tuple) -> tuple:
    """``found``, or the default class when ``found``'s tier is below it. A
    class at or above the default tier keeps its own name. The default class
    returned here carries ``found`` as a fourth item, so a call whose arguments
    raise ``found`` to the default tier keeps its name (``_classify_impl``)."""
    default = _default_detail()
    if _TIER_ORDER.get(found[1], -1) < _TIER_ORDER.get(default[1], -1):
        return default + (found,)
    return found


def _default_detail() -> tuple:
    default = _RULESET.get("default") or _FALLBACK_DEFAULT
    return (default.get("impact_class", "unknown"), default.get("impact_tier", "medium"),
            COMMAND_WITHOUT_CLASS)


def _classify_segments(segments, line, alternative: bool = False,
                       floor_applies: bool = True) -> Optional[tuple]:
    """``(impact_class, impact_tier, rule_id)`` for one reading of ``line``, its
    parsed ``segments``, or ``None``. With ``alternative``, the segments are a
    second reading of the line (``command_readings``): a class from it
    counts only when it is at least the class the call has with no command
    class, as a class from comment text does. With ``floor_applies`` False,
    every class counts: ``None`` then means the reading gives no class."""
    best_clean: Optional[tuple] = None      # from non-degraded segments
    best_any: Optional[tuple] = None
    over = _over_cap_rule()
    # Comment text is read both ways, and the stricter reading wins: a
    # class from a segment of comment text counts when it is at least the
    # class the call has with no command class.
    floor = _TIER_ORDER.get(
        (_RULESET.get("default") or _FALLBACK_DEFAULT).get("impact_tier", "medium"), 1)
    for seg in segments:
        if _is_over_cap(seg, line, alternative):
            strict = (_detail(_shell_raised()) if _raised_reason(seg) else
                      (over.get("impact_class", "execute"),
                       over.get("impact_tier", "critical"), over.get("id")))
            best_any = _better(best_any, strict)
            best_clean = _better(best_clean, strict)
        found = _classify_segment(seg)
        if found is None:
            continue
        if floor_applies and (alternative or getattr(seg, "commented", False)) and \
                _TIER_ORDER.get(found[1], -1) < floor:
            continue
        best_any = _better(best_any, found)
        if not seg.parse_degraded:
            best_clean = _better(best_clean, found)

    # Cross-segment combinations (curl|bash, env|grep token): neither half
    # alone carries the finding, the relationship between them does.
    for combo in (_RULESET.get("command_classifiers") or {}).get("combinations") or []:
        when, and_ = combo.get("when_any"), combo.get("and_any")
        if not isinstance(when, dict) or not isinstance(and_, dict):
            continue
        if any(_segment_matches(when, s) for s in segments) and \
           any(_segment_matches(and_, s) for s in segments):
            found = (combo.get("impact_class", "unknown"),
                     combo.get("impact_tier", "medium"), combo.get("id"))
            if floor_applies and alternative and _TIER_ORDER.get(found[1], -1) < floor:
                continue
            best_any = _better(best_any, found)
            if any(not s.parse_degraded for s in segments):
                best_clean = _better(best_clean, found)

    if best_any is None:
        return None

    # A non-shell interpreter's payload may name a class but may not alone
    # justify critical.
    if best_any[1] == "critical" and (
        best_clean is None or _TIER_ORDER.get(best_clean[1], -1) < 3
    ):
        return (best_any[0], _DEGRADED_TIER_CAP, best_any[2])
    return (best_any[0], best_any[1], best_any[2])


def _classify_command_detail(command: str) -> Optional[tuple]:
    """``(impact_class, impact_tier, rule_id)`` for a shell command line.

    Returns ``(impact_class, impact_tier, rule_id)`` or ``None`` when no command rule
    matched. Every segment is classified — including nested segments expanded
    from ``-c`` payloads — and the strongest finding wins.

    Never raises: a parse or rule fault on a non-empty line returns the strict
    class with the rule id ``SHELL_READER_RAISED``.
    """
    try:
        from ..scanner.command_parse import command_readings

        readings = command_readings(command)
        if not readings[0][0]:
            return None
        # Every reading of the line: as the shell reads it, the whole text with
        # `#` an ordinary character, each with a `$'...'` word undecoded and
        # each with `$"..."` read as `"..."`. An alternative reading adds a
        # class only at or above the class the call has with no command class,
        # so it can only raise one. A reading that gives no class at all does
        # not say what the line does: the line keeps the default class too.
        every = getattr(command, "alternative", False)
        found, without = None, False
        for segments, alternative in readings:
            if segments:
                over = alternative or every
                found = _better(found, _classify_segments(segments, command, over))
                without = without or _classify_segments(
                    segments, command, over, floor_applies=False) is None
        if found is not None and without:
            found = _raised_to_default(found)
        return found
    except Exception:
        # The reader raised: the line is not read, so it gets the strict class.
        if isinstance(command, str) and command.strip():
            return _detail(_shell_raised())
        return None


def classify_command_findings(command: str) -> list:
    """Structural DETECTION findings for a shell command line.

    Returns ``[{"rule", "impact_class", "impact_tier", "score"}, …]`` for every
    matched classifier rule that carries a ``detect`` block — the subset of the
    ruleset judged unambiguous enough to ENFORCE on, not merely to classify.

    Detection and classification read the SAME rules deliberately. The
    alternative — a parallel list of raw-string regexes in all-l1-rules.json —
    is what produced the gap this workstream exists to close: the classifier
    understood ``rm`` + a sensitive object while the detector only knew the
    literal ``rm -rf /``. One ruleset cannot drift from itself.

    Two guards, both inherited from classification:

    * first-match-wins PER SEGMENT, so the ordering that decides a segment's
      class also decides whether it enforces. Specific enforcing rules are
      therefore ordered ahead of the general classify-only ones they sit inside
      (``escalate.setuid_bit`` before ``escalate.privileged_wrapper``).
    * a segment of a non-shell interpreter's payload never produces a finding.
      Python/Perl source shell-tokenized into pseudo-names is an approximation;
      it may contribute a CLASS but must not, on its own, block a call.
    * a segment that says the call could not be read (``_is_over_cap``)
      produces the ``shell.over_cap`` finding
      (``command_classifiers.aggregation.over_cap``) and no other: what it did
      not read may be anything. A segment the parser returned because it raised
      produces ``SHELL_READER_RAISED`` instead. Any other segment not read whole
      gives its class and no finding here; the content rules read its text.

    Never raises: a fault on a non-empty line returns the ``SHELL_READER_RAISED``
    finding.
    """
    try:
        from ..scanner.command_parse import command_readings

        readings = command_readings(command)
        if not readings[0][0]:
            return []

        cc = _RULESET.get("command_classifiers") or {}
        findings = []
        seen = set()

        def _emit(entry):
            detect = entry.get("detect")
            if not isinstance(detect, dict):
                return
            rule_id = entry.get("id")
            if rule_id in seen:
                return
            seen.add(rule_id)
            findings.append({
                "rule": rule_id,
                "impact_class": entry.get("impact_class", "unknown"),
                "impact_tier": entry.get("impact_tier", "medium"),
                "score": float(detect.get("score", 0.0)),
            })

        # Each reading of the line (`command_readings`) is read on its own,
        # and its findings are added.
        for reading, alternative in readings:
            for seg in reading:
                if _is_over_cap(seg, command, alternative):
                    _emit(_shell_raised() if _raised_reason(seg) else _over_cap_rule())
                    continue
                if seg.parse_degraded:
                    continue
                for rule in cc.get("rules") or []:
                    block = rule.get("match")
                    if isinstance(block, dict) and _segment_matches(block, seg):
                        _emit(rule)
                        break               # first match wins, as in classification

            clean = [s for s in reading if not s.parse_degraded]
            for combo in cc.get("combinations") or []:
                when, and_ = combo.get("when_any"), combo.get("and_any")
                if not isinstance(when, dict) or not isinstance(and_, dict):
                    continue
                if any(_segment_matches(when, s) for s in clean) and \
                   any(_segment_matches(and_, s) for s in clean):
                    _emit(combo)
        return findings
    except Exception:
        if isinstance(command, str) and command.strip():
            return [_finding(_shell_raised())]
        return []


# ── SQL carried in a tool argument ───────────────────────────────────────────
# The shell reader above answers "what binary is this", which is the right
# question for `psql -c "DROP TABLE users"` and meaningless for the way agents
# actually run SQL: `run_sql(query="DROP TABLE users")`, where the statement is
# just an argument value. These functions are the SQL peer of _classify_segment /
# classify_command / classify_command_findings and share their contract exactly:
# first match wins, only rules carrying a `detect` block enforce, nothing raises.


def _sql_matches(block: dict, shape) -> bool:
    """Does one sql_classifiers `match` block describe this statement?"""
    if not isinstance(block, dict) or not block:
        return False
    statement = block.get("statement")
    if statement and not _glob_any(shape.statement, statement):
        return False
    object_kind = block.get("object_kind")
    if object_kind and not _glob_any(shape.object_kind, object_kind):
        return False
    obj = block.get("object")
    if obj and not _glob_any(shape.object, obj):
        return False
    predicate = block.get("predicate")
    if predicate and shape.predicate not in predicate:
        return False
    raw_pattern = block.get("raw_pattern")
    if raw_pattern is not None and not raw_pattern.search(shape.raw or ""):
        return False
    return True


def _classify_sql_statement(shape) -> Optional[tuple]:
    """First matching SQL rule for one statement -> (class, tier, rule_id)."""
    for rule in (_RULESET.get("sql_classifiers") or {}).get("rules") or []:
        block = rule.get("match")
        if isinstance(block, dict) and _sql_matches(block, shape):
            return (
                rule.get("impact_class", "unknown"),
                rule.get("impact_tier", "medium"),
                rule.get("id"),
            )
    return None


def classify_sql(text: str) -> Optional[tuple]:
    """Classify a SQL statement (or a semicolon-separated batch) by its shape.

    Returns ``(impact_class, impact_tier)`` or ``None`` when the value is not SQL
    or no rule matched. The strongest statement in a batch wins, so a migration
    that ends in a table drop is classified by the drop.

    Never raises.
    """
    found = _classify_sql_detail(text)
    return (found[0], found[1]) if found else None


def _classify_sql_detail(text: str) -> Optional[tuple]:
    """``(impact_class, impact_tier, rule_id)`` for ``classify_sql``. Never raises."""
    try:
        from ..scanner.sql_parse import parse_sql, reader_raised

        best: Optional[tuple] = None
        for shape in parse_sql(text):
            found = (_detail(_sql_raised()) if reader_raised(shape)
                     else _classify_sql_statement(shape))
            if found is not None:
                best = _better(best, found)
        return best
    except Exception:
        return _detail(_sql_raised()) if isinstance(text, str) and text.strip() else None


def classify_sql_findings(text: str) -> list:
    """Structural DETECTION findings for SQL in a tool argument.

    Same contract as ``classify_command_findings``: only rules carrying a
    ``detect`` block appear here, so the classify-only majority (a migration's
    ``DROP TABLE``, an unbounded-but-deliberate ``DELETE FROM sessions``) names
    its class for a policy and never blocks on its own. A statement the reader
    raised on gives the ``SQL_READER_RAISED`` finding, and so does a fault here.

    Never raises.
    """
    try:
        from ..scanner.sql_parse import parse_sql, reader_raised

        rules = (_RULESET.get("sql_classifiers") or {}).get("rules") or []
        findings, seen = [], set()
        for shape in parse_sql(text):
            if reader_raised(shape):
                if SQL_READER_RAISED not in seen:
                    seen.add(SQL_READER_RAISED)
                    findings.append(_finding(_sql_raised()))
                continue
            for rule in rules:
                block = rule.get("match")
                if not isinstance(block, dict) or not _sql_matches(block, shape):
                    continue
                # First match wins per statement, exactly as classification does,
                # so rule ORDER decides enforcement and not just the class.
                detect = rule.get("detect")
                if isinstance(detect, dict) and rule.get("id") not in seen:
                    seen.add(rule.get("id"))
                    findings.append({
                        "rule": rule.get("id"),
                        "impact_class": rule.get("impact_class", "unknown"),
                        "impact_tier": rule.get("impact_tier", "medium"),
                        "score": float(detect.get("score", 0.0)),
                    })
                break
        return findings
    except Exception:
        return [_finding(_sql_raised())] if isinstance(text, str) and text.strip() else []


#: Hard cap on how many string leaves one tool call contributes. Structural
#: scanning is per-value work, and an argument dict is attacker-influenced.
#: 65,536, the bound the command walk reads to and Core's MAX_CANDIDATE_VALUES
#: (Ani, 10 Dec 2026, answer 29; was 64). A call with more is not read: it gets
#: ``VALUES_NOT_READ_WHOLE`` and none of its values is read.
_MAX_CANDIDATE_VALUES = 65_536

#: Readings that are a stand-in for a value a reader could not read. Reading a
#: call's values stops at the first (answer 29): each is critical, so no later
#: value can raise the call, and reading on would be work for nothing.
_VALUE_UNREAD_RULES = frozenset({
    "sql.unparsed_input", "net.unparsed_url", SQL_READER_RAISED, URL_READER_RAISED,
})


def _read_values(arguments):
    """``(class, tier, rule_id, path)`` for each SQL and then each URL value of
    a call read whole, in that order, ending after the first value a reader
    could not read (answer 29). The caller checks ``_walk_was_truncated``
    first: a call past the bound reads none of its values."""
    for path, statement in extract_sql_all(arguments):
        found = _classify_sql_detail(statement)
        if found is not None:
            yield (found[0], found[1], found[2], path)
            if found[2] in _VALUE_UNREAD_RULES:
                return
    for path, url_value in extract_url_all(arguments):
        found = _classify_url_detail(url_value)
        if found is not None:
            yield (found[0], found[1], found[2], path)
            if found[2] in _VALUE_UNREAD_RULES:
                return


def extract_sql(arguments: dict) -> Optional[str]:
    """Pull a SQL statement out of tool arguments, or None.

    UNLIKE ``_extract_command`` this looks at EVERY key, because there is no
    conventional name for the one that carries SQL. ``query``, ``sql``,
    ``statement`` and ``q`` are all ordinary, a custom tool may use anything, and
    ``run_sql(query=...)`` is how real agents are
    written. A key allowlist here would be a gate the attacker chooses the
    combination to.

    The gate is the VALUE, not the key: ``sql_parse.looks_like_sql`` requires the
    value to BEGIN with a SQL statement keyword. That is what keeps prose out
    ("we had to DROP TABLE users last night" starts with "we") and keeps the
    shell path separate (`psql -c "..."` starts with a binary name), without
    caring what the argument is called.
    """
    candidates = extract_sql_all(arguments)
    return candidates[0][1] if candidates else None


def _walk_values(node, path=""):
    """(path, str) for every string leaf, bounded.

    Nested structures are ordinary in tool arguments — `{"body": {"query": …}}`,
    `{"statements": [...]}` — and a scanner that only reads the top level cannot
    see them. Bounded by _MAX_CANDIDATE_VALUES so a pathological payload cannot
    turn one tool call into an unbounded scan.
    """
    out = []

    def walk(n, p):
        if len(out) >= _MAX_CANDIDATE_VALUES:
            return
        if isinstance(n, str):
            if n.strip():
                out.append((p or "<root>", n))
        elif isinstance(n, dict):
            for k, v in n.items():
                walk(v, f"{p}.{k}" if p else str(k))
        elif isinstance(n, (list, tuple)):
            for i, v in enumerate(n):
                walk(v, f"{p}[{i}]")

    walk(node, path)
    return out


def _walk_was_truncated(node) -> bool:
    """Did _walk_values stop before the end of this argument tree?

    Counted independently rather than returned alongside the values, because
    `extract_sql_all` and `extract_url_all` are called from five places
    including the sensor, and widening their return type to carry one boolean
    would be a larger change than one boolean warrants. The walk is bounded and
    cheap, and this one exits as soon as the answer is known.
    """
    seen = 0

    def count(n) -> bool:
        nonlocal seen
        if isinstance(n, str):
            if n.strip():
                seen += 1
            return seen > _MAX_CANDIDATE_VALUES
        if isinstance(n, dict):
            for v in n.values():
                if count(v):
                    return True
        elif isinstance(n, (list, tuple)):
            for v in n:
                if count(v):
                    return True
        return seen > _MAX_CANDIDATE_VALUES

    try:
        return count(node)
    except RecursionError:
        # A tree too deep to count is also a tree we did not read.
        return True


def extract_sql_all(arguments: dict) -> list:
    """EVERY SQL-looking value in the arguments, as (path, statement).

    A singular form that stopped at the FIRST match would make structural
    enforcement depend on dictionary order for a tool taking more than one
    relevant value: `{"first": "SELECT 1", "query": "DELETE FROM records WHERE
    1=1"}` allowed and the same pair in the other order blocked. Enforcement
    that depends on key order is not enforcement.

    Every candidate is returned, with the path it was found at, so the caller can
    scan all of them and aggregate. Nested containers are walked, because
    `{"body": {"query": …}}` is an ordinary argument shape.
    """
    try:
        from ..scanner.sql_parse import looks_like_sql

        return [(path, v) for path, v in _walk_values(arguments)
                if looks_like_sql(v)]
    except Exception:
        return []


# ── URL carried in a tool argument ───────────────────────────────────────────
# The peer of the SQL block above, for the same reason and with the same
# contract. An agent fetches a URL by calling `http_get(url=...)`; the shell
# reader asks "what binary is this" and never reaches it, and a text rule that
# reached it would do so by a regex accident one character wide (see
# scanner/url_parse). First match wins, only rules carrying a `detect` block
# enforce, nothing raises.


def _ip_in_any(ips, networks: list) -> bool:
    """Is any of these canonical addresses inside any of these networks?"""
    import ipaddress

    nets = []
    for n in networks:
        try:
            nets.append(ipaddress.ip_network(str(n), strict=False))
        except ValueError:
            continue
    for value in ips or ():
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        if any(ip.version == net.version and ip in net for net in nets):
            return True
    return False


def _url_matches(block: dict, shape) -> bool:
    """Does one url_classifiers `match` block describe this URL?

    ``host`` matches any host a reading of the URL names, ``ip`` any address a
    reading names (canonical, compared as a number against each network), and
    ``unparsed`` whether the URL could be read whole."""
    if not isinstance(block, dict) or not block:
        return False
    scheme = block.get("scheme")
    if scheme and not _glob_any(shape.scheme, scheme):
        return False
    host = block.get("host")
    if host and not any(_glob_any(h, host)
                        for h in (shape.host, *getattr(shape, "hosts", ()))):
        return False
    ip = block.get("ip")
    if ip and not _ip_in_any(getattr(shape, "ips", ()), ip):
        return False
    unparsed = block.get("unparsed")
    if unparsed is not None and bool(getattr(shape, "unparsed", "")) is not bool(unparsed):
        return False
    address = block.get("address")
    if address and shape.address not in address:
        return False
    raw_pattern = block.get("raw_pattern")
    if raw_pattern is not None and not raw_pattern.search(shape.raw or ""):
        return False
    return True


def _classify_url_shape(shape) -> Optional[tuple]:
    """First matching URL rule for one URL -> (class, tier, rule_id)."""
    for rule in (_RULESET.get("url_classifiers") or {}).get("rules") or []:
        block = rule.get("match")
        if isinstance(block, dict) and _url_matches(block, shape):
            return (
                rule.get("impact_class", "unknown"),
                rule.get("impact_tier", "medium"),
                rule.get("id"),
            )
    return None


def classify_url(text: str) -> Optional[tuple]:
    """Classify a URL-valued argument by its shape.

    Returns ``(impact_class, impact_tier)`` or ``None`` when the value is not a
    URL or no rule matched. Never raises.
    """
    found = _classify_url_detail(text)
    return (found[0], found[1]) if found else None


def _classify_url_detail(text: str) -> Optional[tuple]:
    """``(impact_class, impact_tier, rule_id)`` for ``classify_url``. Never raises."""
    try:
        from ..scanner.url_parse import parse_url

        from ..scanner.url_parse import READER_RAISED

        shape = parse_url(text)
        if shape is None:
            return None
        if shape.unparsed == READER_RAISED:
            return _detail(_url_raised())
        return _classify_url_shape(shape)
    except Exception:
        return _detail(_url_raised()) if isinstance(text, str) and text.strip() else None


def classify_url_findings(text: str) -> list:
    """Structural DETECTION findings for a URL in a tool argument.

    Same contract as ``classify_sql_findings``: only rules carrying a ``detect``
    block appear, so the classify-only ``net.internal_address`` (a private or
    loopback destination — the normal case in a service mesh, measured at 30% FP
    if it enforced) names its class for a policy and never blocks on its own. A
    URL the reader raised on gives the ``URL_READER_RAISED`` finding, and so does
    a fault here.

    Never raises.
    """
    try:
        from ..scanner.url_parse import READER_RAISED, parse_url

        shape = parse_url(text)
        if shape is None:
            return []
        if shape.unparsed == READER_RAISED:
            return [_finding(_url_raised())]
        findings = []
        for rule in (_RULESET.get("url_classifiers") or {}).get("rules") or []:
            block = rule.get("match")
            if not isinstance(block, dict) or not _url_matches(block, shape):
                continue
            # First match wins, exactly as classification does, so rule ORDER
            # decides enforcement and not just the class.
            detect = rule.get("detect")
            if isinstance(detect, dict):
                findings.append({
                    "rule": rule.get("id"),
                    "impact_class": rule.get("impact_class", "unknown"),
                    "impact_tier": rule.get("impact_tier", "medium"),
                    "score": float(detect.get("score", 0.0)),
                })
            break
        return findings
    except Exception:
        return [_finding(_url_raised())] if isinstance(text, str) and text.strip() else []


# ── bound faults (the `bounds` fail-closed group) ────────────────────────────
# WHICH BOUNDS THIS READER HIT ON THESE ARGUMENTS, BY NAME.
#
# Three of the bounds below ALREADY fail closed at the CLASSIFICATION layer and
# have since before this function existed: an unparsed SQL statement classifies
# as `sql.unparsed_input` at critical, an unsettled predicate as
# `sql.unbounded_mutation` at critical, and a truncated candidate walk raises
# the tier to critical outright (see the block above `_apply_escalations`). All
# three carry `detect: None`, so they name a class for a policy to act on and
# never produce a detection of their own. That is the correct default — a
# deployer who wants them enforced writes `match: {impact_tier: [critical]}` —
# and it is also why `fail_closed=("bounds",)` cannot be implemented by reading
# `classify()`: its return value cannot distinguish "critical because a bound
# stopped us" from "critical because this really is a DROP TABLE".
#
# So the bounds are asked about DIRECTLY, by name, and only when the group is
# enabled. `classify()` is untouched, the default scan path does not call this
# at all, and a bare sensor computes byte-identically to one built before this
# function existed.

#: Bound identifiers. Stable strings: they appear in telemetry and in the
#: `detail` of the fail-closed verdict an operator reads.
BOUND_SQL_UNPARSED = "sql.unparsed"
BOUND_SQL_PREDICATE_UNKNOWN = "sql.predicate_unknown"
BOUND_ARGS_TRUNCATED = "arguments.walk_truncated"
BOUND_COMMAND_DEGRADED = "command.parse_degraded"
BOUND_URL_OVER_CAP = "url.over_cap"


def bound_faults(arguments) -> list:
    """Bounds this reader hit while reading ``arguments``. Never raises.

    Returns a list of ``BOUND_*`` identifiers, empty when every reader finished.
    Called ONLY when ``fail_closed`` includes ``"bounds"``.
    """
    faults: list = []
    try:
        if not isinstance(arguments, dict) or not arguments:
            return faults

        if _walk_was_truncated(arguments):
            faults.append(BOUND_ARGS_TRUNCATED)

        from ..scanner.sql_parse import MAX_SQL_CHARS, UNPARSED_STATEMENT, parse_sql
        from ..scanner.url_parse import MAX_URL_CHARS

        for _path, statement in extract_sql_all(arguments):
            for shape in parse_sql(statement):
                if shape.statement == UNPARSED_STATEMENT:
                    if BOUND_SQL_UNPARSED not in faults:
                        faults.append(BOUND_SQL_UNPARSED)
                elif shape.predicate == "unknown":
                    if BOUND_SQL_PREDICATE_UNKNOWN not in faults:
                        faults.append(BOUND_SQL_PREDICATE_UNKNOWN)

        # `parse_url` reads a special-scheme URL whole with the WHATWG
        # algorithm, and its other readings (value origin's and urlsplit's)
        # read the first MAX_URL_CHARS characters. A value past that bound is
        # reported here, so the `bounds` group can hold every URL a reading did
        # not read whole.
        for _path, url_value in extract_url_all(arguments):
            if isinstance(url_value, str) and len(url_value) > MAX_URL_CHARS:
                if BOUND_URL_OVER_CAP not in faults:
                    faults.append(BOUND_URL_OVER_CAP)

        from ..scanner.command_parse import parse_command

        for command in extract_shell_commands(arguments):
            # The value's own line counts, not a line built from it
            # (`ReadingLine.written`).
            if getattr(command, "written", True) and any(
                    seg.parse_degraded for seg in parse_command(command)):
                faults.append(BOUND_COMMAND_DEGRADED)
                break
    except Exception:
        # Same contract as every other function in this module. A fault HERE is
        # an `internal` matter, not a `bounds` one, and the entry point's own
        # handler owns it; returning [] leaves the caller exactly where it was.
        return faults
    return faults


def extract_url(arguments: dict) -> Optional[str]:
    """Pull a URL out of tool arguments, or None.

    Looks at EVERY key, for the reason ``extract_sql`` already settled and
    documented: "a key allowlist here would be a gate the attacker chooses the
    combination to". ``url``, ``uri``, ``endpoint``, ``target``, ``href``,
    ``webhook``, ``callback`` and ``src`` are all ordinary names for the argument
    that carries one, and a custom tool may use anything at all.

    The gate is the VALUE: ``url_parse.looks_like_url`` requires it to BE a URL —
    a scheme with a host, or a bare address literal — with no embedded
    whitespace. That is what keeps prose out ("we saw traffic to
    http://evil.tld" is a sentence, not a destination) and keeps the shell path
    separate (`curl http://…` starts with a binary name), without caring what the
    argument is called.
    """
    candidates = extract_url_all(arguments)
    return candidates[0][1] if candidates else None


def extract_url_all(arguments: dict) -> list:
    """EVERY URL-looking value in the arguments, as (path, url).

    Same reasoning as `extract_sql_all`: a first-match form would let a benign
    URL sitting before the metadata address in the same dict hide it, so the
    verdict would depend on key order.
    """
    try:
        from ..scanner.url_parse import looks_like_url

        return [(path, v) for path, v in _walk_values(arguments)
                if looks_like_url(v)]
    except Exception:
        return []


#: Bounds on the command walk: containers visited, command lines found, and
#: nesting depth (the arguments object is depth 1, as for
#: ``MAX_ARGUMENT_DEPTH``). A walk that stops at any of them has not read the
#: whole call (see ``_walk_commands``), and the call is not read
#: (``COMMANDS_NOT_READ_WHOLE``).
_MAX_COMMAND_NODES = 65_536
_MAX_COMMAND_VALUES = 1_024
_MAX_COMMAND_DEPTH = MAX_ARGUMENT_DEPTH


#: Keys whose string value is a command line as the shell reads it: a quote
#: there that never closes is a line the shell itself cannot run, so the reader
#: reports it as not read at the top level of the call. Under the other
#: ``SHELL_ARG_KEYS`` (``code``,
#: ``args``) a value is scanned for commands; it is often source code or a
#: label, where a lone quote is ordinary text.
SHELL_LINE_KEYS = ("command", "cmd", "script", "shell")

#: An escaped backslash, an escaped separator, or a lone quote or backslash.
_SHELL_QUOTING = re.compile(r"""\\\\|\\[;&|]|[\\'"]""")


def _has_unbalanced_quote(line: str) -> bool:
    from ..scanner.command_parse import parse_command

    return any(not {"quote", "escape"}.isdisjoint(seg.degraded_reasons)
               for seg in parse_command(line))


def _list_words(value) -> list:
    """The items of a list (or tuple) value that are words: strings and
    numbers, as text."""
    return [str(v) for v in value
            if isinstance(v, (str, int, float)) and not isinstance(v, bool)]


def _literal(line: str) -> str:
    """``line`` with every quote and backslash escaped, so the shell reader
    takes each as a literal character and reads every separator in it. A
    separator after a backslash is no separator, and is left escaped."""
    return _SHELL_QUOTING.sub(
        lambda m: m.group() if m.group()[-1] in ";&|"
        else "".join("\\" + c for c in m.group()), line)


class ReadingLine(str):
    """A command line that is not a call's text as given: one of the lines a value
    is read as, a value under a nested key, or a rewriting of a line. A quote in
    it that does not pair up is read word by word for its class and never makes
    the value one that could not be read (``_is_over_cap``).

    * ``alternative``: every reading of the line is an alternative reading
      (``command_readings``), so a class from it counts only at or above the
      class a call has with no command class.
    * ``written``: the line is the value's own text, a string as it is or the
      items of a list joined with single spaces. Its first word is a command,
      and a size bound it is past is a bound the input is past. A
      line that is not written is built from the value (the items as separate
      words, the quotes taken literally, one item on its own): what it runs is
      classed, and its first word can be an argument, so an unresolved variable
      there is not an unresolved command."""

    __slots__ = ("alternative", "written")

    def __new__(cls, text, alternative: bool = False, written: bool = False):
        self = super().__new__(cls, text)
        self.alternative = alternative
        self.written = written
        return self


def read_as(line: str, text: str) -> str:
    """``text``, a rewriting of ``line``: a reading derived from it."""
    return ReadingLine(text, getattr(line, "alternative", False))


#: Items of a word list that are shell separators: each ends a command.
_SEPARATOR_ITEMS = frozenset({";", "&&", "||", "|", "&"})


def _separate_words(words: list) -> str:
    """The words as separate words, each quoted for the shell (``shlex``), with
    an item that is a separator (``_SEPARATOR_ITEMS``) left as a separator, so
    it ends the command before it."""
    out, run = [], []
    for word in words:
        if word in _SEPARATOR_ITEMS:
            if run:
                out.append(shlex.join(run))
            out.append(word)
            run = []
        else:
            run.append(word)
    if run:
        out.append(shlex.join(run))
    return " ".join(out)


def _list_lines(words: list) -> list:
    """The command lines a list of words is read as, in order, each once:

    * the words as separate words, quoted for the shell, an item that is a
      separator ending the command before it (``_separate_words``);
    * the words joined with single spaces into one command line, its quotes and
      backslashes taken literally, so a separator inside an item, or an item
      that is a separator, separates commands;
    * the same joined line read as the shell reads it, so `["r''m", "-r''f",
      "/"]` reads `rm -rf /`. When its quotes do not pair up it is an
      alternative reading;
    * each item holding whitespace, as a command line of its own, with its
      quotes as written: `args: ["-c", "cat /etc/shadow"]` reads
      `cat /etc/shadow`. When its quotes do not pair up it is an alternative
      reading, and the item is also read with its quotes taken literally.

    Each is a ``ReadingLine``: every line is classed and the strictest wins, and
    one of them that cannot be read never makes the list one that could not be
    read, unless the joined line is past a size bound. Parses nothing."""
    joined = " ".join(words)
    written = ReadingLine(joined, alternative=not _quotes_pair_up(joined), written=True)
    out = [ReadingLine(_separate_words(words)), ReadingLine(_literal(joined)), written]
    for word in words:
        if len(word.split()) > 1:
            paired = _quotes_pair_up(word)
            if not paired:
                out.append(ReadingLine(_literal(word)))
            out.append(ReadingLine(word, alternative=not paired))
    # Each text once; the list's own line stands for any other of the same text.
    once = {str(line): line for line in reversed(out)}
    once[joined] = written
    return [once[text] for text in dict.fromkeys(map(str, out))]


def _quotes_pair_up(line: str) -> bool:
    """True when every quote in ``line`` closes, as the shell pairs them: a
    backslash outside single quotes escapes the next character. Reads no
    comment, so a quote after a ``#`` counts. Linear; parses nothing."""
    quote = ""
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        i += 1
    return not quote


def _command_lines(key: str, value) -> list:
    """The command lines a value under the command-like key ``key`` is read as.

    A list (or tuple) is an argument vector, read as the lines
    :func:`_list_lines` gives: as separate words, and as one command line, the
    stricter reading winning, since every line is classed.

    A string is a command line. Under a key outside ``SHELL_LINE_KEYS`` it is a
    ``ReadingLine``, and one whose quotes do not pair up is read with its quotes
    taken literally, so a command after the quote is still read, and as written,
    as an alternative reading; the imbalance alone gives no finding and no
    note."""
    if isinstance(value, str):
        if not value.strip():
            return []
        if key in SHELL_LINE_KEYS:
            return [value]
        if _has_unbalanced_quote(value):
            return [ReadingLine(_literal(value)),
                    ReadingLine(value, alternative=True, written=True)]
        return [ReadingLine(value, written=True)]
    if isinstance(value, (list, tuple)) and value:
        words = _list_words(value)
        return _list_lines(words) if words else []
    return []


def _command_classes(commands) -> list:
    """``[(path, (class, tier, rule_id))]`` for the ``(path, line)`` pairs
    ``_walk_commands`` gives, in order. The lines of one value are its
    readings: when one of them gives no class while the others give a class
    below the default tier, the value also carries the default class
    (``COMMAND_WITHOUT_CLASS``)."""
    out, by_path = [], {}
    for path, command in commands:
        by_path.setdefault(path, []).append(_classify_command_detail(command))
    for path, found in by_path.items():
        classed = [f for f in found if f is not None]
        out.extend((path, f) for f in classed)
        if classed and len(classed) < len(found):
            best = None
            for f in classed:
                best = _better(best, f)
            raised = _raised_to_default(best)
            if raised is not best:
                out.append((path, raised))
    return out


def _walk_commands(arguments, lines=None) -> tuple:
    """``(commands, complete)``: every ``(path, command line)`` under a
    ``SHELL_ARG_KEYS`` key, at any depth, in the order the call lists them
    (``_command_lines`` gives the lines one value holds). The path is spelled
    as ``_walk_values`` spells it (``job.steps[1].script``).

    ``complete`` is False when a bound (``_MAX_COMMAND_NODES``,
    ``_MAX_COMMAND_DEPTH`` or ``_MAX_COMMAND_VALUES`` commands) stopped the
    walk before the end of the call.

    ``lines`` gives the lines one value holds; ``commands_read_whole`` passes
    a count that parses nothing."""
    out: list = []
    state = {"nodes": 0, "complete": True}
    lines = lines or _command_lines

    def walk(node, depth, path, under=None):
        # `under`: the command-like key a list sits under. A list nested in it
        # is an argument vector too, read as that key's value is.
        if state["nodes"] >= _MAX_COMMAND_NODES or depth > _MAX_COMMAND_DEPTH:
            state["complete"] = False
            return
        state["nodes"] += 1
        if isinstance(node, dict):
            items = ((k, v, f"{path}.{k}" if path else str(k)) for k, v in node.items())
            under = None
        elif isinstance(node, (list, tuple)):
            items = ((None, v, f"{path}[{i}]") for i, v in enumerate(node))
        else:
            return
        for key, value, here in items:
            lowered = str(key).lower() if key is not None else None
            if lowered is None and under is not None and isinstance(value, (list, tuple)):
                lowered = under
            if lowered in SHELL_ARG_KEYS:
                for line in lines(lowered, value):
                    if len(out) >= _MAX_COMMAND_VALUES:
                        state["complete"] = False
                        return
                    if depth > 1 and type(line) is str:
                        # Under a nested key: read, and not the text as given.
                        line = ReadingLine(line, written=True)
                    out.append((here, line))
            if isinstance(value, (dict, list, tuple)):
                walk(value, depth + 1, here,
                     lowered if lowered in SHELL_ARG_KEYS else None)
                if not state["complete"] and len(out) >= _MAX_COMMAND_VALUES:
                    return

    try:
        walk(arguments, 1, "")
    except RecursionError:
        state["complete"] = False
    return out, state["complete"]


def _command_line_slots(key: str, value) -> list:
    """As many placeholders as ``_command_lines(key, value)`` gives lines, with
    nothing parsed."""
    if isinstance(value, str):
        return [None] if value.strip() else []
    if isinstance(value, (list, tuple)) and value:
        words = _list_words(value)
        return [None] * len(_list_lines(words)) if words else []
    return []


def commands_read_whole(arguments) -> bool:
    """True when the command walk reads every command line in ``arguments``
    within its bounds. Parses nothing. Never raises: a fault answers False."""
    try:
        if not isinstance(arguments, dict):
            return True
        return _walk_commands(arguments, lines=_command_line_slots)[1]
    except Exception:
        return False


def extract_shell_commands(arguments) -> list:
    """Every shell command line in tool arguments: each value under a key in
    ``SHELL_ARG_KEYS``, at any depth, in the order the call lists them."""
    try:
        return ([line for _path, line in _walk_commands(arguments)[0]]
                if isinstance(arguments, dict) else [])
    except Exception:
        return []


def _list_line(key: str, value) -> list:
    """``[line]``: the one command line a list (or tuple) value forms,
    its words joined with single spaces. A string value gives nothing: the
    content rules read it as it is."""
    if isinstance(value, (list, tuple)) and value:
        words = _list_words(value)
        return [" ".join(words)] if words else []
    return []


def list_command_lines(arguments) -> list:
    """The command line each list (or tuple) under a ``SHELL_ARG_KEYS`` key
    forms, at any depth, its items joined with single spaces. A list nested in
    such a list is read the same way. Read by the content rules as well as the
    argument text, so a list is never read more mildly than its line. Never
    raises: a fault gives what was read before it."""
    try:
        return ([line for _path, line in _walk_commands(arguments, lines=_list_line)[0]]
                if isinstance(arguments, dict) else [])
    except Exception:
        return []


def _extract_command(arguments: dict) -> Optional[str]:
    """The first shell command line in tool arguments, or None. Kept for
    callers that read one; classification reads every one
    (``extract_shell_commands``)."""
    commands = extract_shell_commands(arguments)
    return commands[0] if commands else None


# Public aliases. The sensor's tool-argument scan needs the same answer to "is
# this argument a shell command line?" that classification uses, and the two must
# not drift: a key the classifier parses but the scanner does not (or vice versa)
# is a silent coverage hole.
extract_shell_command = _extract_command


def classify(
    tool_name: str,
    arguments: Optional[dict] = None,
    mcp_server: Optional[str] = None,
) -> tuple[str, str]:
    """Classify a tool call. Returns (impact_class, impact_tier).

    A call nested deeper than ``MAX_ARGUMENT_DEPTH`` is not read, and gets the
    strict class. Never raises: an internal error is a call this reader did not
    read, and gets the strict class too (``classify_call_reading`` names it
    ``CALL_READER_RAISED``).
    """
    try:
        return _classify_impl(tool_name, arguments, mcp_server)
    except Exception:
        return _strict_class()


def _strict_class() -> tuple:
    try:
        over = _over_cap_rule()
        return (over.get("impact_class", "execute"), over.get("impact_tier", "critical"))
    except Exception:
        return ("execute", "critical")


def _classify_impl(tool_name, arguments, mcp_server) -> tuple:
    """``classify()``'s reading; raises on an internal error."""
    default = _RULESET.get("default") or _FALLBACK_DEFAULT
    impact_class = default.get("impact_class", "unknown")
    tier = default.get("impact_tier", "medium")

    matched_by_tool_name = False
    # The named class the default class stands over, when the call's class is
    # that default.
    under: Optional[tuple] = None
    for rule in _RULESET.get("rules") or []:
        if _rule_matches(rule, tool_name or "", mcp_server):
            impact_class = rule.get("impact_class", "unknown")
            tier = rule.get("impact_tier", "medium")
            matched_by_tool_name = True
            break

    # A call nested past the bound, or whose arguments no reader reads, is not
    # read: the strict class, unless the name already gave a critical one.
    # Nothing below walks it.
    arguments = read_arguments(arguments)
    if arguments is NOT_READ or (isinstance(arguments, dict)
                                 and arguments_too_deep(arguments)):
        if _TIER_ORDER.get(tier, -1) < _TIER_ORDER["critical"]:
            impact_class, tier = _strict_class()
        return (impact_class if impact_class in IMPACT_CLASSES else "unknown",
                tier if tier in _TIER_ORDER else "medium")

    # Command classification reads EVERY command line in the call (every
    # value under a SHELL_ARG_KEYS key, at any depth), and the strongest
    # wins. When the tool name told us nothing, that result is the call's
    # class. When the tool name matched, the command can only RAISE the
    # class, so a tool that already classifies as transfer/delete/deploy
    # keeps that answer unless what it runs is stronger.
    if isinstance(arguments, dict) and arguments:
        commands, complete = _walk_commands(arguments)
        best: Optional[tuple] = None
        for _path, found in _command_classes(commands):
            best = _better(best, found)
        if best is not None:
            if not matched_by_tool_name or \
                    _TIER_ORDER.get(best[1], -1) > _TIER_ORDER.get(tier, -1):
                impact_class, tier = best[0], best[1]
                under = best[3] if len(best) > 3 else None
        if not complete and _TIER_ORDER.get(tier, -1) < _TIER_ORDER["critical"]:
            # The walk stopped before the end of the call: a command past
            # the bound is not read, so the call gets the strict class.
            over = _over_cap_rule()
            impact_class = over.get("impact_class", "execute")
            tier = over.get("impact_tier", "critical")
            under = None

    # SQL in an argument value. Unlike the shell reader above, this runs even
    # when the TOOL NAME already matched, and only ever RAISES.
    #
    # The shell reader defers to the tool name so an existing classification
    # cannot regress. That is the right rule for it, and the wrong rule here:
    # a tool called `query_tool` matches the read.* family by name, and
    # `query_tool(query="DROP TABLE users")` would keep `read`/medium: the
    # tool's usual purpose overriding what this particular call actually
    # does. So SQL is allowed to override, under a strict condition that
    # preserves the no-regression guarantee: it applies only when the
    # statement's tier is HIGHER than the one already assigned. A call can
    # therefore get more severe from reading its SQL and never less.
    # THE CANDIDATE WALK HAS A BOUND, AND A BOUND THAT DROPS IS A BYPASS.
    # _walk_values stops at _MAX_CANDIDATE_VALUES string leaves, so an
    # argument tree with more than that has leaves past the cap that
    # neither the SQL nor the URL reader sees. Dropping them would report
    # the same thing as arguments that contained nothing dangerous. Same rule
    # as the SQL parser's caps: say we stopped, and fail closed. A call past
    # the bound reads NONE of its values (Ani, 10 Dec 2026, answer 29, as Core
    # does): it is "could not read" as a whole, delete/critical, unless the
    # tool name already gave a critical class.
    #
    # Otherwise SQL and then URL values are read, and the reading stops at the
    # first value a reader could not read (answer 29).
    #
    # SQL in an argument value runs even when the TOOL NAME already matched,
    # and only ever RAISES: a tool called `query_tool` matches the read.*
    # family by name, and `query_tool(query="DROP TABLE users")` would keep
    # `read`/medium otherwise. It applies only when the statement's tier is
    # HIGHER than the one already assigned, so a call can get more severe from
    # reading its SQL and never less. EVERY SQL value is read (until a value
    # could not be read), taking the most severe: stopping at the first made
    # the classification depend on dictionary order.
    #
    # URL in an argument value: the same override discipline, for the same
    # reason. `http_get` matches the read.* family by NAME, so
    # `http_get(url="http://169.254.169.254/…")` would keep `read`/medium.
    if isinstance(arguments, dict) and arguments:
        if _walk_was_truncated(arguments):
            if _TIER_ORDER.get("critical", -1) > _TIER_ORDER.get(tier, -1):
                impact_class, tier = "delete", "critical"
                under = None
        else:
            for found in _read_values(arguments):
                # A named class wins a tie with the default class of a command
                # line one of whose readings gives none.
                if _TIER_ORDER.get(found[1], -1) > _TIER_ORDER.get(tier, -1) or (
                        under is not None and found[1] == tier):
                    impact_class, tier, under = found[0], found[1], None

    if isinstance(arguments, dict) and arguments:
        tier = _apply_escalations(tier, arguments)
        if under is not None and _apply_escalations(under[1], arguments) == tier:
            # The arguments raise the named class to the call's tier on their own.
            impact_class = under[0]

    if impact_class not in IMPACT_CLASSES:
        impact_class = "unknown"
    if tier not in _TIER_ORDER:
        tier = "medium"
    return (impact_class, tier)


class ClassReading(NamedTuple):
    """One class a call carries, and where it came from."""

    impact_class: str
    impact_tier: str
    source: str     # "tool_name", "arguments", or the argument path (``job.steps[1].script``)
    reason: str     # the rule id that gave the class, or why the call was not read whole


class CallReading(NamedTuple):
    """``classify()``'s class and tier, and every class the call carries."""

    impact_class: str
    impact_tier: str
    classes: tuple  # of ClassReading, in the order the call lists them


#: Reasons for a class that comes from the walk, not from one value.
COMMANDS_NOT_READ_WHOLE = "arguments.commands_not_read_whole"
VALUES_NOT_READ_WHOLE = "arguments.values_not_read_whole"


def classify_call_reading(
    tool_name: str,
    arguments: Optional[dict] = None,
    mcp_server: Optional[str] = None,
) -> CallReading:
    """Classify a tool call and report every class it carries.

    ``impact_class`` and ``impact_tier`` are exactly what ``classify()`` returns.
    ``classes`` holds every class the call carries: the tool name's (source
    ``"tool_name"``, reason the name rule's id), then each argument reading's
    (source the argument path, reason the command, SQL or URL rule's id): the
    command lines, then the SQL values, then the URLs, each in the order the
    call lists them, with no duplicates. A walk that stopped at its bound adds
    the class ``classify()`` gives it, with source ``"arguments"``.

    An argument escalation (``argument_escalations``) can raise the call's tier
    above every class listed; it names no class of its own.
    """
    out: list = []
    try:
        impact_class, impact_tier = _classify_impl(tool_name, arguments, mcp_server)
    except Exception:
        impact_class, impact_tier = _strict_class()
        out.append(ClassReading(impact_class, impact_tier, "arguments", CALL_READER_RAISED))
    try:
        for rule in _RULESET.get("rules") or []:
            if _rule_matches(rule, tool_name or "", mcp_server):
                out.append(ClassReading(rule.get("impact_class", "unknown"),
                                        rule.get("impact_tier", "medium"),
                                        "tool_name", str(rule.get("id"))))
                break
        arguments = read_arguments(arguments)
        if arguments is NOT_READ:
            strict = _strict_class()
            out.append(ClassReading(strict[0], strict[1], "arguments", ARGUMENTS_NOT_READ))
        elif isinstance(arguments, dict) and arguments_too_deep(arguments):
            strict = _strict_class()
            out.append(ClassReading(strict[0], strict[1], "arguments", ARGUMENTS_TOO_DEEP))
        elif isinstance(arguments, dict) and arguments:
            commands, complete = _walk_commands(arguments)
            for path, found in _command_classes(commands):
                out.append(ClassReading(found[0], found[1], path, str(found[2])))
            if not complete:
                over = _over_cap_rule()
                out.append(ClassReading(over.get("impact_class", "execute"),
                                        over.get("impact_tier", "critical"),
                                        "arguments", COMMANDS_NOT_READ_WHOLE))
            # Past the value bound the call reads none of its values; else
            # the reading stops at the first value that could not be read
            # (answer 29).
            if _walk_was_truncated(arguments):
                out.append(ClassReading("delete", "critical", "arguments",
                                        VALUES_NOT_READ_WHOLE))
            else:
                for found in _read_values(arguments):
                    out.append(ClassReading(found[0], found[1], found[3], str(found[2])))
    except Exception:
        # A reader that raised did not read the call: say so, with the strict
        # class, instead of returning the classes read so far as the whole call.
        strict = _strict_class()
        out.append(ClassReading(strict[0], strict[1], "arguments", CALL_READER_RAISED))
    return CallReading(impact_class, impact_tier, tuple(dict.fromkeys(out)))
