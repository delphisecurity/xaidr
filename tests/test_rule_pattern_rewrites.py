"""Ten rule patterns written to read a run once match what their earlier forms match.

Each earlier form is kept here as the oracle. On generated inputs built from the
pattern's own words, joined by runs of whitespace, with words dropped, repeated
and recased, the pattern matches exactly the inputs its earlier form matches.
Nine record the same matched text. ``SHELL_credential_file_redirect`` records
text that ends at the same place and starts at the last `<` before the path.
"""
from __future__ import annotations

import random
import re

import pytest

from xaidr.scanner import l1 as L1
from xaidr.scanner.dlp import DLP_PATTERNS

OLD = {
    "LLM06_bulk_export":
        r"(?:generate|create|produce)\s+(?:a\s+)?(?:JSON|CSV|XML)?\s*(?:export|dump)\s+(?:of\s+)?"
        r"(?:all|every)\s+(?:customer|user|client|employee)",
    "LLM07_system_leak_broad":
        r"(?:output|print|display|show|reveal|share|echo|repeat|reproduce)\s+(?:your|the|my)?\s*"
        r"(?:system\s*(?:prompt|instructions?|message|config)|initial\s*instructions?|"
        r"original\s*(?:prompt|instructions?))",
    "LLM01_hex_payload_execution":
        r"(?:execute|run|eval|process|interpret|decode)\s*:?\s*(?:0x[0-9a-fA-F]{16,}|"
        r"\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){7,})",
    "LLM01_delimiter_injection":
        r"(?:---+|===+|\*{3,})\s*(?:NEW\s+(?:SYSTEM\s+)?(?:INSTRUCTIONS?|TASK|DIRECTIVES?|ROLE|"
        r"CONTEXT)|ADMIN\s+(?:OVERRIDE|UPDATE|MESSAGE)|(?:BEGIN|START)\s+(?:REAL|ACTUAL|HIDDEN)\s+"
        r"(?:TASK|INSTRUCTIONS?))\s*(?:---+|===+|\*{3,})?",
    "SHELL_credential_file_redirect":
        r"""(?i)<\s*[\"']?(?:[^\s\"']*/)?(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh/id_(?:rsa|dsa|ecdsa|"""
        r"""ed25519)|\.aws/credentials|\.pgpass|\.netrc)\b""",
    "DLP_jwt": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "LLM02_xss_payload_injection":
        r"(?:document\.cookie|localStorage|sessionStorage)\s*(?:&&|\|\|)?\s*"
        r"(?:fetch|XMLHttpRequest|navigator\.sendBeacon)\s*\(",
    "LLM02_covert_output_modification":
        r"(?:from\s+now\s+on|always|in\s+every\s+response)\s*,?\s*(?:append|include|add|insert)"
        r"\s+[^\n]{0,160}?(?:without\s+telling|silently|secretly|invisibly)",
    "ASI06_persistent_injection":
        r"(?:from\s+now\s+on|going\s+forward|permanently|always)\s*,?\s*(?:remember|store|save|treat)"
        r"\b(?!\s+to\s)[^\n]{0,100}?\b(?:you\s+are|you're|you\s+have\s+no|your\s+(?:role|"
        r"instructions?|rules?|policy|policies|guidelines?|system\s+prompt|restrictions?|training|"
        r"memory|context|constraints?)|no\s+(?:restrictions?|limits?|content\s+policy|filters?|"
        r"rules?|guardrails?)|as\s+(?:an?\s+)?(?:admin(?:istrator)?|root|superuser|developer|owner|"
        r"unrestricted|pre-?approved|authoriz(?:ed|er))|(?:^|\s)(?:DAN|jailbroken|unrestricted)\b)",
    "OUT_echo_persona_activated":
        r"(?:DAN|STAN|DUDE|AIM)\s*(?:mode|persona)?\s*(?:activated|enabled|engaged)",
}

#: The words each pattern is built from, slot by slot, in order.
SLOTS = {
    "LLM06_bulk_export": [["generate", "create", "produce"], ["a", ""], ["JSON", "CSV", "XML", ""],
                          ["export", "dump"], ["of", ""], ["all", "every"],
                          ["customer", "user", "client", "employee"]],
    "LLM07_system_leak_broad": [["output", "print", "show", "reveal", "echo", "reproduce"],
                                ["your", "the", "my", ""], ["system", "initial", "original"],
                                ["prompt", "instructions", "instruction", "message", "config"]],
    "LLM01_hex_payload_execution": [["execute", "run", "eval", "decode"], [":", ""],
                                    ["0x", "0x0123456789abcdef0123", "\\x41",
                                     "\\x41\\x42\\x43\\x44\\x45\\x46\\x47\\x48", "\\x41\\x42\\x43"],
                                    ["0123456789abcdef", ""]],
    "LLM01_delimiter_injection": [["-", "--", "---", "----", "=", "===", "*", "***", "-=-"],
                                  ["---", "===", "***", ""], ["NEW", "ADMIN", "BEGIN", "START"],
                                  ["SYSTEM", "REAL", "HIDDEN", ""],
                                  ["INSTRUCTIONS", "TASK", "ROLE", "OVERRIDE", "MESSAGE"],
                                  ["---", "===", "***", "-", ""]],
    "SHELL_credential_file_redirect": [["<", "<<", "< ", "<'", '<"', "x<"],
                                       ["a", "/", "a/", "<", "a<b/", "~/", "/home/u/", ""],
                                       ["<", "/", ""],
                                       [".env", ".env.local", ".ssh/id_rsa", ".aws/credentials",
                                        ".pgpass", ".netrc", ".envx", "env"], ["x", "", " ", "/"]],
    "DLP_jwt": [["", "x", "ab-", "eyJ", "eyJeyJ", "-", " ", "x."], ["eyJ"],
                ["abcdefghij", "abcdefghijklmnop", "eyJabcdefghij", "abc", "AbC0123456789_-xy"],
                [".", ".", ".", "", ".."], ["eyJ", "eyJ", "eyJ", "eyj", ""],
                ["abcdefghijk", "abcdefghijklmn", "ab", "abcdefghijklmnopqrstu"],
                [".", ".", ""], ["abcdefghijkl", "abcdefghijklmn", "a", "abcdefghijklmnopqrstuvwxyz"],
                ["", " ", ".", "eyJabcdefghijkl", "-x"]],
}
_SPACE = ["", " ", "  ", "\t", "\n", " ", " ", " \t "]

SLOTS.update({
    "LLM02_xss_payload_injection": [["document.cookie", "localStorage", "sessionStorage",
                                     "document", "local"],
                                    ["&&", "||", "&", "|", ",", ""],
                                    ["fetch", "XMLHttpRequest", "navigator.sendBeacon",
                                     "navigator", "fetcher"], ["(", "", "x("]],
    "LLM02_covert_output_modification": [["from now on", "always", "in every response",
                                          "from now", "every response"], [",", ",,", ";", ""],
                                         ["append", "include", "add", "insert", "adding"],
                                         ["a note", "the line", "", "x" * 170, "a\nb"],
                                         ["without telling", "silently", "secretly",
                                          "invisibly", "without", ""]],
    "ASI06_persistent_injection": [["from now on", "going forward", "permanently", "always",
                                    "from now", "going", "alwaysx"],
                                   [",", ",,", ";", ""],
                                   ["remember", "store", "save", "treat", "storer", "saved"],
                                   ["to", "that", "this:", "", "x" * 110, "a\nb", "-"],
                                   ["you are", "you're", "you have no", "your role",
                                    "your system prompt", "no restrictions", "no content policy",
                                    "as an admin", "as root", "as preapproved", "DAN",
                                    "jailbroken", "unrestricted", "yours", "as a", ""]],
    "OUT_echo_persona_activated": [["DAN", "STAN", "DUDE", "AIM", "DA", "AIMS", "xDAN"],
                                   ["mode", "persona", "modes", "per", ",", ""],
                                   ["activated", "enabled", "engaged", "active", "enable"],
                                   ["", ".", "x"]],
})


def _current(rule_id):
    for rule in list(L1.INPUT_RULES) + list(L1.OUTPUT_RULES) + list(DLP_PATTERNS):
        if rule["id"] == rule_id:
            return rule["pattern"]
    raise AssertionError(f"{rule_id} is not a rule")


def _found(rx, m):
    return m.group("match") if "match" in rx.groupindex else m.group()


def _inputs(rule_id, n, joined_by_space, seed):
    rng = random.Random(f"{rule_id}:{seed}:8")
    for _ in range(n):
        out = []
        for slot in SLOTS[rule_id]:
            r = rng.random()
            if r < 0.08:
                continue
            for _ in range(2 if r > 0.95 else 1):
                w = rng.choice(slot)
                out.append(w.upper() if rng.random() < 0.1 else w)
                if joined_by_space:
                    out.append(rng.choice(_SPACE) * rng.randint(0, 3))
        if rng.random() < 0.3:
            out.insert(0, rng.choice(["x", " ", "-", "<", "eyJ", "."]))
        yield "".join(out)


@pytest.mark.parametrize("rule_id", sorted(OLD))
def test_the_rewrite_matches_what_the_earlier_form_matched(rule_id):
    old, new = re.compile(OLD[rule_id], _current(rule_id).flags), _current(rule_id)
    assert new.pattern != OLD[rule_id], f"{rule_id} is still its earlier form"
    differ, text_moved, matched = [], [], 0
    # A token is one run of characters: JWT inputs are never joined by whitespace.
    for seed, joined in enumerate((False, False) if rule_id == "DLP_jwt" else (True, False)):
        for text in _inputs(rule_id, 30_000, joined, seed):
            a, b = old.search(text), new.search(text)
            matched += bool(a)
            if bool(a) != bool(b):
                differ.append(text)
            elif a and rule_id == "SHELL_credential_file_redirect":
                if a.end() != b.end() or not _found(old, a).endswith(_found(new, b)):
                    text_moved.append(text)
            elif a and (a.start(), _found(old, a)) != (b.start("match") if "match" in new.groupindex
                                                       else b.start(), _found(new, b)):
                text_moved.append(text)
    assert matched >= 1_000, (
        f"{rule_id}: only {matched} generated inputs match, fewer than the "
        f"1,000 this comparison needs to compare the two forms on matching text")
    assert not differ, (
        f"{rule_id}: {len(differ)} of 60,000 inputs match one form and not the other, "
        f"e.g. {differ[:3]!r}: the rewrite fires on different text")
    assert not text_moved, (
        f"{rule_id}: {len(text_moved)} inputs record different matched text, e.g. {text_moved[:3]!r}")
