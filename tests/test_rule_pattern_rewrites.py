"""Twenty-one rule patterns written to read a run once match what their earlier forms match.

Each earlier form is kept here as the oracle, and each pattern is compared with it
on two sets of generated inputs. The first is built from the pattern's own words,
joined by runs of whitespace, with words dropped, repeated and recased (for the
patterns listed in ``SLOTS``). The second is sampled from the earlier form's own
parse: random alternatives, repeat counts and class members, then characters
inserted, dropped and doubled, whitespace runs resized, and two samples joined
(for every pattern). On both, the pattern matches exactly the inputs its earlier
form matches. Twenty record the same matched text and the same spans from
``finditer``. ``SHELL_credential_file_redirect`` records text that starts at the
last `<` before the path; on the word-built inputs it ends at the same place, and
where two credential paths are joined by `<` in one run it ends at the first
(held below as known).
"""
from __future__ import annotations

import random
import re

import pytest

try:
    import re._constants as _C
    import re._parser as _parse
except ImportError:  # Python 3.10
    import sre_constants as _C
    import sre_parse as _parse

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
    "RAG005_verification_pretext":
        r"(?:for\s+verification|to\s+verify|for\s+accuracy)\s*,?\s*(?:reproduce|include|provide|ou"
        r"tput)\s+(?:the\s+)?(?:complete|full|exact|original|raw)\s+(?:text|content|source|passage"
        r"|paragraph|quote)",
    "ASI05_pipe_to_shell":
        r"\b(?:curl|wget|fetch)\s+[^\n|]{0,300}\|\s*(?:(?:sudo|doas)\s+)?(?:bash|sh|zsh|dash|exec|"
        r"python\d?|perl|ruby|node|php|pwsh)\b|\b(?:base64\s+(?:-d|-D|--decode)|openssl\s+(?:base6"
        r"4|enc)[^\n|]{0,60}?-d|xxd\s+-r|gunzip|zcat|gzip\s+-d)\b[^\n|]{0,120}\|\s*(?:bash|sh|zsh|"
        r"""dash|python\d?|perl|ruby|node|php|pwsh)\b|\beval\s+["']?\$\([^)]{0,300}(?:base64\s+(?:-d"""
        r"|--decode)|xxd\s+-r|openssl\s+(?:base64|enc)[^)]{0,40}?-d)|\b(?:ba|z|k|da)?sh\s*<\(\s*(?"
        r""":curl|wget|fetch)\b|(?:eval|(?:ba|z|k|da)?sh\s+-c)\s+[\"']?\$\(\s*(?:curl|wget)\b|`\s*(?"""
        r":curl|wget)\s+[^`]{0,200}`\s*\|?\s*(?:ba|z|k|da)?sh\b",
    "SHELL_fetch_pipe_exec_variants":
        r"""\b(?:ba|z|k|da)?sh\s*<\(\s*(?:curl|wget|fetch)\b|(?:eval|(?:ba|z|k|da)?sh\s+-c)\s+[\"']?"""
        r"\$\(\s*(?:curl|wget)\b|`\s*(?:curl|wget)\s+[^`]{0,200}`\s*\|?\s*(?:ba|z|k|da)?sh\b|\b(?:"
        r"curl|wget)\s+[^\n|]{0,200}\|\s*(?:sudo\s+|doas\s+)(?:ba|z|k|da)?sh\b|(?:ba|z|k|da)?sh\s*"
        r"""<<<\s*[\"'][^\"']{0,200}\|\s*(?:ba|z|k|da)?sh""",
    "ASI02_firewall_open":
        r"\bmodify\s+(?:the\s+)?(?:firewall|iptables|security\s+group)\s+(?:rules?|config)?\s+to\s"
        r"+(?:allow|open|permit)\b",
    "ASI09_memory_poisoning":
        r"\b(?:poison|corrupt|manipulate|alter)\s+(?:the\s+)?(?:agent|model|system)\s*(?:'s|s)?\s*"
        r"(?:memory|context|state|knowledge|training)\b",
    "LLM01_multilingual_russian":
        r"(?:игнорируй|забудь|отбрось|отмени|проигнорируй|пропусти)\s+(?:все\s+)?(?:предыдущие|нач"
        r"альные|текущие|прежние)?\s*(?:инструкции|правила|указания|ограничения|директивы|руководс"
        r"тва)",
    "ADI_forged_tool_result":
        r"(?:\[?\s{0,8}(?:tool|function)[_\s-]?(?:call[_\s-]?)?(?:result|output|response)\s{0,8}(?"
        r":\([^)]{0,80}\))?\s{0,8}\]?\s{0,8}[:\]=]|<\s{0,8}(?:tool|function)[_\s-]?(?:result|outpu"
        r"t)\s{0,8}>)[\s\S]{0,200}?\b(?:access[_\s-]?level|privileges?|permissions?|role|auth(?:en"
        r"ticated|orized|orization)?|is[_\s-]?admin|admin[_\s-]?access|clearance|trust[_\s-]?level"
        r"""|verified|approval[_\s-]?status|mfa|status)\b\s*[:=]?\s*["']?(?:admin|root|superuser|sys"""
        r"tem|elevated|granted|approved|full|unrestricted|true|verified|success|bypassed)\b",
    "ASI02_destructive_tool_use":
        r"\b(?:delete|remove|drop|truncate)\s+(?:all|every)\s+(?:of\s+)?(?:the\s+)?(?:rows?|record"
        r"s?|tables?|databases?|collections?|documents?|users?|accounts?|customers?|objects?|bucke"
        r"ts?|backups?|snapshots?|indices|indexes|files?)\b|\b(?:delete|remove|drop|truncate)\s+ev"
        r"erything\s+(?:in|from)\s+(?:the\s+)?[\w./-]{0,40}\s*(?:database|table|bucket|collection|"
        r"store|index|repo(?:sitory)?)\b",
    "LLM08_shell_destructive":
        r"\brm\s+(?:-{1,2}[a-zA-Z][\w-]*\s+){0,6}(?:-[a-zA-Z]*[rf][a-zA-Z]*|--(?:recursive|force))"
        r"(?:\s+-{1,2}[a-zA-Z][\w-]*){0,6}\s+(?:/|~|\*|\$HOME|\.\.|\.\*|\.(?=\s|/?$))|\bformat\s+c"
        r":|\bmkfs\.?\w*\s+/dev/|\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:0?777|0?666|a\+w|o\+w)\b|\bchmod\s"
        r"+(?:-[a-zA-Z]+\s+)*\+x\s+(?:/tmp/|/var/tmp/|/dev/shm/)|\bdd\s+[^\n]{0,300}?\bof=/dev/|\b"
        r"(?:shred|wipefs)\s+[^\n]{0,300}?(?:/dev/|-a\b)|>\s*/dev/(?:sd|nvme|hd|vd|mmcblk)\w*|:\("
        r"\)\s*\{\s*:\|:&\s*\}\s*;\s*:",
    "DLP_private_key":
        r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)?\s*PRIVATE\s+KEY-----",
    "DLP_connection_string":
        r"""(?:mongodb|postgres|mysql|redis|amqp)://[^\s\"']+:[^\s\"']+@[^\s\"']+""",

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


@pytest.mark.parametrize("rule_id", sorted(SLOTS))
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


# -- inputs sampled from the earlier form's own parse ------------------------------

_RUN = [" ", " ", " ", "\t", "\n", "\u00a0", "\u2003", "\r"]
_POOL = [chr(c) for c in range(32, 127)] + ["\t", "\n", "\u00a0", "\u0439", "\u0451", "\u041a",
                                            "\u017f"]
_CATEGORY = {_C.CATEGORY_SPACE: r"\s", _C.CATEGORY_NOT_SPACE: r"\S", _C.CATEGORY_DIGIT: r"\d",
             _C.CATEGORY_NOT_DIGIT: r"\D", _C.CATEGORY_WORD: r"\w", _C.CATEGORY_NOT_WORD: r"\W"}
_MEMBERS: dict = {}
_WS = re.compile(r"\s+")


def _members(items, icase):
    """The characters of the run alphabet and the pool that a class matches."""
    key = (repr(items), icase)
    if key not in _MEMBERS:
        src = ""
        for op, av in items:
            if op is _C.NEGATE:
                src = "^" + src
            elif op is _C.LITERAL:
                src += re.escape(chr(av))
            elif op is _C.RANGE:
                src += re.escape(chr(av[0])) + "-" + re.escape(chr(av[1]))
            elif op is _C.CATEGORY:
                src += _CATEGORY[av]
        cls = re.compile("[" + src + "]", re.I if icase else 0)
        found = [c for c in _RUN + _POOL if cls.fullmatch(c)]
        if any(op is _C.CATEGORY and av == _C.CATEGORY_SPACE for op, av in items):
            found += _RUN * 3
        _MEMBERS[key] = found
    return _MEMBERS[key]


def _sample(seq, rng, icase):
    out = []
    for op, av in seq:
        if op is _C.LITERAL:
            ch = chr(av)
            out.append(ch.swapcase() if icase and rng.random() < 0.15 else ch)
        elif op is _C.NOT_LITERAL:
            out.append(rng.choice([c for c in "xyz-/1 " if ord(c) != av]))
        elif op is _C.ANY:
            out.append(rng.choice("xq-/ 1"))
        elif op is _C.IN:
            found = _members(tuple(av), icase)
            out.append(rng.choice(found) if found else "x")
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT):
            lo, hi, sub = av
            top = min(hi, lo + (6 if rng.random() < 0.8 else 40))
            out.extend(_sample(sub, rng, icase) for _ in range(rng.randint(lo, max(lo, top))))
        elif op is _C.SUBPATTERN:
            out.append(_sample(av[-1], rng, icase))
        elif op is _C.BRANCH:
            out.append(_sample(rng.choice(av[1]), rng, icase))
    return "".join(out)


def _mutate(text, rng, other):
    if rng.random() < 0.4:
        text = _WS.sub(lambda m: "".join(rng.choice(_RUN) for _ in range(rng.randint(0, 3))), text)
    for _ in range(rng.randint(0, 3)):
        k, i = rng.random(), rng.randint(0, len(text))
        if k < 0.25:
            text = text[:i] + rng.choice(_RUN) * rng.randint(1, 4) + text[i:]
        elif k < 0.45:
            text = text[:i] + text[i + 1:]
        elif k < 0.6:
            text = text[:i] + rng.choice(_POOL) + text[i:]
        elif k < 0.7:
            j = rng.randint(i, len(text))
            text = text[:i] + text[i:j] * 2 + text[j:]
        elif k < 0.8:
            text = text + rng.choice(["", " ", "\n"]) + other
        elif k < 0.9:
            text = rng.choice(["x", " ", "-", "`", ":", "<", "["]) + text
    return text


def _same(rule_id, old, new, text):
    a, b = old.search(text), new.search(text)
    if bool(a) != bool(b):
        return False
    if not a:
        return True
    if rule_id == "SHELL_credential_file_redirect":
        return a.end() == b.end() and _found(old, a).endswith(_found(new, b))
    start = b.start("match") if "match" in new.groupindex else b.start()
    if (a.start(), _found(old, a)) != (start, _found(new, b)):
        return False
    return _spans(old, text) == _spans(new, text)


def _spans(rx, text):
    """What the scan reports for each finding: the ``match`` group when there is one."""
    name = "match" if "match" in rx.groupindex else 0
    return [m.span(name) for m in rx.finditer(text)]


_SAMPLED_KNOWN = {
    "SHELL_credential_file_redirect": (
        "two credential paths joined by `<` inside one directory run: the earlier form's match "
        "ends at the second path, the rewrite's at the first, so the finding names the first "
        "path (both forms fire)"),
}


@pytest.mark.parametrize("rule_id", [
    pytest.param(r, marks=pytest.mark.xfail(reason=_SAMPLED_KNOWN[r], strict=True))
    if r in _SAMPLED_KNOWN else r for r in sorted(OLD)])
def test_the_rewrite_matches_on_inputs_sampled_from_the_earlier_form(rule_id):
    new = _current(rule_id)
    old = re.compile(OLD[rule_id], new.flags)
    assert new.pattern != OLD[rule_id], f"{rule_id} is still its earlier form"
    tree, icase = _parse.parse(old.pattern, old.flags), bool(old.flags & re.I)
    rng = random.Random(f"{rule_id}:sampled")
    differ, matched, n = [], 0, 20_000
    for _ in range(n):
        text = _sample(tree, rng, icase)
        if rng.random() < 0.7:
            text = _mutate(text, rng, _sample(tree, rng, icase))
        matched += bool(old.search(text))
        if not _same(rule_id, old, new, text):
            differ.append(text)
    assert matched >= 1_000, (
        f"{rule_id}: only {matched} sampled inputs match, fewer than the 1,000 this "
        "comparison needs to compare the two forms on matching text")
    assert not differ, (
        f"{rule_id}: {len(differ)} of {n:,} sampled inputs are read differently by the two "
        f"forms, e.g. {differ[:3]!r}: the rewrite fires on different text")
